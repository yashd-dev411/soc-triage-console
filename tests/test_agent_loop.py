"""The agent loop: tool calls, evidence validation, budgets and traces."""

from __future__ import annotations

import json

import pytest
from sqlalchemy import select

from app.agent.llm import ModelReply, ToolCall
from app.agent.loop import VERDICT_SCHEMA, AgentFailure, run_model_triage
from app.ingest.rules import load_rules
from app.ingest.service import get_or_create_client, ingest_text
from app.models import AgentRun, AgentStep, Alert, Case, Client
from app.services.cases import open_case_for_alert

RULES = load_rules("data/rules")


class ScriptedModel:
    """Returns prepared replies and records the prompts it was given."""

    def __init__(self, replies: list[ModelReply]):
        self.replies = replies
        self.calls = 0
        self.messages: list[list[dict]] = []
        self.formats: list[dict | None] = []

    def chat(self, messages, tools=None, *, tool_choice=None, max_tokens=None, response_format=None):
        self.messages.append(messages)
        self.formats.append(response_format)
        reply = self.replies[min(self.calls, len(self.replies) - 1)]
        self.calls += 1
        return reply


def verdict_call(event_ids: list[int], verdict: str = "true_positive", confidence: float = 0.9) -> ToolCall:
    return ToolCall(
        id="call-1",
        name="submit_verdict",
        arguments=json.dumps(
            {
                "verdict": verdict,
                "confidence": confidence,
                "summary": "Six failed SSH passwords from one address, then a successful deploy login.",
                "evidence_event_ids": event_ids,
                "recommended_actions": ["Reset the deploy password", "Block 198.51.100.9"],
                "mitre_techniques": ["T1110"],
            }
        ),
    )


def search_call() -> ToolCall:
    return ToolCall(id="call-2", name="search_logs", arguments=json.dumps({"query": "sshd", "limit": 5}))


@pytest.fixture()
def case_with_evidence(settings, factory):
    text = "\n".join(
        f"Dec 10 18:{10 + i:02d}:00 nw-web01 sshd[10{i}]: Failed password for invalid user admin "
        f"from 198.51.100.9 port {40000 + i} ssh2"
        for i in range(6)
    ) + "\nDec 10 18:30:00 nw-web01 sshd[2000]: Accepted password for deploy from 198.51.100.9 port 42000 ssh2"
    with factory() as db:
        client = get_or_create_client(db, "Agent Test")
        db.commit()
        ingest_text(db, settings, client, "linux_auth", "auth.log", text, rules=RULES)
        db.commit()
        alert = db.scalar(
            select(Alert).where(Alert.client_id == client.id, Alert.rule_id == "lnx-ssh-bruteforce-success")
        )
        case = open_case_for_alert(db, alert)
        run = AgentRun(case_id=case.id, mode="auto", status="running", model="fake-model")
        db.add(run)
        db.commit()
        db.refresh(case)
        db.refresh(run)
        db.refresh(alert)
        return {"case": case, "alert": alert, "run": run, "client": client}


def test_valid_submission_is_recorded_with_cited_evidence(settings, factory, case_with_evidence):
    evidence = case_with_evidence["alert"].evidence_event_ids[:5]
    model = ScriptedModel([ModelReply(content="", tool_calls=[verdict_call(evidence)])])
    with factory() as db:
        case = db.get(Case, case_with_evidence["case"].id)
        alert = db.get(Alert, case_with_evidence["alert"].id)
        client = db.get(Client, case.client_id)
        run = db.get(AgentRun, case_with_evidence["run"].id)
        conclusion = run_model_triage(db, settings, case, alert, client, run, model_client=model)
        db.commit()
        steps = list(db.scalars(select(AgentStep).where(AgentStep.run_id == run.id).order_by(AgentStep.seq)))
    assert conclusion["verdict"] == "true_positive"
    assert conclusion["evidence_event_ids"] == evidence
    assert any(step.kind == "verdict" for step in steps)
    assert model.calls == 1


def test_evidence_outside_tool_output_is_rejected_then_accepted(settings, factory, case_with_evidence):
    evidence = case_with_evidence["alert"].evidence_event_ids[:3]
    model = ScriptedModel(
        [
            ModelReply(content="", tool_calls=[verdict_call([999999])]),
            ModelReply(content="", tool_calls=[verdict_call(evidence)]),
        ]
    )
    with factory() as db:
        case = db.get(Case, case_with_evidence["case"].id)
        alert = db.get(Alert, case_with_evidence["alert"].id)
        client = db.get(Client, case.client_id)
        run = db.get(AgentRun, case_with_evidence["run"].id)
        conclusion = run_model_triage(db, settings, case, alert, client, run, model_client=model)
        db.commit()
        steps = list(db.scalars(select(AgentStep).where(AgentStep.run_id == run.id).order_by(AgentStep.seq)))
    assert conclusion["evidence_event_ids"] == evidence
    rejected = [
        step
        for step in steps
        if step.kind == "tool_result" and "999999" in json.dumps(step.payload or {})
    ]
    assert rejected, "the rejected submission should be recorded with its issue"
    assert "was not seen in the alert" in json.dumps(rejected[0].payload)
    assert model.calls == 2


def test_tool_budget_forces_a_verdict_and_fails_honestly(settings, factory, case_with_evidence):
    settings.config.model.max_tool_calls = 2
    model = ScriptedModel([ModelReply(content="", tool_calls=[search_call()])])
    with factory() as db:
        case = db.get(Case, case_with_evidence["case"].id)
        alert = db.get(Alert, case_with_evidence["alert"].id)
        client = db.get(Client, case.client_id)
        run = db.get(AgentRun, case_with_evidence["run"].id)
        with pytest.raises(AgentFailure):
            run_model_triage(db, settings, case, alert, client, run, model_client=model)
        db.rollback()
    assert model.calls >= 3
    assert any("tool" in json.dumps(message).lower() for message in model.messages[-1])


def test_model_that_stops_calling_tools_raises(settings, factory, case_with_evidence):
    model = ScriptedModel([ModelReply(content="I think it is probably fine.", tool_calls=[])])
    with factory() as db:
        case = db.get(Case, case_with_evidence["case"].id)
        alert = db.get(Alert, case_with_evidence["alert"].id)
        client = db.get(Client, case.client_id)
        run = db.get(AgentRun, case_with_evidence["run"].id)
        with pytest.raises(AgentFailure, match="submit_verdict"):
            run_model_triage(db, settings, case, alert, client, run, model_client=model)
        db.rollback()


def test_prose_answer_falls_back_to_a_constrained_json_verdict(settings, factory, case_with_evidence):
    evidence = case_with_evidence["alert"].evidence_event_ids[:3]
    verdict_json = verdict_call(evidence).arguments
    model = ScriptedModel(
        [
            ModelReply(content="It looks like a brute force followed by a successful login.", tool_calls=[]),
            ModelReply(content=verdict_json, tool_calls=[]),
        ]
    )
    with factory() as db:
        case = db.get(Case, case_with_evidence["case"].id)
        alert = db.get(Alert, case_with_evidence["alert"].id)
        client = db.get(Client, case.client_id)
        run = db.get(AgentRun, case_with_evidence["run"].id)
        conclusion = run_model_triage(db, settings, case, alert, client, run, model_client=model)
        db.commit()
        steps = list(db.scalars(select(AgentStep).where(AgentStep.run_id == run.id).order_by(AgentStep.seq)))
    assert conclusion["verdict"] == "true_positive"
    assert model.calls == 2
    assert model.formats[0] is None
    assert model.formats[1] == {"type": "json_object", "schema": VERDICT_SCHEMA}
    verdict_steps = [step for step in steps if step.kind == "verdict"]
    assert verdict_steps and verdict_steps[0].payload["constrained_json"] is True

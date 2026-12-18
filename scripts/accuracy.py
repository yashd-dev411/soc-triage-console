"""Accuracy harness: load the sample bundle into a throwaway database, triage every
case, and compare the outcome with the planted ground truth.

    python scripts/accuracy.py                 # deterministic fallback investigator
    python scripts/accuracy.py --mode auto     # LLM agent when the endpoint is up
    python scripts/accuracy.py --write ACCURACY.md

The database is a temporary SQLite file; the workspace database is untouched.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sqlalchemy import select  # noqa: E402

from app.config import load_config  # noqa: E402
from app.db import init_db, make_engine, make_session_factory  # noqa: E402
from app.models import AgentRun, Alert, Case, Client, Event  # noqa: E402
from app.services.reputation import ensure_reputation_seeded  # noqa: E402
from app.services.sample import load_sample  # noqa: E402
from app.services.triage import triage_case  # noqa: E402


def run(mode: str) -> dict:
    settings = load_config()
    db_path = Path(tempfile.gettempdir()) / f"cehpoint-accuracy-{os.getpid()}.db"
    db_path.unlink(missing_ok=True)
    settings.config.database.url = f"sqlite:///{db_path}"
    engine = make_engine(settings.config.database.url)
    init_db(engine)
    factory = make_session_factory(engine)

    with factory() as db:
        ensure_reputation_seeded(db, settings.root / "data" / "ip_reputation.csv")
        db.commit()

    loaded = load_sample(settings, factory, directory=settings.root / "data" / "sample", actor="accuracy")

    with factory() as db:
        case_ids = list(db.scalars(select(Case.id).order_by(Case.id)))
    triage_errors = []
    for case_id in case_ids:
        try:
            triage_case(settings, factory, case_id, mode=mode)
        except Exception as exc:  # report, do not hide
            triage_errors.append({"case_id": case_id, "error": f"{type(exc).__name__}: {exc}"})

    ground_truth = json.loads((settings.root / "data" / "sample" / "ground_truth.json").read_text(encoding="utf-8"))
    rows = []
    with factory() as db:
        clients = {client.slug: client for client in db.scalars(select(Client))}
        events_by_id = {event.id: event for event in db.scalars(select(Event))}
        for incident in ground_truth["incidents"]:
            client = clients.get(incident["client"])
            alert = None
            case = None
            run_row = None
            cited_uids: list[str] = []
            if client:
                alert = db.scalar(
                    select(Alert).where(
                        Alert.client_id == client.id,
                        Alert.rule_id == incident["expected_rule"],
                    )
                )
            if alert:
                case = db.scalar(select(Case).where(Case.alert_id == alert.id))
            if case:
                run_row = db.scalar(
                    select(AgentRun).where(AgentRun.case_id == case.id).order_by(AgentRun.id.desc())
                )
                if run_row and run_row.conclusion:
                    cited = run_row.conclusion.get("evidence_ids") or run_row.conclusion.get("evidence_event_ids") or []
                    for event_id in cited:
                        event = events_by_id.get(int(event_id)) if str(event_id).isdigit() else None
                        if event:
                            cited_uids.append(event.event_uid)
            planted = set(incident["planted_uids"])
            matched = planted.intersection(cited_uids)
            rows.append(
                {
                    "id": incident["id"],
                    "title": incident["title"],
                    "client": incident["client"],
                    "expected_rule": incident["expected_rule"],
                    "expected_verdict": incident["expected_verdict"],
                    "benign": incident.get("benign", False),
                    "alert_fired": alert is not None,
                    "case_ref": case.ref if case else None,
                    "case_id": case.id if case else None,
                    "verdict": (case.suggested_verdict or case.verdict) if case else None,
                    "analyst_verdict": case.verdict if case else None,
                    "confidence": case.suggested_confidence if case else None,
                    "mode": run_row.mode if run_row else None,
                    "status": run_row.status if run_row else None,
                    "cited_total": len(cited_uids),
                    "planted_total": len(planted),
                    "planted_cited": len(matched),
                    "planted_recall": round(len(matched) / len(planted), 3) if planted else None,
                }
            )
        extra_alerts = []
        mapped_alerts = {row["case_ref"] for row in rows if row["case_ref"]}
        for alert, client in db.execute(select(Alert, Client).join(Client, Client.id == Alert.client_id)):
            case = db.scalar(select(Case).where(Case.alert_id == alert.id))
            if case and case.ref not in mapped_alerts:
                extra_alerts.append(
                    {"client": client.slug, "rule": alert.rule_id, "case": case.ref, "severity": alert.severity}
                )

    detected = [row for row in rows if row["alert_fired"]]
    verdict_hits = [row for row in rows if row["verdict"] == row["expected_verdict"]]
    recalls = [row["planted_recall"] for row in rows if row["planted_recall"] is not None]
    summary = {
        "mode": mode,
        "incidents": len(rows),
        "detected": len(detected),
        "verdict_correct": len(verdict_hits),
        "avg_planted_recall": round(sum(recalls) / len(recalls), 3) if recalls else None,
        "events_loaded": loaded["events_new"],
        "alerts": len(loaded["alert_ids"]),
        "cases": len(case_ids),
        "triage_errors": triage_errors,
        "unmapped_cases": extra_alerts,
        "rows": rows,
        "database": str(db_path),
    }
    return summary


def to_markdown(result: dict) -> str:
    lines = [
        "# Accuracy on the bundled sample",
        "",
        f"Mode: `{result['mode']}` · {result['events_loaded']:,} events · {result['alerts']} detections · "
        f"{result['cases']} cases · planted incidents detected {result['detected']}/{result['incidents']}",
        "",
        "| Incident | Expected | Alert | Case | Agent verdict | Confidence | Planted events cited |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for row in result["rows"]:
        recall = "—" if row["planted_recall"] is None else f"{row['planted_cited']}/{row['planted_total']} ({row['planted_recall']:.0%})"
        lines.append(
            f"| {row['id']} {row['title']} | {row['expected_verdict']} | "
            f"{'yes' if row['alert_fired'] else '**no**'} | {row['case_ref'] or '—'} | "
            f"{row['verdict'] or '—'} | {'—' if row['confidence'] is None else f'{row['confidence']:.0%}'} | {recall} |"
        )
    lines += [
        "",
        f"Verdicts correct: {result['verdict_correct']}/{result['incidents']}. "
        f"Average share of planted events cited: "
        f"{'—' if result['avg_planted_recall'] is None else f'{result['avg_planted_recall']:.0%}'}.",
        "",
    ]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=["auto", "fallback"], default="fallback")
    parser.add_argument("--write", help="Write the markdown table to this path")
    parser.add_argument("--json", help="Write the raw result as JSON")
    args = parser.parse_args()

    result = run(args.mode)
    print(to_markdown(result))
    if result["triage_errors"]:
        print("Triage errors:")
        for entry in result["triage_errors"]:
            print(" ", entry)
    if args.write:
        Path(args.write).write_text(to_markdown(result), encoding="utf-8")
        print(f"Wrote {args.write}")
    if args.json:
        Path(args.json).write_text(json.dumps(result, indent=2), encoding="utf-8")
        print(f"Wrote {args.json}")
    return 0 if result["detected"] == result["incidents"] and not result["triage_errors"] else 1


if __name__ == "__main__":
    sys.exit(main())

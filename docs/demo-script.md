# Demo walkthrough (6–8 minutes)

Audience: a prospect's security lead and one analyst. Goal: they leave believing the
console shortens first-pass triage without hiding its reasoning.

Before you start: `config.yaml` present, database initialised, sample bundle loaded
(`python -m app.cli load-sample`), server running on http://127.0.0.1:8000.
Sign in as the admin. Keep a second tab on the generated report.

| Time | Screen | Say | Do |
| --- | --- | --- | --- |
| 0:00–0:30 | Login | "Self-hosted, no data leaves your network. One binary, one database, one config file." | Sign in. |
| 0:30–1:30 | Dashboard | "This is the shift view: what needs triage now, what has been closed in the last day, and what came in overnight. The queue is sorted by risk, not arrival." | Point at the four counters and the Needs attention table. |
| 1:30–2:15 | Detections | "Rules stay readable and auditable. Every alert keeps the events that made it fire — not a score, the lines." | Open Detections, filter High, open one alert, show the matched events. |
| 2:15–3:30 | Case queue | "Each detection becomes a case with an owner, a state and a decision trail. Filter by untriaged to see what the agent has not answered yet." | Open Cases, filter Triage state = untriaged. |
| 3:30–5:00 | Case detail | "The agent read the alert, pulled related events, checked reputation, and returned a verdict with confidence and citations. The cited events are highlighted down here." | Open the SSH brute-force case. Scroll the assessment, read the summary, point at highlighted cited events. |
| 5:00–5:45 | Trace | "You can audit the reasoning: every tool call, its arguments and its result, in order. No black box between alert and verdict." | Open Full trace from the case, walk two tool steps, show the submitted verdict. |
| 5:45–6:30 | Decision | "The analyst stays in charge. Accept the suggestion, or override with a written reason — both are audited. Closing needs a reason too." | Accept the suggestion (or show the override form fields), show the Activity entry. |
| 6:30–7:15 | Reports | "Every client gets one page per day: what happened, what we decided, how much was triaged, and the agent runs behind it. It prints to PDF as-is." | Open Reports, generate for the sample day, open the HTML, show the severity table and cases. |
| 7:15–8:00 | Health + close | "If the model is down, triage falls back to a deterministic investigator and marks the case for review rather than pretending. Health shows model reachability, database and counts." | Open Health, run Test model endpoint, point at fallback explanation. |

## Questions to expect

**"What stops the agent inventing evidence?"**
Every cited id is checked against the alert's evidence and the tool output the model
actually saw. An invented id is rejected, the reason is recorded, and the loop asks
again. The trace shows the rejection.

**"What if the model is wrong?"**
It produces a suggestion, never a closure. The verdict becomes final only when an
analyst accepts or overrides it, and both the suggestion and the decision are stored.

**"Can we change the rules?"**
Yes — `data/rules/*.yaml`, reloaded on ingest. Thresholds, sequences, severities and
grouping are all in the file; the README documents the syntax.

**"Where does our data go?"**
Nowhere. SQLite (or your Postgres), local files for reports, and a model endpoint you
choose — including a container on the same host.

**"How accurate is it?"**
On the bundled 20,000-event sample with seven planted incidents, the fallback
investigator detects 7/7, gets 7/7 verdicts right, and cites 65% of the planted
evidence events. `scripts/accuracy.py --mode auto` produces the same table for the LLM.

## Reset between demos

```bash
python -m app.cli load-sample        # idempotent; safe on a loaded workspace
```

For a clean slate: stop the server, delete `data/soc.db*`, run
`python -m app.cli init --admin admin` and `python -m app.cli load-sample`.

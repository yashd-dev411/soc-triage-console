<h1 align="center">SOC Triage Console</h1>

<p align="center">
  A self-hosted, installable agentic SOC triage console for small offices.<br>
  It ingests Windows and Linux logs, an LLM agent investigates every alert with read-only
  tools, and analysts work evidenced cases in a web console &mdash; with daily reports.
</p>

<p align="center">
  <img alt="Python" src="https://img.shields.io/badge/Python-3.12%2B-3776AB?style=flat-square&logo=python&logoColor=white">
  <img alt="FastAPI" src="https://img.shields.io/badge/FastAPI-backend-051222?style=flat-square&logo=fastapi&logoColor=white">
  <img alt="SQLite" src="https://img.shields.io/badge/database-SQLite-003B57?style=flat-square&logo=sqlite&logoColor=white">
  <img alt="Docker" src="https://img.shields.io/badge/deploy-Docker-2496ED?style=flat-square&logo=docker&logoColor=white">
  <img alt="Tests" src="https://img.shields.io/badge/tests-34%20passing-2ea44f?style=flat-square">
  <img alt="License" src="https://img.shields.io/badge/license-MIT-green?style=flat-square">
</p>

> **Runs fully offline.** The model is a local open-weights model (or the built-in deterministic fallback), so no log leaves the client machine. The analyst stays in charge: the agent proposes, the human decides.

---

## What it does

- **Ingest** Linux auth/syslog and Windows Security logs (JSON lines or XML export),
  deduplicated per source by event UID, with parse errors recorded per run.
- **Detect** with readable YAML rules: thresholds, sequences (failures then success),
  field matching and severity. Every alert stores the event ids that made it fire.
- **Case workflow**: open → triage → accept or override → comment → assign → close or
  reopen, with an immutable audit trail of who changed what.
- **Agent triage**: a bounded tool loop (`search_logs`, `get_event`, `ip_reputation`,
  `process_tree`, `past_cases`) that must finish with `submit_verdict`. Every cited
  event id is validated against what the agent actually saw; invented ids are rejected
  and the run is traced step by step.
- **Honest fallback**: if the model endpoint is down, a deterministic investigator
  builds the verdict from rules, reputation and sequence evidence, and the case is
  marked *needs review* rather than *triaged* — a fallback is a suggestion, not a model
  judgement.
- **Daily reports**: one self-contained, print-ready HTML page per client per day with
  events, detections by severity, cases, verdicts, confidence, agent runs and notes.
  Open it and print to PDF for the client.

## Quick start (Docker)

```bash
cp .env.example .env          # optional: set SOC_MODEL_API_KEY / SOC_PORT
docker compose up -d --build
```

Open http://localhost:8000 and create the administrator on the first-run page.
The `model` service downloads a 1.5B GGUF on first start (about 1 GB); until it is
ready, triage uses the fallback and says so. If you already run Ollama, llama.cpp or
any OpenAI-compatible server, point `model.base_url` in `config.docker.yaml` at it and
remove the `model` service.

```bash
docker compose exec app python -m app.cli load-sample --triage --mode fallback
```

## Quick start (local) — recommended for trying it out

No Docker needed. Requires **Python 3.12 or newer** and **pip**. Everything else installs
into an isolated virtual environment, so it will not touch your system Python.

**What you need before you start**
- Windows 10/11, macOS, or Linux (any recent version).
- Python 3.12+ from [python.org](https://www.python.org/downloads/) (Windows: tick
  **"Add python.exe to PATH"** during install).
- About 1 GB free disk for the sample data (the model is optional for a first run).

### Windows (PowerShell) — step by step

Open **PowerShell** (press `Win`, type `powershell`, hit Enter) and run these lines one at a time. Each line shows what it does.

**1. Go to the folder you unpacked.** Replace the path with yours:
```powershell
cd "$env:USERPROFILE\Downloads\soc-triage-console"
```

**2. Check Python is installed and 3.12+:**
```powershell
python --version
```
You should see something like `Python 3.12.x`. If you get an error or an old version, install Python 3.12+ from python.org and re-run this in a new PowerShell window.

**3. Create an isolated environment and install dependencies** (takes ~1 min):
```powershell
.\install.ps1 -WithSample
```
This one command does everything: creates `.venv`, installs dependencies, initialises the database, loads the 20,000-event sample, and triages the cases with the fallback investigator. If you prefer to do it by hand, see the manual steps below.

**4. Set the admin password (required before opening the console):**
`python -m app.cli reset-password --username admin` prints a new random password
(or pass `--password PW` to set your own).

**5. Start the console:**
```powershell
.\install.ps1 -Start
```
(or, after a manual install: `.\.venv\Scripts\python.exe -m app.cli serve`)

**6. Open the console** at **http://127.0.0.1:8000** and sign in with `admin` and the
password from step 4. If you used `install.ps1 -WithSample` without a password, the
script already printed a generated one once; if you set `$env:SOC_ADMIN_PASSWORD`
beforehand, use that. First-run `/setup` also works when no user exists.

### macOS / Linux — step by step

```bash
cd soc-triage-console
./install.sh --with-sample      # creates venv, installs deps, loads sample, triages
./install.sh --start            # or: .venv/bin/python -m app.cli serve
```

**4. Set the admin password (required before opening the console):**
`python -m app.cli reset-password --username admin` prints a new random password
(or pass `--password PW` to set your own).

**5. Open the console** at **http://127.0.0.1:8000** and sign in with `admin` and the
password from step 4. If the script isn't executable, run `chmod +x install.sh` first.

### Manual install (either OS, if you prefer control)

```bash
# 1. Create and activate a virtual environment
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# Windows cmd:
.venv\Scripts\activate.bat
# macOS / Linux:
source .venv/bin/activate
# (`py -3 -m venv .venv` works too if the Python launcher `py` is installed)

# 2. Install dependencies
pip install -r requirements.txt

# 3. Create config + database + admin (prints a generated password once)
python -m app.cli init --admin admin

# 4. Load the 20,000-event sample and triage it with the fallback
python -m app.cli load-sample --triage --mode fallback

# 5. Run the console
python -m app.cli serve
```

**6. Set the admin password (required before opening the console):**
`python -m app.cli reset-password --username admin` prints a new random password
(or pass `--password PW` to set your own).

**7. Open the console** at **http://127.0.0.1:8000** and sign in with `admin` and the
password from step 6. `init` copies `config.example.yaml` to `config.yaml`, creates
the SQLite database, seeds IP reputation and prints a generated administrator password
once (it is shown only the first time).

> **The model is optional for a first run.** Without a local LLM server, triage uses
> the deterministic fallback and clearly labels each case `fallback` / needs review. To
> use the real agent, run a local OpenAI-compatible server (llama.cpp, Ollama, or the
> bundled Docker `model` service) and point `model.base_url` at it. Note: `pip install
> ollama` is only the Python client — the Ollama **server** is the separate desktop app
> from https://ollama.com/download/windows (then `ollama serve` / `ollama pull <model>`).

### Docker (one command, needs Docker Desktop/engine)

```bash
cp .env.example .env          # optional: set SOC_MODEL_API_KEY / SOC_PORT
docker compose up -d --build
```
Open http://localhost:8000 and create the administrator on the first-run page. The
`model` service downloads a 1.5B GGUF on first start (~1 GB); until it is ready, triage
uses the fallback and says so. If you already run Ollama/llama.cpp, point
`model.base_url` in `config.docker.yaml` at it and remove the `model` service.

**Required before opening the console:** from inside the container run
`docker compose exec app python -m app.cli reset-password --username admin`, which
prints a new random password (or pass `--password PW` to set your own). Sign in with
`admin` and that password.

```bash
docker compose exec app python -m app.cli load-sample --triage --mode fallback
```

### If something goes wrong (Windows)

| Symptom | Fix |
| --- | --- |
| `python is not recognized` | Reinstall Python 3.12+ from python.org and tick "Add to PATH"; open a new terminal. |
| `running scripts is disabled on this system` | Run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` in the same PowerShell window, then retry `.\install.ps1`. |
| `pip` errors / no internet | The install needs internet once to fetch packages. After that the app runs offline. |
| Port 8000 already in use | Stop the other app, or set a port: `$env:SOC_PORT=8080` then `python -m app.cli serve`. |
| Login rejected | Run `python -m app.cli reset-password --username admin` (prints a random password, or pass `--password PW` to set your own). |
| No cases after loading | Open the Ingest page and read the run row: parse errors, duplicates, or a rule pack that did not load are reported there. |

### Uninstall

Stop the server (`Ctrl+C` in its terminal), then delete the project folder. The
virtual environment and database live inside it, so nothing else is affected.

## Using the sample bundle

`data/sample` holds **20,000 events** for two fictional clients, generated with seed 7:

| Client | Events | Sources |
| --- | --- | --- |
| Northwind Logistics (`northwind`) | 14,006 | Linux auth, syslog, Windows Security |
| Riverside Clinic (`riverside`) | 5,994 | Linux auth, syslog, Windows Security |

Seven incidents are planted, including one benign authorised internal scanner:

| Incident | Rule | Expected |
| --- | --- | --- |
| SSH brute force then a successful login | `lnx-ssh-bruteforce-success` | true positive |
| Windows brute force then a logon | `win-bruteforce-success` | true positive |
| Account added to local Administrators | `win-admin-group-add` | true positive |
| Word spawns hidden encoded PowerShell | `win-suspicious-powershell` | true positive |
| New Linux account with sudo rights | `lnx-new-sudo-user` | true positive |
| Windows Security log cleared | `win-audit-log-cleared` | true positive |
| Internal vulnerability scanner failures | `win-failed-logon-threshold` | false positive |

Measured on this build with the fallback investigator: **7/7 incidents detected,
7/7 verdicts correct, 65% of planted evidence events cited** (the fallback cites the
first 12 evidence events per case by design). A second measurement through the live
model (qwen2.5-1.5b via llama.cpp) detected 7/7 with 6/7 verdicts correct in one run
and 7/7 in another — small models vary run to run; the fallback table is the
reproducible baseline. Full tables and the explained miss in [ACCURACY.md](ACCURACY.md).

## Model configuration

Any OpenAI-compatible chat-completions endpoint works (llama.cpp server, Ollama,
vLLM, LM Studio, a gateway):

```yaml
model:
  base_url: http://127.0.0.1:8080/v1
  name: qwen2.5-1.5b-instruct
  api_key: ${SOC_MODEL_API_KEY}   # optional
  max_tool_calls: 6
  max_run_seconds: 240
```

The endpoint must support tool/function calling. `POST /health/check-model` on the
Health page probes it and lists the models it reports.

## Rules

Rules live in `data/rules/*.yaml` and are reloaded per ingest. A rule names the event
fields it needs, an operator and a window:

```yaml
- id: lnx-ssh-bruteforce-success
  title: SSH brute force followed by a successful login
  severity: high
  match:
    event_code: [sshd.failed_password]
  threshold:
    count: 5
    window_minutes: 20
    group_by: source_ip
  sequence:
    then:
      event_code: [sshd.accepted_password]
      window_minutes: 20
      group_by: source_ip
```

Supported operators include equality, lists, `contains`, `regex`, `gt/gte/lt/lte`,
`exists` and `in_cidr`. Threshold and sequence alerts keep the evidence events; a
sequence fires only when both halves happen inside their windows.

## How a triage run works

1. The case, alert evidence and client context go into a system prompt with hard rules:
   use the tools, cite only ids you saw, finish with `submit_verdict`.
2. The agent may call at most `model.max_tool_calls` read-only tools; every call and
   result is stored as a step on the run.
3. `submit_verdict` is validated: verdict in the allowed set, confidence in 0–1,
   evidence ids present in the alert or in tool output. Invalid submissions are sent
   back with the reason and the loop continues.
4. The verdict becomes a *suggestion* on the case; an analyst accepts or overrides it.
   The case keeps both the suggestion and the decision, plus the full trace at
   `/runs/{id}`.

The fallback follows the same evidence contract but decides from rule semantics, IP
reputation and sequence timing; its runs are labelled `fallback` and leave the case in
the review queue.

## Daily reports

Reports → pick a day and a client → **Generate**. The file lands in
`reports/generated/{client-slug}-{YYYY-MM-DD}.html`, is listed in the console, and
regenerating the same day overwrites it. Times use the configured timezone
(`app.timezone`), days are local days.

```bash
python -m app.cli report --day 2026-12-10 --client northwind
```

## Command line

```text
python -m app.cli init [--admin NAME] [--password PW] [--no-admin]
python -m app.cli create-user --username NAME [--role analyst|admin]
python -m app.cli reset-password --username NAME
python -m app.cli generate-sample [--seed 7] [--events 20000]
python -m app.cli load-sample [--triage] [--mode auto|fallback]
python -m app.cli triage [--case INC-001] [--all] [--mode auto|fallback]
python -m app.cli report [--day YYYY-MM-DD] [--client slug|all]
python -m app.cli status
python -m app.cli serve [--host H] [--port P]
python -m app.cli build-release
```

`scripts/accuracy.py` replays the sample in a throwaway database and prints the
ground-truth table; `--write ACCURACY.md` regenerates the file above.

## Configuration

One YAML file, `config.yaml` (see `config.example.yaml` and `config.docker.yaml`).
Environment variables can be referenced as `${NAME}` inside string values, so secrets
need not be written to disk. Keys that matter most:

| Key | Meaning |
| --- | --- |
| `app.host`, `app.port` | bind address; default `127.0.0.1:8000` |
| `app.timezone` | IANA zone used for display, report days and log parsing |
| `app.secure_cookies` | set true behind HTTPS |
| `database.url` | `sqlite:///…` or `postgresql://…` |
| `ingest.upload_max_mb` | upload limit |
| `ingest.auto_triage` | triage new cases automatically after ingest |
| `triage.confidence_review_below` | confidence below which the UI asks for review |
| `model.*` | endpoint, model name, budgets, timeouts |

Any setting can also be passed through the CLI where it makes sense (`--host`,
`--port`, `--config`).

## Security posture

- Server-side sessions in the database, HttpOnly + SameSite=Lax cookies, scrypt password
  hashes, CSRF token on every POST, login rate limiting per IP + username.
- Strict CSP (no inline scripts or styles), no external fonts or assets, no telemetry.
- Read-only agent tools: the model cannot write to the database, run commands or
  reach the network beyond the configured model endpoint.
- Log uploads are size-limited and parsed as text; stored XSS is prevented by Jinja
  autoescaping and the CSP.
- Binds to loopback by default. Put it behind a TLS reverse proxy before exposing it.

## Testing

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

Covers Linux/Windows parsers, rule thresholds/sequences/narrowing, deduplication, the
agent loop with a scripted model (valid verdict, rejected evidence, tool budget, model
that stops calling tools), authentication and CSRF, the case workflow, report
generation, and the full 20,000-event sample load with fallback triage.

## Layout

```text
app/
  ingest/      parsers, rule engine, ingest service
  agent/       tool specs, model client, bounded loop, deterministic fallback
  services/    cases, triage orchestration, reporting, sample loader, reputation
  web/         routes (auth, dashboard, alerts, cases, ingest, reports, system)
  templates/   Jinja pages and the standalone report template
  static/      one stylesheet, one small progressive-enhancement script
data/
  rules/core.yaml        detection rules
  ip_reputation.csv      local reputation seed
  sample/                20,000 events + manifest + ground truth
scripts/                 sample regeneration, loader, accuracy harness
reports/generated/       daily client reports (gitignored)
docs/demo-script.md      timed walkthrough
```

## Troubleshooting

- **Model test fails** — the endpoint needs `/v1/chat/completions` and tool calling.
  Check `curl http://HOST:8080/v1/models`. Until it works, triage uses the fallback.
- **No cases after ingest** — look at the ingest run row: parse errors, duplicates, or
  a rule pack that did not load are all reported there.
- **Report file missing** — reports are written under `reports.generated`; the console
  stores a relative path, so keep the workspace folder intact.
- **Locked database on Windows** — stop the server before moving `data/soc.db*`.

## License

This project is released under the **MIT License**. See [LICENSE](LICENSE) for the full text.

Copyright (c) 2026 Yash Deshmukh

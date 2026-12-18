# Changelog

## Unreleased — "Depth Stage" interface

- New design language: near-black graphite, one cyan signal, editorial display
  type, a 4px spacing scale, 28px stage panels and pill controls; a full light
  theme with the accent re-inked to keep text contrast above 4.5:1.
- A hand-written WebGL ribbon field (`app/static/stage.js`) lights the sign-in
  screen and the dashboard hero: perspective rings with specular highlights,
  pointer parallax, a static frame under `prefers-reduced-motion`, and a CSS
  fallback when WebGL is unavailable.
- Sign-in recomposed as a lit stage — oversized headline, pill chip and product
  facts beside a glass card; the dashboard opens on a focal readout (open cases,
  high/critical share) with the queue layered behind it.
- Queue, detections, ingest, reports and settings tables become stacked ledgers
  under 880px, so no screen scrolls sideways; severity and triage state carry a
  colour and a dot, and every control has hover, focus, active, disabled and busy
  states.
- Generated client reports load `app/static/report.css` instead of inline styles,
  so the CSP no longer strips the printed report's layout.
- Fixes: sidebar case badge is populated, the configured timezone renders instead
  of an empty bracket, and the mobile drawer locks the page and closes on Escape.

## 1.0.0 — 2026-12-13

First complete release.

**Ingest**
- Linux auth/syslog and Windows Security parsers (JSON lines and XML), per-source UID
  deduplication, parse error sampling, ingest run history.
- Field upload with size limit and per-client isolation.

**Detection**
- YAML rule pack with thresholds, sequences, field operators and severity.
- Alerts keep evidence event ids; repeated ingest does not duplicate alerts.
- Nine core rules covering SSH and Windows brute force, admin group changes,
  suspicious PowerShell, new sudo users, audit log clearing and logon thresholds.

**Agent triage**
- Bounded tool loop against any OpenAI-compatible endpoint with tool calling.
- Six tools: search logs, fetch event, IP reputation, process tree, past cases.
- Evidence validation: cited ids must have been seen; invalid submissions bounce back.
- Full step trace per run with tokens, duration and tool arguments.
- Deterministic fallback when the model is unreachable, labelled as a suggestion and
  left in the review queue rather than presented as a model verdict.

**Console**
- Dashboard, detection queue, case queue with filters, case detail with evidence and
  agent trace, ingest, reports, health and admin settings.
- Accept/override verdicts, close/reopen with reasons, assignment, comments and audit.
- Server-side sessions, scrypt hashes, CSRF on every POST, login rate limiting, CSP.

**Reports**
- Daily per-client HTML report with severity breakdown, cases, verdicts, triage
  coverage, agent runs and analyst notes; print-to-PDF ready.

**Sample and accuracy**
- 20,000-event sample for two clients with seven planted incidents and ground truth.
- `scripts/accuracy.py` measures detection, verdicts and planted-evidence recall;
  1.0.0 measures 7/7 detections, 7/7 verdicts, 65% planted-evidence recall with the
  fallback investigator.

**Packaging**
- Dockerfile (non-root), docker compose with an optional local llama.cpp model,
  `install.sh` and `install.ps1`, release zip builder.
- 33 automated tests.

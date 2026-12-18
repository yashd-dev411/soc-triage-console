# Accuracy on the bundled sample

Measured two ways on the same bundled sample (20,000 events, 7 planted incidents):

1. **Fallback investigator** (primary) — deterministic, part of the test suite,
   reproducible anywhere with no model running.
2. **Live model** (secondary) — qwen2.5-1.5b-instruct served by llama.cpp in
   Docker, measured in a single run. Small models vary run to run, so this table
   is a sample, not a fixed number.

Reproduce either one:

```
python scripts/accuracy.py --mode fallback    # no model needed, deterministic
python scripts/accuracy.py --mode auto        # needs docker compose up -d model
```

## 1. Fallback investigator

Mode: `fallback` · 20,000 events · 7 detections · 7 cases · planted incidents detected 7/7

| Incident | Expected | Alert | Case | Agent verdict | Confidence | Planted events cited |
| --- | --- | --- | --- | --- | --- | --- |
| INC-001 SSH brute force followed by a successful login | true_positive | yes | CASE-00001 | true_positive | 85% | 12/14 (86%) |
| INC-002 Windows brute force followed by a successful logon | true_positive | yes | CASE-00002 | true_positive | 85% | 10/10 (100%) |
| INC-003 New account added to local Administrators | true_positive | yes | CASE-00004 | true_positive | 80% | 1/2 (50%) |
| INC-004 Word spawned hidden encoded PowerShell that downloads a script | true_positive | yes | CASE-00005 | true_positive | 75% | 1/2 (50%) |
| INC-005 New Linux account created with sudo rights | true_positive | yes | CASE-00006 | true_positive | 80% | 1/3 (33%) |
| INC-006 Windows Security log cleared | true_positive | yes | CASE-00007 | true_positive | 90% | 1/2 (50%) |
| INC-007 Internal vulnerability scanner produced repeated logon failures | false_positive | yes | CASE-00003 | false_positive | 80% | 10/12 (83%) |

Verdicts correct: 7/7. Average share of planted events cited: 65%.

## 2. Live model (qwen2.5-1.5b-instruct via llama.cpp)

One run, mode `auto` · 20,000 events · 7 detections · 7 cases · all 7 verdicts
produced by the model (no fallback takeover) · planted incidents detected 7/7

| Incident | Expected | Alert | Case | Agent verdict | Confidence | Planted events cited | Run time |
| --- | --- | --- | --- | --- | --- | --- | --- |
| INC-001 SSH brute force followed by a successful login | true_positive | yes | CASE-00001 | true_positive | 95% | 12/14 (86%) | 52 s |
| INC-002 Windows brute force followed by a successful logon | true_positive | yes | CASE-00002 | true_positive | 95% | 10/10 (100%) | 67 s |
| INC-003 New account added to local Administrators | true_positive | yes | CASE-00004 | true_positive | 100% | 1/2 (50%) | 62 s |
| INC-004 Word spawned hidden encoded PowerShell that downloads a script | true_positive | yes | CASE-00005 | true_positive | 90% | 1/2 (50%) | 33 s |
| INC-005 New Linux account created with sudo rights | true_positive | yes | CASE-00006 | needs_investigation | 50% | 1/3 (33%) | 32 s |
| INC-006 Windows Security log cleared | true_positive | yes | CASE-00007 | true_positive | 100% | 1/2 (50%) | 35 s |
| INC-007 Internal vulnerability scanner produced repeated logon failures | false_positive | yes | CASE-00003 | false_positive | 90% | 10/12 (83%) | 35 s |

Verdicts correct: 6/7 (86%). Average share of planted events cited: 65%.

### The one miss, explained

INC-005 came back `needs_investigation` (50%) instead of `true_positive`. The
agent called `search_logs`, found only the single `usermod` event adding
`backupops` to the `sudo` group, and concluded it lacked context to say the
change was unapproved — it cited 1 of the 3 planted events. This is a
conservative miss: the system escalated to a human analyst rather than
guessing, which is the behaviour you want from a triage assistant when
evidence is thin; scored strictly against the expected verdict it counts as
incorrect.

### Run-to-run variation

A second live run of the same command in the same environment returned 7/7
(INC-005 as `true_positive` at 80%). Detection was 7/7 in both runs; verdict
accuracy varies between 6/7 and 7/7 with this 1.5B model. The fallback table
above is the reproducible baseline; the live numbers are indicative.

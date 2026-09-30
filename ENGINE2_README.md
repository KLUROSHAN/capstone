# Engine 2 — Differential Security Scanning Under Load

Capstone Project · Batch 10 · Cyber Security and Blockchain Technology
IDs 2300032271 / 2300033115 / 2300033039 / 2300080173
Mentor: Dr. Ganga Rama Koteswara Rao (Emp ID 6274)

---

## The contribution in one sentence

Every security scanner tests a website while it is **idle**. Engine 2 runs the
same probe suite while the target is at its **breaking point**, and the
difference between the two responses is the finding.

## Why that matters

An application under stress is a different application. Connection pools run
dry, timeouts fire, error handlers are bypassed, caches work harder and log
buffers overflow. Under those conditions some systems stop checking
authorisation, start returning stack traces, quietly drop security headers,
stop enforcing rate limits, and stop recording what happened.

**None of that is visible to a scanner that tests an idle target** — and that is
every scanner on the market, because load testing and security testing are
separate tools that never run at the same time.

---

## Verified results

Measured against a target whose flaws are published in advance, so detection is
scored rather than asserted:

```
Static flaws         13/13 detected   (100%)
Load-induced flaws    5/5  detected   (100%)
Overall              18/18 detected   (100%)
False positives       0
```

```
87 tests passing
```

The five load-induced flaws are the ones no conventional scanner can reach.

---

## Run it

```bash
pip install fastapi uvicorn httpx pytest

# terminal 1 - the deliberately vulnerable target
python3 targets/vulnerable_app.py

# terminal 2
python3 -m pytest        # 87 passing
python3 run_scan.py      # the five-phase scan + ground-truth scoring
```

### Scanning a target of your own

```bash
# safe: ordinary requests only, generates NO load
python3 scan_url.py https://your-app.example

# authenticated: unlocks the six checks that need a session
python3 scan_url.py https://your-app.example --low-priv-token "<token>"

# full differential: GENERATES LOAD, asks for confirmation first
python3 scan_url.py https://your-app.example --with-load --concurrency 6
```

Static mode is the default deliberately. Generating load against a live system
can take a small instance offline, and some hosting providers treat sustained
load as abuse - so `--with-load` must be asked for, and it prompts before
running. Only ever point this at a system you own or have written permission to
test.

Everything runs on `127.0.0.1`. No internet, no credentials, no third-party
service, nothing that can fail live.

---

## How a scan works

```
1 DISCOVER   read the target's own JavaScript to map its API surface
2 BASELINE   run the probe suite against the idle target
3 STRESS     drive the target to its breaking point and hold it there
4 PROBE      run the identical suite while it is struggling
5 RECOVER    remove the load, probe once more
```

**Phase 5 is the control.** If the anomaly seen in phase 4 disappears once load
is removed, the load caused it. Without that step, a reviewer is entitled to ask
whether the difference was simply chance — and would be right.

Phase 3 is driven by **Engine 1**. Engine 2 does not reimplement load
generation; it uses the load engine as an instrument. That is the integration
point between the two halves of the project.

---

## What it detects

### Load-induced — the contribution

| Finding | OWASP 2025 | Severity |
|---|---|---|
| Authorisation fails open under load | A01 Broken Access Control | Critical |
| Internal detail leaked, or leak worsens, under load | A10 Mishandling of Exceptional Conditions | High |
| Rate limiting stops being enforced under load | A07 Authentication Failures | High |
| Security events stop being logged under load | A09 Logging and Alerting Failures | High |
| Security headers dropped under load | A02 Security Misconfiguration | Medium |
| Endpoint fails under load | A10 | Low |

### Static — baseline completeness

Missing security headers (CSP, HSTS, X-Frame-Options, X-Content-Type-Options) ·
insecure cookie flags · over-permissive CORS · version disclosure · directory
listing · dangerous HTTP methods · verbose errors · exposed source maps ·
secrets hard-coded in the client bundle · internal endpoints named in the
bundle · unauthenticated API access · client-supplied privilege fields

---

## Architecture

```
app/security/
  models.py      Probe (what to send) · Observation (what came back) · Finding (what it means)
  probes.py      the catalogue - declarative data, not code
  discovery.py   bundle analysis: endpoints + credentials
  runner.py      executes probes, records observations faithfully
  differ.py      the verdict rules            <-- the contribution
  scan.py        five-phase orchestration (static mode stops after phase 2)
  jobs.py        background job management
  api.py         FastAPI routes
targets/
  vulnerable_app.py   ground-truth target with published planted flaws
tests/                87 tests
run_scan.py           demonstration + evaluation harness
scan_url.py           CLI for scanning your own targets
```

**Why three objects.** A probe knows nothing about severity; an observation
knows nothing about verdicts. Every rule lives in `differ.py`, which means the
entire rule set is a pure function — and therefore testable with synthetic
observations, no network, no target and no load generator. That is why 83 tests
run in under five seconds.

---

## Integration into the existing backend

Copy `app/security/` into `backend/app/`, then add two lines to `main.py`:

```python
from .security.api import router as security_router
app.include_router(security_router)
```

New endpoints, deliberately mirroring the existing load-test API so the frontend
polls both engines identically:

```
POST /api/scan              start a scan
GET  /api/scan/{id}         status + findings
GET  /api/scans             list scans
```

---

## Four design decisions worth defending

**1. Classification, not byte comparison.**
Response bodies differ between any two requests — timestamps, ordering, session
ids. Comparing raw bodies would flag noise on every probe. Each observation is
reduced to a small set of security-relevant facts, and only a change in *those*
is reported.

**2. Leak severity is a set, not a boolean.**
An endpoint that returns a tidy error message when idle and a full traceback
with database credentials under load has escalated. A simple "does it leak?"
flag scores both states as `True` and reports nothing. Comparing the *kinds* of
detail leaked catches the escalation.

**3. Strong patterns are not filtered by weak heuristics.**
Secret detection skips the placeholder filter for provider-specific key shapes.
An earlier version applied it everywhere and silently discarded any value
containing the word "example" — including real key formats. A rare false
positive is cheap to dismiss; a missed live key is not.

**4. Findings are merged by root cause.**
A single middleware bug affecting twenty endpoints produced twenty identical
entries, which buried the critical findings under repetition and misrepresented
one defect as twenty. Findings are now grouped by rule and list every affected
endpoint instead.

**5. Failures are observations, not errors.**
A probe that times out under load is *data*. The runner records the failure
rather than raising, because discarding it would discard the finding.

---

## Defects found during development

Each was caught by a failing test, and each is a real lesson.

| Defect | How it surfaced | Resolution |
|---|---|---|
| Placeholder filter suppressed real credentials | Two secret-detection tests failed | Strong shape patterns bypass the heuristic |
| Leak check missed escalation when the calm response already leaked | 94% detection with one unexplained miss | Compare the set of leaked detail kinds, not a boolean |
| Target never set the headers it was meant to drop | `headers_dropped_load` never fired | A header that is never present cannot be observed to disappear — the target now sets it when idle |
| Sample API keys were the wrong length for their own format | Google key test failed | Regex was correct; the test data was not |
| Result printer assumed every differential finding carried an observation | Crash on the audit-log finding | Handle the counter-based shape explicitly |
| One header bug reported 18 times, burying the critical findings | Full scan output was unreadable | Merge findings by root cause; 38 entries became 22 |

---

## Honest limitations

**Six checks need credentials.** Authorisation, cache separation, JWT handling
and privilege-field checks require two accounts at different privilege levels.
Unauthenticated scanning finds 15 of the 23 checks; this is how every commercial
scanner works, which is why they all offer an authenticated mode.

**The logging check needs log access.** You cannot observe that a log entry is
missing without being able to read the log. Supplying an introspection endpoint
is required, and that is inherent rather than a shortcoming of the design.

**Load-induced behaviour can be genuinely random.** The recovery phase controls
for this and findings report whether behaviour returned to baseline, but
confidence is reported rather than certainty.

**It detects symptoms, not root causes.** "Stack trace under load" says where to
look, not what is wrong.

**A single generator cannot saturate a large target.** That is bandwidth and CPU
physics, plus single-IP rate limiting. The platform is scoped to targets within
one generator's reach and reports when the generator itself is the bottleneck,
rather than reporting a false breaking point.

---

## Safety

Engine 2 sends ordinary requests and observes the responses. It does not exploit
anything, modify data, or attempt damage. Every probe in the catalogue uses a
safe method, and a test enforces that.

**The consent gate is a safety control, not a formality.** The API returns 403
without it, and a test enforces that too, so the interface cannot be driven
around the checkbox in the UI.

**Only test systems you own or are explicitly authorised to test.** Under
stress-testing conditions this matters more, not less — you are deliberately
pushing a system towards failure.

The target in `targets/` is intentionally insecure. Run it on localhost only and
never deploy it anywhere.

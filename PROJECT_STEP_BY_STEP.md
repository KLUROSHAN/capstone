# Intelligent Agentic Platform for Web Load-Capacity Analysis and VAPT
## Complete Step-by-Step Build Guide

**Team:** Batch 10 · **Specialization:** Cyber Security and Blockchain Technology
**Mentor:** Dr. Ganga Rama Koteswara Rao

---

## 0. The project in one picture

A user enters a target (for your demo, a **Metasploitable 2** lab VM). The platform runs two engines:

1. **Load engine** (Locust) — measures how much traffic the target can handle and finds its breaking point.
2. **Security engine** — a **LangGraph agent** that reasons through reconnaissance → vulnerability triage → human-approved actions → report, driving existing tools (Nmap, Nuclei, sqlmap, OWASP ZAP, TLS/header check) underneath.

Everything merges into **one report**: capacity graph + ranked vulnerabilities mapped to OWASP Top 10:2025, each with severity and a plain-English fix. A **human-approval gate** blocks any risky action until you click Approve. The LLM layer is **token-efficient** (it reasons over compact summaries, not raw scanner dumps).

**Data flow:**
`React UI → FastAPI backend → [Locust engine] + [LangGraph security agent → tool adapters] → Aggregator (dedup, severity, OWASP map, remediation) → Report + PDF`

---

## PHASE 0 — Environment setup (your Mac M2, 8GB)

**Goal:** a safe, isolated lab where the attacker tools and the vulnerable target can talk to each other but nothing touches the public internet.

### 0.1 Install the base stack (on macOS)
```bash
# Homebrew packages
brew install --cask multipass          # lightweight Ubuntu VM (terminal-based)
brew install nmap python@3.11 node git
pip3 install --break-system-packages langchain langgraph langchain-openai \
             fastapi uvicorn locust requests python-dotenv
```

### 0.2 Create the attacker Linux box (Ubuntu via Multipass)
```bash
multipass launch --name attacker --cpus 2 --memory 2G --disk 15G
multipass shell attacker
# inside the VM:
sudo apt update && sudo apt install -y nmap sqlmap python3-pip default-jdk
# Nuclei
sudo snap install nuclei      # or download the binary from projectdiscovery
# OWASP ZAP (headless)
sudo snap install zaproxy --classic
pip3 install locust
```

### 0.3 Set up the target: Metasploitable 2
- Download **Metasploitable 2** (a deliberately vulnerable VM image — the standard, legal pentest lab target).
- Run it in **UTM** (Apple-Silicon friendly) or inside your VM tooling, on a **host-only / private network** so it is reachable only from your attacker box, never the internet.
- Note its IP (e.g. `192.168.64.20`). This IP is your "target domain" for every scan.

> **Why Metasploitable 2:** it is legal to attack, has *known* vulnerabilities (so you can measure accuracy), is tiny (fits 8GB easily), and is reproducible for your report/reviewers.

### 0.4 Get an LLM API key
- Create an API key (OpenAI/Anthropic/etc.), put it in a `.env` file. The LLM runs as a remote API call, so it uses **no local RAM** — important on 8GB.

**Milestone 0:** from the attacker VM you can `nmap <metasploitable-ip>` and see open ports.

---

## PHASE 1 — Backend skeleton + target input

**Goal:** a running API that accepts a target and a mandatory authorization flag.

```python
# app.py  (FastAPI)
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
app = FastAPI()

class ScanRequest(BaseModel):
    target: str
    authorized: bool
    credentials: dict | None = None   # optional, advanced

@app.post("/scan")
def start_scan(req: ScanRequest):
    if not req.authorized:
        raise HTTPException(400, "Authorization required before scanning.")
    job_id = enqueue_scan(req)         # background job (Phase 5)
    return {"job_id": job_id, "status": "queued"}
```

Run with `uvicorn app:app --reload`.

**Milestone 1:** `POST /scan` returns a job id; refuses if `authorized` is false.

---

## PHASE 2 — Load engine (Locust) — get the graph first

**Goal:** a self-contained capacity test, independent of everything else.

```python
# locustfile.py
from locust import HttpUser, task, between
class Visitor(HttpUser):
    wait_time = between(1, 3)
    @task
    def home(self): self.client.get("/")
```

Run staged ramps and record throughput / response time / error rate:
```bash
locust -f locustfile.py --host http://<target> \
       --headless -u 1000 -r 100 --run-time 2m --csv results
```
Parse `results_stats.csv`, find the **breaking point** (first stage where error rate or latency crosses your threshold), and render a **users-vs-response** graph (matplotlib or a frontend chart).

**Milestone 2:** you can produce a capacity graph for the target on demand.

---

## PHASE 3 — Security tools as modules (one at a time)

**Goal:** each tool wrapped as a Python function that returns **compact structured JSON** (not raw text — this is the seed of token efficiency). Build in ascending order of complexity.

**3a. TLS + security headers** (quick, high-value)
```python
def check_tls_headers(target) -> dict:
    # use `requests` + `ssl` to inspect cert, protocol, and response headers
    return {"tls": {...}, "missing_headers": ["Content-Security-Policy", ...]}
```

**3b. Nmap** (ports/services)
```python
import subprocess, json
def run_nmap(target) -> dict:
    out = subprocess.run(["nmap","-sV","-oX","-",target], capture_output=True, text=True).stdout
    # parse XML -> compact summary
    return {"open_ports":[{"port":21,"service":"ftp","version":"vsftpd 2.3.4"}, ...]}
```

**3c. Nuclei** (known CVEs / outdated software)
```python
def run_nuclei(target) -> dict:
    out = subprocess.run(["nuclei","-u",target,"-jsonl","-silent"], capture_output=True, text=True).stdout
    return {"cves":[{"id":"CVE-2011-2523","severity":"critical","name":"vsftpd backdoor"}, ...]}
```

**3d. sqlmap** (SQL injection — an *action*, gated later)
```python
def run_sqlmap(url, param) -> dict:
    # sqlmap --batch on a specific parameter; parse result
    return {"injectable": True, "param": param, "dbms": "MySQL"}
```

**3e. OWASP ZAP** (XSS + general web — active scan gated later)
```python
def run_zap_active(url) -> dict:
    # drive ZAP headless via its API; return findings
    return {"xss":[{"url":..., "param":...}], "other":[...]}
```

**Milestone 3:** each tool returns clean JSON when pointed at Metasploitable 2.

---

## PHASE 4 — Turn tools into LangChain tools

**Goal:** make each function callable by the agent.

```python
from langchain_core.tools import tool

@tool
def nmap_scan(target: str) -> dict:
    "Enumerate open ports and service versions on the target."
    return run_nmap(target)

@tool
def nuclei_scan(target: str) -> dict:
    "Check the target for known CVEs and outdated software."
    return run_nuclei(target)

# ...same for tls_headers, sqlmap_test, zap_active_scan
TOOLS = [nmap_scan, nuclei_scan, tls_headers, sqlmap_test, zap_active_scan]
```

**Milestone 4:** the LLM can call any tool and receive structured results.

---

## PHASE 5 — The LangGraph agent (the brain)

**Goal:** replace the fixed pipeline with an adaptive reasoning loop.

**Graph state:**
```python
from typing import TypedDict, List
class State(TypedDict):
    target: str
    recon: dict
    findings: List[dict]
    recommendation: dict | None
    approved: bool
    report: str | None
```

**Nodes:**
```python
def recon_node(s):        # run safe tools: nmap + tls_headers
    s["recon"] = {"nmap": run_nmap(s["target"]), "tls": check_tls_headers(s["target"])}
    return s

def triage_node(s):       # LLM reasons over recon + nuclei, dedups, scores, OWASP-maps
    s["findings"] = llm_triage(s["recon"], run_nuclei(s["target"]))
    return s

def recommend_node(s):    # LLM proposes the next (possibly risky) action
    s["recommendation"] = llm_recommend(s["findings"])   # e.g. "sqlmap on param id"
    return s

def approval_gate(s):     # LangGraph INTERRUPTS here for human Approve/Reject
    return s

def action_node(s):       # runs ONLY the approved tool, then loops back to triage
    if s["approved"]:
        s["findings"].append(run_approved_action(s["recommendation"]))
    return s

def report_node(s):       # LLM writes final ranked report + remediation
    s["report"] = llm_report(s["findings"], s["recon"])
    return s
```

**Wiring with the human-in-the-loop interrupt:**
```python
from langgraph.graph import StateGraph, END
from langgraph.checkpoint.memory import MemorySaver

g = StateGraph(State)
for name, fn in [("recon",recon_node),("triage",triage_node),
                 ("recommend",recommend_node),("approve",approval_gate),
                 ("act",action_node),("report",report_node)]:
    g.add_node(name, fn)
g.set_entry_point("recon")
g.add_edge("recon","triage")
g.add_edge("triage","recommend")
g.add_edge("recommend","approve")
g.add_edge("approve","act")
# loop: after acting, re-triage; stop when no more recommended actions
g.add_conditional_edges("act", lambda s: "triage" if s.get("recommendation") else "report")
g.add_edge("report", END)

app_graph = g.compile(checkpointer=MemorySaver(),
                      interrupt_before=["act"])   # <-- pause before any action
```

**Milestone 5:** running the graph on Metasploitable 2 produces recon → triage → a recommendation, then **pauses** before acting.

---

## PHASE 6 — Human-approval gate wired to the UI

**Goal:** the pause in Phase 5 becomes an Approve/Reject in the browser.

- When the graph interrupts, the backend surfaces `state["recommendation"]` to the React UI.
- The user clicks **Approve** or **Reject**.
- Backend resumes the graph with `approved = True/False`:
```python
app_graph.update_state(config, {"approved": user_choice})
app_graph.invoke(None, config)   # resume from the interrupt
```

> This is your safety mechanism: **the agent never runs an exploit (sqlmap/ZAP active/Metasploit) without an explicit human click.** Keep it mandatory.

**Milestone 6:** end-to-end, human-gated scan of Metasploitable 2 from the browser.

---

## PHASE 7 — Token-efficiency layer

**Goal:** make the LLM cheap and fast (a measurable contribution).

- **Summarize before sending:** feed the LLM compact JSON ("3 ports, 2 CVEs, 1 injectable param"), never raw scanner output.
- **Model tiering:** small/cheap model for triage & recommendation; stronger model only for the final report.
- **State, not history:** LangGraph keeps state, so each call gets only the relevant slice — don't resend the whole transcript.
- **Structured output / function-calling:** force compact JSON responses.
- **De-dup first:** merge duplicate findings in code before the LLM sees them.
- **Measure it:** log tokens-per-scan and report it as a metric in your paper.

**Milestone 7:** average tokens per full scan recorded and reduced.

---

## PHASE 8 — Aggregation, scoring, report, PDF

**Goal:** one clean, ranked deliverable.

- **De-duplicate** by fingerprint (same weakness from multiple tools → one entry).
- **Severity** = Critical/High/Medium/Low from CVSS + tool confidence + cross-tool corroboration + confirmed exploitation.
- **OWASP map:** SQLi/XSS → A05 Injection · open ports/headers → A02 Misconfiguration · weak TLS → A04 Crypto · CVEs/outdated → A03 Supply Chain.
- **Remediation:** LLM writes the plain-English fix (constrained to the finding's evidence).
- **Merge** with the Locust capacity graph.
- **Export PDF.**

**Milestone 8:** a single ranked report page + PDF export.

---

## PHASE 9 — Frontend (React)

**Goal:** the whole thing behind one screen.

- Input: target + **mandatory authorization checkbox** + optional credentials.
- Live progress feed (recon done, triage done, awaiting approval…).
- **Approval card** with Approve/Reject for each recommended action.
- Final report: capacity graph + ranked vulnerability table + severity + OWASP tag + remediation, with **Download PDF**.

**Milestone 9:** demo-ready dashboard.

---

## PHASE 10 — Evaluation (for the paper)

**Goal:** real numbers.

- Because Metasploitable 2 has **known** vulnerabilities, compute **precision, recall, F-measure** of your security engine against that ground truth.
- Record the **load breaking point** and the users-vs-response curve.
- Record **tokens-per-scan** (efficiency) and number of human approvals required.
- Fill these into Tables II/III of your IEEE paper (replacing the illustrative placeholders).

**Milestone 10:** measured results ready for submission.

---

## PHASE 11 — Safety, ethics, and polish

- Authorization gate mandatory; default to **public-page / lab-only** scope.
- Never let the agent act without human approval.
- Log every action for auditability.
- Document that automated findings are triaged by a human before trust (limits of automation).

---

## Suggested timeline (capstone-friendly)

| Weeks | Work |
|---|---|
| 1 | Phase 0–1: lab setup + backend skeleton |
| 2 | Phase 2: load engine + graph |
| 3–4 | Phase 3: five security tools as JSON modules |
| 5 | Phase 4–5: LangChain tools + LangGraph agent |
| 6 | Phase 6: human-approval gate + UI wiring |
| 7 | Phase 7–8: token efficiency + report/PDF |
| 8 | Phase 9: React dashboard |
| 9 | Phase 10: evaluation on Metasploitable 2 |
| 10 | Phase 11 + paper results + demo polish |

---

## Tech stack summary

- **Frontend:** React
- **Backend:** Python, FastAPI, background jobs
- **Agent:** LangChain + LangGraph (+ LLM API)
- **Security tools:** Nmap, Nuclei, sqlmap, OWASP ZAP, TLS/header check
- **Load:** Locust
- **Target:** Metasploitable 2 (isolated lab network)
- **Dev environment:** Multipass Ubuntu on Mac M2 (LLM via API → no local RAM cost)

---

## Golden rule of build order

Always keep something working. Deterministic pipeline first (Phases 1–4), *then* wrap it in the agent (Phases 5–6), *then* optimize (Phase 7) and polish (Phases 8–9). If the agent ever misbehaves, you can still fall back to the plain pipeline for your demo.

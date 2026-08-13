# Capstone Platform — Engine 1: Load & Performance

Ramp virtual users against a website you're authorized to test, find its
**breaking point**, and read the **capacity curve** (latency / error rate /
throughput vs. concurrent users). This is Engine 1 of the larger platform
described in `IMPLEMENTATION_PLAN.txt`; the security engine (Engine 2) and the
merged report come later.

## What it does

- Single **domain/URL input** + a **mandatory authorization checkbox** (consent
  gate, enforced on both the UI and the API).
- Runs a **real Locust** load test as a **background job** with a staged user
  ramp (default `10 → 25 → 50 → 100 → 200`, configurable).
- Streams **live results** while the test runs (progress + charts fill in).
- Detects the **breaking point** — the lowest user level where the site starts
  failing (error rate > 5%, or p95 latency > 4× baseline and > 200 ms).
- Renders the **capacity curve**, a throughput chart, a live timeline, and a
  per-stage table.

## Architecture

```
frontend (React + Vite + Recharts)  ──/api proxy──▶  backend (FastAPI)
                                                        └─ spawns ─▶ Locust (headless)
                                                                        └─ writes CSV
                                                        └─ analysis.py parses CSV ──▶ capacity report
```

- `backend/app/main.py`      — FastAPI endpoints
- `backend/app/loadtest.py`  — background-job manager, launches Locust
- `backend/app/locustfile.py`— the load user + staged ramp (env-driven)
- `backend/app/analysis.py`  — turns Locust's CSV into the capacity report
- `frontend/src/App.jsx`     — the UI and charts

## Run it

Two terminals.

**1. Backend** (http://127.0.0.1:8000)

```bash
cd backend
python3 -m venv venv
venv/bin/pip install -r requirements.txt
venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000
```

**2. Frontend** (http://localhost:5173, proxies `/api` to the backend)

```bash
cd frontend
npm install
npm run dev
```

Open http://localhost:5173, enter a URL you're authorized to test, tick the
consent box, and click **Run load test**.

### Try it safely against a local target

```bash
python3 -m http.server 8899   # throwaway target
# then load-test  127.0.0.1:8899  in the UI
```

## API

| Method | Path                          | Purpose                                  |
|--------|-------------------------------|------------------------------------------|
| GET    | `/api/health`                 | liveness                                 |
| POST   | `/api/loadtest`               | start a job (body: `url`, `authorized`, optional `stages`) |
| GET    | `/api/loadtest/{id}`          | status + live/final results              |
| POST   | `/api/loadtest/{id}/stop`     | stop a running job                       |

`POST /api/loadtest` returns `403` unless `authorized: true` — the consent gate.

Custom ramp example:

```json
{
  "url": "example.com",
  "authorized": true,
  "stages": [
    { "users": 50,  "spawn_rate": 10, "duration": 30 },
    { "users": 200, "spawn_rate": 20, "duration": 30 }
  ]
}
```

## Notes & limits

- **Reaching 100k users** (the plan's headline number) needs **distributed
  Locust workers** — a single machine can't generate that load. The stages are
  configurable so you can scale up when workers are wired in; defaults stay
  demo-safe.
- Job state is **in-memory** (fine for the demo). Per-run Locust CSVs land in
  `backend/runs/<job_id>/`.
- Only load-test systems you **own or are authorized to test**.

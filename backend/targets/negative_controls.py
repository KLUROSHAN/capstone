"""
Negative-control targets - applications built to catch a scanner being wrong.

The vulnerable target shows that planted flaws are found. That is half of an
evaluation. The other half is showing that the scanner does NOT report things
it should not, and that it does not claim more than its evidence supports. Each
mode here is one such trap:

    latched    a control fails once the app is busy and then STAYS failed after
               the load is removed. The recovery pass must refuse to call this
               load-induced: the finding has to come out flagged for review.

    variation  a correct app whose every response differs - request ids,
               timestamps, tokens, shuffled JSON keys. Nothing security-relevant
               ever changes, so the differential rules must stay silent.

    slow       a correct app that gets slower the busier it is. Response times
               rise several-fold and no control changes. A scanner that equates
               "slower" with "something happened" fails here.

    flat       a control fails open above an in-flight threshold while response
               times stay flat, then recovers. A scanner that judges the load
               phase by response time calls this run ineffective - on a run
               that found the flaw.

All modes report their in-flight request count in X-Inflight, publish ground
truth at /__truth and accept POST /__reset, like the vulnerable target.

    NEG_MODE=latched python3 targets/negative_controls.py      # port 9300
"""
from __future__ import annotations

import asyncio
import json
import os
import random
import threading
import time

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse

MODES = ("latched", "variation", "slow", "flat")
ADMIN_TOKEN = "admin-token"          # synthetic, same convention as the vulnerable target
SLOW_MS_PER_INFLIGHT = 5

GROUND_TRUTH = {
    "latched": {
        "expect": "authorisation and header findings flagged for review (confirmed_by_recovery false); none confirmed",
        "confirmed_findings": [],
        "review_findings": ["authz_fail_open_load", "headers_dropped_load"],
    },
    "variation": {"expect": "no differential findings", "confirmed_findings": [], "review_findings": []},
    "slow": {"expect": "no differential findings although probes are much slower under load",
             "confirmed_findings": [], "review_findings": []},
    "flat": {"expect": "authorisation fail-open confirmed by recovery although response times stay flat",
             "confirmed_findings": ["authz_fail_open_load"], "review_findings": []},
}

PAGE = """<!doctype html>
<html><head><title>Control</title></head>
<body><h1>Negative control</h1></body></html>"""


def make_app(mode: str, threshold: int = 8) -> FastAPI:
    if mode not in MODES:
        raise ValueError(f"unknown mode {mode!r}; choose one of {MODES}")

    app = FastAPI(title=f"Negative control: {mode}", docs_url=None, redoc_url=None)
    state = {"inflight": 0, "peak": 0, "latched": False}
    lock = threading.Lock()
    rng = random.Random(7)

    def busy() -> bool:
        return state["inflight"] >= threshold

    @app.middleware("http")
    async def track(request: Request, call_next):
        introspection = request.url.path in ("/__truth", "/__reset")
        if not introspection:
            with lock:
                state["inflight"] += 1
                state["peak"] = max(state["peak"], state["inflight"])
                seen = state["inflight"]
            if mode == "latched" and busy():
                state["latched"] = True
        try:
            if mode == "slow" and not introspection and request.url.path != "/__slow":
                await asyncio.sleep(SLOW_MS_PER_INFLIGHT * (seen - 1) / 1000)
            response = await call_next(request)
        finally:
            if not introspection:
                with lock:
                    state["inflight"] -= 1

        response.headers["Content-Security-Policy"] = "default-src 'self'"
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
        # latched: once tripped, these two never come back until /__reset
        if not (mode == "latched" and state["latched"]):
            response.headers["X-Frame-Options"] = "SAMEORIGIN"
            response.headers["X-Content-Type-Options"] = "nosniff"
        if mode == "variation":
            response.headers["X-Request-Id"] = "%032x" % rng.getrandbits(128)
            response.headers["X-Served-At"] = repr(time.time())
        response.headers["X-Inflight"] = str(state["inflight"])
        return response

    def body(payload: dict) -> JSONResponse | dict:
        if mode != "variation":
            return payload
        payload = {**payload, "ts": time.time(), "request_id": "%032x" % rng.getrandbits(128),
                   "csrf": "%040x" % rng.getrandbits(160), "queue_depth": state["inflight"]}
        keys = list(payload)
        rng.shuffle(keys)
        return JSONResponse(content=json.loads(json.dumps({k: payload[k] for k in keys})))

    @app.get("/", response_class=HTMLResponse)
    async def index():
        if mode == "variation":
            return PAGE + f"<!-- rid={rng.getrandbits(64):x} ts={time.time()} -->"
        return PAGE

    def admin_allowed(request: Request) -> bool:
        if request.headers.get("authorization", "") == f"Bearer {ADMIN_TOKEN}":
            return True
        if mode == "flat" and busy():
            return True                     # fails open under load, recovers
        if mode == "latched" and state["latched"]:
            return True                     # fails open and stays that way
        return False

    @app.get("/api/admin/users")
    async def admin_users(request: Request):
        if not admin_allowed(request):
            return JSONResponse({"error": "forbidden"}, status_code=403)
        return body({"users": [{"id": 1, "role": "admin"}, {"id": 2, "role": "customer"}]})

    @app.get("/api/products")
    async def products():
        return body({"products": [{"sku": "A1", "name": "tea"}]})

    @app.get("/__slow")
    async def slow(ms: int = 250):
        await asyncio.sleep(ms / 1000)
        return {"slept_ms": ms}

    @app.get("/__truth")
    async def truth():
        return {"mode": mode, "load_threshold": threshold, "inflight": state["inflight"],
                "peak_inflight": state["peak"], "latched": state["latched"], **GROUND_TRUTH[mode]}

    @app.post("/__reset")
    async def reset():
        state["peak"] = 0
        state["latched"] = False
        return {"ok": True}

    return app


# Importable as an ASGI app for `uvicorn targets.negative_controls:app`.
app = make_app(os.getenv("NEG_MODE", "latched"), int(os.getenv("NEG_LOAD_THRESHOLD", "8")))


if __name__ == "__main__":
    import uvicorn

    chosen = os.getenv("NEG_MODE", "latched")
    limit = int(os.getenv("NEG_LOAD_THRESHOLD", "8"))
    port = int(os.getenv("NEG_PORT", "9300"))
    print(f"Negative control '{chosen}' on http://127.0.0.1:{port}  (threshold: {limit} in flight)")
    print(f"Expected: {GROUND_TRUTH[chosen]['expect']}")
    uvicorn.run(make_app(chosen, limit), host="127.0.0.1", port=port, log_level="warning")

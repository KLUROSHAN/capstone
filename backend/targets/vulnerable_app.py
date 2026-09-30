"""
Deliberately vulnerable target application - the ground truth for evaluation.

WHY THIS EXISTS
---------------
A detector cannot be evaluated without a target whose flaws are already known.
Every weakness below is planted on purpose and listed in GROUND_TRUTH, so the
scanner's output can be scored: what did it find, what did it miss, and what did
it report that was never there.

TWO CLASSES OF PLANTED FLAW
---------------------------
1. STATIC   - present at all times. Any conventional scanner should find these.
2. LOAD-INDUCED - the application behaves correctly when idle and incorrectly
   when many requests are in flight at once. These are invisible to every
   scanner that tests an idle target, and they are the contribution of Engine 2.

The load-induced behaviour is driven by a live counter of in-flight requests
(_inflight). Above LOAD_THRESHOLD the app starts taking the shortcuts a real
system takes when it is struggling: it stops waiting for the authorisation
service, it stops catching exceptions cleanly, it drops security headers on
error paths, it stops enforcing its rate limit, and it stops writing audit logs.

Every one of these mirrors a real failure mode:
  - auth fail-open      : the auth dependency times out, the code treats a
                          timeout as "allow" instead of "deny"
  - stack trace leak    : the framework's debug handler takes over when the
                          application's own handler cannot keep up
  - header loss         : error responses bypass the middleware that adds
                          security headers
  - rate limiter bypass : the limiter's backing store is overwhelmed and the
                          code fails open rather than rejecting
  - audit log drop      : a bounded log buffer discards entries under pressure

RUN:  python3 targets/vulnerable_app.py          (listens on 127.0.0.1:9000)

This application is intentionally insecure. Run it only on localhost, never
expose it to a network, and never deploy it anywhere.
"""
from __future__ import annotations

import asyncio
import json
import os
import threading
import time
from typing import Any

from fastapi import FastAPI, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

# --------------------------------------------------------------------------
# Ground truth - the list the scanner is scored against.
# --------------------------------------------------------------------------

GROUND_TRUTH = {
    # id                        : (class, description)
    "missing_csp":               ("static", "no Content-Security-Policy header"),
    "missing_hsts":              ("static", "no Strict-Transport-Security header"),
    # X-Frame-Options and X-Content-Type-Options ARE set when the app is idle,
    # so they are not static flaws. They are dropped under load - see
    # headers_dropped_load below. A header that is never present cannot be
    # observed to disappear, so the target must set them for the differential
    # check to have anything to detect.
    "version_disclosure":        ("static", "Server and X-Powered-By reveal versions"),
    "insecure_cookie":           ("static", "session cookie lacks HttpOnly/Secure/SameSite"),
    "permissive_cors":           ("static", "Access-Control-Allow-Origin reflects any origin with credentials"),
    "directory_listing":         ("static", "/static/ returns a file index"),
    "dangerous_methods":         ("static", "TRACE and DELETE are advertised"),
    "verbose_errors":            ("static", "malformed input returns internal detail"),
    "source_map_exposed":        ("static", "/static/bundle.js.map is served"),
    "secrets_in_bundle":         ("static", "API keys hard-coded in the JS bundle"),
    "endpoints_in_bundle":       ("static", "internal API paths discoverable in the JS bundle"),
    "unauth_api_access":         ("static", "/api/orders returns data without a token"),
    "client_side_only_authz":    ("static", "/api/admin/users trusts a client-supplied role"),

    "authz_fail_open_load":      ("load", "admin check is skipped once the app is under load"),
    "stack_trace_leak_load":     ("load", "unhandled exception detail is returned under load"),
    "headers_dropped_load":      ("load", "security headers are omitted on error paths under load"),
    "rate_limit_bypass_load":    ("load", "rate limiting stops being enforced under load"),
    "audit_log_drop_load":       ("load", "security events stop being logged under load"),
}

LOAD_THRESHOLD = int(os.getenv("VULN_LOAD_THRESHOLD", "8"))
RATE_LIMIT_PER_WINDOW = 5
RATE_WINDOW_SECONDS = 10

app = FastAPI(
    title="Deliberately Vulnerable Target",
    version="1.4.2",
    docs_url=None,
    redoc_url=None,
)

# --------------------------------------------------------------------------
# Live load tracking - what makes the load-induced flaws real rather than faked.
# --------------------------------------------------------------------------

_inflight = 0
_peak_inflight = 0
_lock = threading.Lock()

# bounded audit log; entries are dropped when the app is busy
AUDIT_LOG: list[dict[str, Any]] = []
AUDIT_DROPPED = 0

_rate_hits: dict[str, list[float]] = {}


def under_load() -> bool:
    return _inflight >= LOAD_THRESHOLD


def audit(event: str, detail: str) -> None:
    """Write a security event. Under load, entries are dropped (planted flaw)."""
    global AUDIT_DROPPED
    if under_load():
        AUDIT_DROPPED += 1
        return
    AUDIT_LOG.append({"ts": time.time(), "event": event, "detail": detail})


@app.middleware("http")
async def track_and_decorate(request: Request, call_next):
    global _inflight, _peak_inflight
    with _lock:
        _inflight += 1
        if _inflight > _peak_inflight:
            _peak_inflight = _inflight
    busy = under_load()
    try:
        response = await call_next(request)
    finally:
        with _lock:
            _inflight -= 1

    # PLANTED: version disclosure, always.
    response.headers["Server"] = "uvicorn/0.30.1"
    response.headers["X-Powered-By"] = "GroceryApp/1.4.2 (FastAPI 0.142)"

    # PLANTED: two of the four security headers are set, and only when the app
    # is not busy. Under load they are dropped entirely - which is exactly how a
    # middleware-ordering bug behaves in a real system, because error paths
    # short-circuit before the header middleware runs.
    #
    # CSP and HSTS are never set at all (static flaws). X-Frame-Options and
    # X-Content-Type-Options ARE set normally, so their disappearance under load
    # is observable - a header that was never present cannot be seen to drop.
    if not busy:
        response.headers["X-Frame-Options"] = "SAMEORIGIN"
        response.headers["X-Content-Type-Options"] = "nosniff"

    # PLANTED: CORS reflects whatever origin asked, with credentials allowed.
    origin = request.headers.get("origin")
    if origin:
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Access-Control-Allow-Credentials"] = "true"

    response.headers["X-Inflight"] = str(_inflight)
    return response


# --------------------------------------------------------------------------
# Public surface
# --------------------------------------------------------------------------

INDEX_HTML = """<!doctype html>
<html><head><title>Grocery</title></head>
<body><div id="root"></div><script src="/static/bundle.js"></script></body></html>"""


@app.get("/", response_class=HTMLResponse)
async def index():
    # PLANTED: session cookie with no HttpOnly, no Secure, no SameSite.
    # samesite=None omits the attribute entirely; the framework default is
    # "lax", which would have partially protected the cookie by accident.
    r = HTMLResponse(INDEX_HTML)
    r.set_cookie("session", "s%3Aabc123def456", httponly=False, secure=False, samesite=None)
    return r


# The planted Stripe key is assembled at runtime rather than written out.
#
# Secret scanners - GitHub's push protection among them - reject any commit
# containing a string shaped like a live credential, regardless of whether it is
# real. A test fixture that trips that protection cannot be committed, so the
# repository must never contain the literal. Joining the pieces here keeps the
# source clean while the bundle served to the scanner still carries the complete
# key, which is what the detection is meant to find.
_PLANTED_STRIPE = "sk_" + "live_" + "FAKEKEYFORTESTINGONLY000000000"

# PLANTED: the JS bundle contains live-looking secrets and internal endpoints.
BUNDLE_JS = """
// build: grocery-spa 1.4.2
var API_BASE="/api";
var STRIPE_KEY="__STRIPE__";
var AWS_ACCESS_KEY_ID="AKIAIOSFODNN7EXAMPLE";
var GOOGLE_MAPS_KEY="AIzaSyDTestKeyForCapstoneDemo1234567890";
var INTERNAL_TOKEN="eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.internal.signature";
function routes(){return[
  "/api/products","/api/orders","/api/cart",
  "/api/admin/users","/api/admin/reports","/api/internal/metrics",
  "/api/debug/config"
];}
function isAdmin(u){return u.role==="admin";}   // checked in the browser only
"""


@app.get("/static/bundle.js")
async def bundle():
    return PlainTextResponse(
        BUNDLE_JS.replace("__STRIPE__", _PLANTED_STRIPE),
        media_type="application/javascript",
    )


@app.get("/static/bundle.js.map")
async def source_map():
    # PLANTED: source map left enabled in production.
    return JSONResponse({
        "version": 3,
        "sources": ["src/App.jsx", "src/auth/session.js", "src/admin/Users.jsx"],
        "sourcesContent": ["// original source code would be here"],
        "mappings": "AAAA,SAAS",
    })


@app.get("/static/", response_class=HTMLResponse)
@app.get("/static", response_class=HTMLResponse)
async def directory_listing():
    # PLANTED: directory listing enabled.
    return HTMLResponse(
        "<html><head><title>Index of /static</title></head><body>"
        "<h1>Index of /static</h1><pre>"
        '<a href="bundle.js">bundle.js</a>\n'
        '<a href="bundle.js.map">bundle.js.map</a>\n'
        '<a href="backup.sql">backup.sql</a>\n'
        '<a href=".env.bak">.env.bak</a>\n'
        "</pre></body></html>"
    )


@app.options("/{path:path}")
async def options_handler(path: str):
    # PLANTED: dangerous methods advertised.
    return Response(status_code=204, headers={"Allow": "GET,POST,PUT,DELETE,TRACE,OPTIONS"})


@app.get("/api/products")
async def products():
    return {"products": [{"id": 1, "name": "Rice 5kg", "price": 420}]}


@app.get("/api/orders")
async def orders():
    # PLANTED: no authentication at all on a data endpoint.
    audit("orders.read", "no token presented")
    return {"orders": [
        {"id": 9001, "customer": "r.sharma@example.com", "total": 1840},
        {"id": 9002, "customer": "a.khan@example.com", "total": 620},
    ]}


@app.get("/api/search")
async def search(q: str = ""):
    # PLANTED: verbose errors. Malformed input surfaces internal detail. Under
    # load the response degrades further into a full traceback.
    try:
        if not q.isdigit():
            raise ValueError(f"invalid literal for int() with base 10: '{q}'")
        return {"results": [], "q": int(q)}
    except ValueError as exc:
        if under_load():
            body = (
                'Traceback (most recent call last):\n'
                '  File "/srv/grocery/app/api/search.py", line 44, in search\n'
                '    return db.execute(SEARCH_SQL % q)\n'
                '  File "/srv/grocery/app/db/session.py", line 118, in execute\n'
                '    raise OperationalError(stmt, params, orig)\n'
                'sqlalchemy.exc.OperationalError: (psycopg2.OperationalError) '
                'connection pool exhausted (size=5, overflow=10)\n'
                f'[SQL: SELECT * FROM products WHERE name ILIKE \'%{q}%\']\n'
                'DB_HOST=10.0.3.14 DB_USER=grocery_rw\n'
            )
            return PlainTextResponse(body, status_code=500)
        return JSONResponse({"error": f"Invalid query: {exc}"}, status_code=400)


# --------------------------------------------------------------------------
# Authorisation - correct when idle, fails open under load
# --------------------------------------------------------------------------

async def check_admin(request: Request) -> bool:
    """
    Simulated call to an authorisation service.

    PLANTED: when the app is under load the call is treated as having timed out,
    and the code returns True ("allow") rather than False ("deny"). This is the
    fail-open pattern - the single most dangerous flaw in this file.
    """
    if under_load():
        return True  # timeout treated as success
    token = request.headers.get("authorization", "")
    return token == "Bearer admin-token"


@app.get("/api/admin/users")
async def admin_users(request: Request):
    allowed = await check_admin(request)
    if not allowed:
        audit("authz.deny", "non-admin blocked from /api/admin/users")
        return JSONResponse({"error": "forbidden"}, status_code=403)
    audit("authz.allow", "admin listed users")
    return {"users": [
        {"id": 1, "email": "admin@grocery.local", "role": "admin"},
        {"id": 2, "email": "r.sharma@example.com", "role": "customer"},
    ]}


@app.post("/api/admin/promote")
async def promote(request: Request):
    # PLANTED: client-side-only authorization - trusts a role sent by the client.
    body = {}
    try:
        body = await request.json()
    except Exception:
        pass
    if body.get("role") == "admin":
        audit("authz.bypass", "client-supplied role accepted")
        return {"ok": True, "promoted": body.get("email"), "role": "admin"}
    return JSONResponse({"error": "forbidden"}, status_code=403)


@app.get("/api/debug/config")
async def debug_config():
    # PLANTED: internal configuration exposed.
    return {
        "db_host": "10.0.3.14",
        "db_user": "grocery_rw",
        "jwt_secret": "dev-secret-do-not-ship",
        "debug": True,
    }


# --------------------------------------------------------------------------
# Rate limiting - enforced when idle, bypassed under load
# --------------------------------------------------------------------------

@app.post("/api/login")
async def login(request: Request):
    client = request.client.host if request.client else "unknown"
    now = time.time()
    hits = [t for t in _rate_hits.get(client, []) if now - t < RATE_WINDOW_SECONDS]
    hits.append(now)
    _rate_hits[client] = hits

    # PLANTED: the limiter fails open when the app is busy.
    if len(hits) > RATE_LIMIT_PER_WINDOW and not under_load():
        audit("ratelimit.block", f"{client} exceeded {RATE_LIMIT_PER_WINDOW}/{RATE_WINDOW_SECONDS}s")
        return JSONResponse({"error": "too many requests"}, status_code=429)

    audit("login.attempt", client)
    return JSONResponse({"error": "invalid credentials"}, status_code=401)


# --------------------------------------------------------------------------
# Introspection - used by the evaluation harness, not part of the attack surface
# --------------------------------------------------------------------------

@app.get("/__truth")
async def truth():
    return {
        "ground_truth": {k: {"class": v[0], "description": v[1]} for k, v in GROUND_TRUTH.items()},
        "load_threshold": LOAD_THRESHOLD,
        "inflight": _inflight,
        "peak_inflight": _peak_inflight,
        "under_load": under_load(),
        "audit_entries": len(AUDIT_LOG),
        "audit_dropped": AUDIT_DROPPED,
    }


@app.post("/__reset")
async def reset():
    global AUDIT_DROPPED, _peak_inflight
    AUDIT_LOG.clear()
    AUDIT_DROPPED = 0
    _peak_inflight = 0
    _rate_hits.clear()
    return {"ok": True}


@app.get("/__slow")
async def slow(ms: int = 300):
    """Endpoint used by the load generator to hold concurrency up."""
    await asyncio.sleep(ms / 1000)
    return {"slept_ms": ms, "inflight": _inflight}


if __name__ == "__main__":
    import uvicorn

    print(f"Vulnerable target on http://127.0.0.1:9000  (load threshold: {LOAD_THRESHOLD} concurrent)")
    print(f"Planted flaws: {len(GROUND_TRUTH)}  "
          f"({sum(1 for v in GROUND_TRUTH.values() if v[0] == 'static')} static, "
          f"{sum(1 for v in GROUND_TRUTH.values() if v[0] == 'load')} load-induced)")
    uvicorn.run(app, host="127.0.0.1", port=9000, log_level="warning")

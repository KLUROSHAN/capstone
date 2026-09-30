"""
A shop with two ordinary customers and one genuine access-control flaw.

Everything here is correctly configured - headers, cookies, CORS - except for
one thing: /rest/basket/{id} never checks whose basket it is. Any logged-in
customer can read any basket by changing the number.

This is the most common serious flaw in real web applications, and it is
invisible to a scanner using a single account: one identity cannot tell that a
response belongs to somebody else. Detecting it requires asking the same
question as two different people and noticing they got the same answer.

Accounts:  alice-token (customer)   bob-token (customer)   admin-token (admin)

RUN:  python3 targets/multiuser_app.py     (listens on 127.0.0.1:9300)
Local use only. Intentionally flawed.
"""
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

app = FastAPI(docs_url=None, redoc_url=None)

USERS = {
    "alice-token": {"id": 1, "email": "alice@example.test", "role": "customer"},
    "bob-token": {"id": 2, "email": "bob@example.test", "role": "customer"},
    "admin-token": {"id": 99, "email": "admin@example.test", "role": "admin"},
}

BASKETS = {
    1: {"owner": "alice@example.test", "items": ["Organic Juice", "Apple Pomace"], "total": 1840},
    2: {"owner": "bob@example.test", "items": ["Banana Juice"], "total": 620},
}

GROUND_TRUTH = {
    "cross_user_basket": ("identity", "/rest/basket/{id} never checks basket ownership"),
    "missing_role_check_users": ("identity", "/api/Users is reachable by a non-admin"),
}


def who(request: Request):
    auth = request.headers.get("authorization", "")
    return USERS.get(auth.replace("Bearer ", "").strip())


@app.middleware("http")
async def secure_headers(request, call_next):
    r = await call_next(request)
    r.headers["Content-Security-Policy"] = "default-src 'self'"
    r.headers["Strict-Transport-Security"] = "max-age=31536000"
    r.headers["X-Frame-Options"] = "SAMEORIGIN"
    r.headers["X-Content-Type-Options"] = "nosniff"
    return r


@app.get("/", response_class=HTMLResponse)
async def index():
    return HTMLResponse(
        '<!doctype html><html><head><title>Shop</title></head><body>'
        '<div id=root></div><script src="/assets/app.js"></script></body></html>'
    )


@app.get("/assets/app.js")
async def bundle():
    return PlainTextResponse(
        'fetch("/rest/user/whoami");fetch("/rest/basket/1");fetch("/api/Users")',
        media_type="application/javascript",
    )


@app.get("/rest/user/whoami")
async def whoami(request: Request):
    u = who(request)
    if not u:
        return JSONResponse({"error": "unauthenticated"}, status_code=401)
    # CORRECT: each caller gets their own identity back.
    return {"user": u}


@app.get("/rest/basket/{basket_id}")
async def basket(basket_id: int, request: Request):
    u = who(request)
    if not u:
        return JSONResponse({"error": "unauthenticated"}, status_code=401)
    # PLANTED FLAW: authenticated, but never checks whose basket this is.
    b = BASKETS.get(basket_id)
    if not b:
        return JSONResponse({"error": "not found"}, status_code=404)
    return {"basket": b}


@app.get("/api/Users")
async def users(request: Request):
    u = who(request)
    if not u:
        return JSONResponse({"error": "unauthenticated"}, status_code=401)
    # PLANTED FLAW: any logged-in account gets the full user list.
    return {"users": [{"id": v["id"], "email": v["email"]} for v in USERS.values()]}


@app.get("/rest/admin/application-configuration")
async def config(request: Request):
    u = who(request)
    # CORRECT: this one does check the role.
    if not u or u["role"] != "admin":
        return JSONResponse({"error": "forbidden"}, status_code=403)
    return {"config": {"theme": "juicy", "registrationRequired": False}}


@app.get("/api/{rest:path}")
@app.get("/rest/{rest:path}")
async def api_404(rest: str):
    return JSONResponse({"error": "not found"}, status_code=404)


@app.get("/{full_path:path}", response_class=HTMLResponse)
async def catch_all(full_path: str):
    return HTMLResponse("<!doctype html><html><body><div id=root></div></body></html>")


if __name__ == "__main__":
    import uvicorn
    print("Multi-user shop on http://127.0.0.1:9300")
    print("Planted: 2 access-control flaws, detectable only by comparing accounts")
    print("Tokens: alice-token  bob-token  admin-token")
    uvicorn.run(app, host="127.0.0.1", port=9300, log_level="warning")

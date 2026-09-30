"""
A correctly-built app whose router 404s cleanly under /api but falls through to
the single-page app for every other path.

This is the ordinary shape of an Express or Angular application: the API router
is mounted at /api and rejects unknown routes properly, while everything else
hits the static handler and returns index.html.

It exists to catch a specific false positive. A scanner whose only control probe
lives under /api concludes "this server 404s correctly" and then reports /.env,
/backup, /metrics and every other root-level check as exposed - because each one
returns the HTML shell with HTTP 200.

Nothing here is insecure. A scan of this target should report no real findings.
"""
from fastapi import FastAPI
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse

app = FastAPI(docs_url=None, redoc_url=None)

SHELL = """<!doctype html><html><head><title>Shop</title></head>
<body><div id="root"></div><script src="/assets/app.js"></script></body></html>"""


@app.middleware("http")
async def secure_headers(request, call_next):
    r = await call_next(request)
    r.headers["Content-Security-Policy"] = "default-src 'self'"
    r.headers["Strict-Transport-Security"] = "max-age=31536000"
    r.headers["X-Frame-Options"] = "SAMEORIGIN"
    r.headers["X-Content-Type-Options"] = "nosniff"
    return r


@app.get("/assets/app.js")
async def bundle():
    return PlainTextResponse('fetch("/api/products")', media_type="application/javascript")


@app.get("/api/products")
async def products():
    return {"products": []}


# The API router rejects unknown routes properly.
@app.get("/api/{rest:path}")
async def api_not_found(rest: str):
    return JSONResponse({"error": "not found"}, status_code=404)


# Everything else falls through to the app shell - the usual SPA arrangement.
@app.get("/{full_path:path}", response_class=HTMLResponse)
async def catch_all(full_path: str):
    return HTMLResponse(SHELL)


if __name__ == "__main__":
    import uvicorn
    print("Split-routing SPA on http://127.0.0.1:9200 (no flaws; /api 404s, root catches all)")
    uvicorn.run(app, host="127.0.0.1", port=9200, log_level="warning")

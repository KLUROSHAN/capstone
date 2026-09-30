"""
A CORRECTLY-BUILT single-page app - deliberately has none of the planted flaws.

Its only notable behaviour is the one every SPA has: client-side routing means
the server returns index.html with HTTP 200 for ANY unknown path, so the browser
can boot the app and route internally.

This target exists to catch false positives. A scanner that reports
"administrative endpoint accessible without authentication" here is wrong: the
endpoint does not exist at all, the server just answers every path with the same
HTML shell.
"""
from fastapi import FastAPI
from fastapi.responses import HTMLResponse

app = FastAPI(docs_url=None, redoc_url=None)

SHELL = """<!doctype html><html><head><title>Shop</title></head>
<body><div id="root"></div><script src="/assets/index.js"></script></body></html>"""


@app.middleware("http")
async def secure_headers(request, call_next):
    r = await call_next(request)
    r.headers["Content-Security-Policy"] = "default-src 'self'"
    r.headers["Strict-Transport-Security"] = "max-age=31536000"
    r.headers["X-Frame-Options"] = "SAMEORIGIN"
    r.headers["X-Content-Type-Options"] = "nosniff"
    return r


@app.get("/assets/index.js")
async def bundle():
    from fastapi.responses import PlainTextResponse
    return PlainTextResponse('var API="/api";fetch("/api/products")',
                             media_type="application/javascript")


@app.get("/api/products")
async def products():
    return {"products": []}


# The SPA catch-all: any unknown path returns the shell with HTTP 200.
@app.get("/{full_path:path}", response_class=HTMLResponse)
async def catch_all(full_path: str):
    return HTMLResponse(SHELL)


if __name__ == "__main__":
    import uvicorn
    print("Correctly-built SPA on http://127.0.0.1:9100 (no planted flaws)")
    uvicorn.run(app, host="127.0.0.1", port=9100, log_level="warning")

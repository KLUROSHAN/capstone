"""
Everything a hosted deployment needs and a local run does not.

Three concerns, each switched on by an environment variable so that running
the platform on your own machine behaves exactly as before:

ACCESS_KEY
    When set, every /api/* request must carry the same value in an
    X-Access-Key header. This platform can direct load at any URL it is given;
    on a public address that must not be open to whoever finds the link. Left
    unset (local development), the API is open as it always was.

FRONTEND_DIST
    Folder holding the built frontend (`npm run build`). When it contains an
    index.html the backend serves the UI itself, so one service on one port is
    the whole application - no Vite dev server, no CORS.

ALLOWED_TARGET_HOSTS  (optional)
    Comma-separated host names. When set, load tests and scans are accepted
    only against those hosts. Hosting providers may suspend a service that
    sends heavy traffic to the public internet, so a public demo is safest
    limited to the target bundled in the same container: "127.0.0.1,localhost".
    Left unset, any URL is accepted once authorization is confirmed.

ALLOWED_ORIGINS  (optional)
    Extra browser origins allowed to call the API, comma-separated. Only needed
    when the frontend is hosted somewhere other than this backend.
"""
from __future__ import annotations

import asyncio
import hmac
import os
import time
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse

# Reachable without a key: liveness for the host's health check, and the one
# call the UI makes to learn whether it has to ask for a key at all.
OPEN_PATHS = frozenset({"/api/health", "/api/auth/status"})

# Wrong-key attempts are slowed and capped so the key cannot be guessed by brute
# force. The cap is global rather than per address: behind a hosting proxy the
# client address is not trustworthy, and a correct key is never blocked by it.
FAILURE_WINDOW_S = 300
MAX_FAILURES_IN_WINDOW = 20
FAILURE_DELAY_S = 0.5
_failures: list[float] = []


def access_key() -> str:
    return os.getenv("ACCESS_KEY", "").strip()


def extra_origins() -> list[str]:
    return [o.strip() for o in os.getenv("ALLOWED_ORIGINS", "").split(",") if o.strip()]


def allowed_target_hosts() -> set[str]:
    return {h.strip().lower() for h in os.getenv("ALLOWED_TARGET_HOSTS", "").split(",") if h.strip()}


def check_target_allowed(url: str) -> None:
    """Raise 403 when a target allowlist is configured and this URL is outside it."""
    allowed = allowed_target_hosts()
    if not allowed:
        return
    candidate = url.strip()
    if "://" not in candidate:
        candidate = "http://" + candidate
    host = (urlsplit(candidate).hostname or "").lower()
    if host not in allowed:
        raise HTTPException(
            status_code=403,
            detail=(
                "This deployment only accepts these targets: "
                + ", ".join(sorted(allowed))
                + ". Run the platform on your own machine to test anything else."
            ),
        )


def _too_many_failures(now: float) -> bool:
    while _failures and now - _failures[0] > FAILURE_WINDOW_S:
        _failures.pop(0)
    return len(_failures) >= MAX_FAILURES_IN_WINDOW


def install(app: FastAPI) -> None:
    """Add the access-key gate and its two endpoints. Call before routes are used."""

    @app.middleware("http")
    async def require_access_key(request: Request, call_next):
        key = access_key()
        path = request.url.path
        if (
            not key
            or not path.startswith("/api/")
            or path in OPEN_PATHS
            or request.method == "OPTIONS"
        ):
            return await call_next(request)

        supplied = request.headers.get("x-access-key", "")
        if hmac.compare_digest(supplied.encode(), key.encode()):
            return await call_next(request)

        now = time.monotonic()
        if _too_many_failures(now):
            return JSONResponse(
                {"detail": "Too many wrong access keys. Try again in a few minutes."},
                status_code=429,
            )
        if supplied:
            _failures.append(now)
            await asyncio.sleep(FAILURE_DELAY_S)
        return JSONResponse({"detail": "Access key required."}, status_code=401)

    @app.get("/api/auth/status")
    def auth_status():
        hosts = sorted(allowed_target_hosts())
        return {"required": bool(access_key()), "allowed_target_hosts": hosts or None}

    @app.post("/api/auth/check")
    def auth_check():
        # Reaching this handler at all means the middleware accepted the key.
        return {"ok": True}


def mount_frontend(app: FastAPI) -> bool:
    """
    Serve the built frontend from this backend. Call after every API route is
    registered: the catch-all below must be the last route.
    Returns False (and does nothing) when no build is present.
    """
    default = Path(__file__).resolve().parent.parent.parent / "frontend" / "dist"
    dist = Path(os.getenv("FRONTEND_DIST", str(default))).resolve()
    index = dist / "index.html"
    if not index.is_file():
        return False

    @app.get("/{full_path:path}", include_in_schema=False)
    def frontend(full_path: str):
        if full_path == "api" or full_path.startswith("api/"):
            raise HTTPException(status_code=404, detail="not found")
        candidate = (dist / full_path).resolve()
        # Only files inside the build folder are ever served.
        if full_path and candidate.is_file() and dist in candidate.parents:
            return FileResponse(candidate)
        return FileResponse(index, headers={"Cache-Control": "no-cache"})

    return True

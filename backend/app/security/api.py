"""
FastAPI routes for Engine 2.

Exposed as an APIRouter so it drops into the existing application with one line
in main.py:

    from .security.api import router as security_router
    app.include_router(security_router)

Endpoints mirror the load-test API so the frontend polls both engines the same
way:

    POST /api/scan              start a scan
    GET  /api/scan/{id}         status + findings so far
    POST /api/scan/{id}/stop    stop a running scan and remove its load
    GET  /api/scan/{id}/report.pdf   downloadable PDF report
    GET  /api/scans             list scans this process has run
"""
from __future__ import annotations

import io
import re
from urllib.parse import urlparse

from fastapi import APIRouter, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field, field_validator

from .. import deploy
from .jobs import TooManyScans, manager
from .models import Credentials
from .scan import ScanConfig

router = APIRouter()


class ScanRequest(BaseModel):
    url: str
    authorized: bool = Field(
        description="Consent gate: caller confirms they are permitted to test this target."
    )
    # authenticated mode
    admin_token: str | None = None
    low_priv_token: str | None = None
    # A SECOND ordinary account. Two customers detect one user reading
    # another's data, which a single account structurally cannot see.
    peer_token: str | None = None
    # optional log-introspection endpoint, enables the A09 check
    audit_endpoint: str | None = None
    # Static-only mode: discovery + baseline, then stop. No load is generated.
    # The safe default for anything running in production.
    static_only: bool = False
    # load applied during the stressed phase
    load_concurrency: int = Field(default=24, gt=0, le=500)
    load_path: str = "/"
    verify_tls: bool = True
    # How many times the suite is sent while the load is held. More passes make
    # it less likely that every probe lands in a momentary dip of the load.
    loaded_passes: int = Field(default=3, ge=1, le=10)
    # In-flight level the load is meant to reach; defaults to load_concurrency.
    target_inflight: int | None = Field(default=None, gt=0, le=500)

    @field_validator("url")
    @classmethod
    def url_not_blank(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("url must not be empty")
        if not v.startswith(("http://", "https://")):
            v = "https://" + v
        return v.rstrip("/")


@router.post("/api/scan")
def start_scan(req: ScanRequest):
    # Server-side consent gate, mirroring the load-test endpoint so the API
    # cannot be driven around the checkbox in the UI.
    if not req.authorized:
        raise HTTPException(
            status_code=403,
            detail="Authorization required: you must confirm you are allowed to test this target.",
        )

    creds = Credentials(
        admin_token=req.admin_token,
        low_priv_token=req.low_priv_token,
        peer_token=req.peer_token,
    )
    deploy.check_target_allowed(req.url)

    config = ScanConfig(
        url=req.url,
        authorized=True,
        include_auth=creds.available,
        credentials=creds,
        load_concurrency=req.load_concurrency,
        load_path=req.load_path,
        verify_tls=req.verify_tls,
        audit_endpoint=req.audit_endpoint,
        skip_load=req.static_only,
        loaded_passes=req.loaded_passes,
        target_inflight=req.target_inflight,
    )
    try:
        job = manager.create(config)
    except TooManyScans as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc
    return {
        "scan_id": job.id,
        "status": job.status,
        "mode": "authenticated" if creds.available else "unauthenticated",
        "scan_type": "static" if req.static_only else "differential",
        "identity_comparison": creds.can_compare_peers or creds.can_compare_roles,
    }


@router.get("/api/scan/{scan_id}")
def get_scan(scan_id: str):
    job = manager.get(scan_id)
    if not job:
        raise HTTPException(status_code=404, detail="scan not found")
    return job.snapshot()


@router.post("/api/scan/{scan_id}/stop")
def stop_scan(scan_id: str):
    job = manager.get(scan_id)
    if not job:
        raise HTTPException(status_code=404, detail="scan not found")
    if not manager.stop(scan_id):
        raise HTTPException(status_code=409, detail=f"scan is not running (status={job.status})")
    # The scan notices within a fraction of a second and removes its load; the
    # job then reports status "failed" with an error saying it was stopped.
    return {"scan_id": scan_id, "status": "stopping"}


def _report_filename(url: str) -> str:
    """A filename that says which target and which scan, safe on any OS."""
    host = urlparse(url).netloc or "target"
    host = re.sub(r"[^A-Za-z0-9._-]", "_", host)
    return f"security-report-{host}.pdf"


@router.get("/api/scan/{scan_id}/report.pdf")
def scan_report(scan_id: str):
    job = manager.get(scan_id)
    if not job:
        raise HTTPException(status_code=404, detail="scan not found")
    # A report of a scan that has not finished would misreport its own
    # coverage - findings are added as phases complete, so an early snapshot
    # would read as "clean" for checks that simply have not run yet.
    if job.status not in ("completed", "failed"):
        raise HTTPException(
            status_code=409,
            detail="scan still running; the report is available once it completes.",
        )
    if job.result is None:
        raise HTTPException(status_code=409, detail="scan produced no result to report.")

    # Imported here rather than at module load: reportlab is only needed when a
    # report is actually requested, so a missing optional dependency cannot
    # prevent the scanner itself from starting.
    try:
        from .report import build_report
    except ImportError as exc:  # pragma: no cover - environment-dependent
        # Say what to run rather than returning a traceback. The scanner still
        # works without this; only the PDF is unavailable.
        raise HTTPException(
            status_code=503,
            detail=(
                "PDF reporting needs the reportlab package, which is not installed. "
                "Run: pip install reportlab   (then restart the backend). "
                f"[{exc}]"
            ),
        ) from exc

    pdf = build_report(job.snapshot())
    return StreamingResponse(
        io.BytesIO(pdf),
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{_report_filename(job.config.url)}"',
            "Content-Length": str(len(pdf)),
        },
    )


@router.get("/api/scans")
def list_scans():
    return {"scans": manager.list_jobs()}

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
    GET  /api/scans             list scans this process has run
"""
from __future__ import annotations

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field, field_validator

from .jobs import manager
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
    )
    job = manager.create(config)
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


@router.get("/api/scans")
def list_scans():
    return {"scans": manager.list_jobs()}

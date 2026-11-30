"""
FastAPI surface for the load / performance engine (Engine 1).

Endpoints
  GET  /api/health                     liveness
  POST /api/loadtest                   start a job (enforces the consent gate)
  GET  /api/loadtest/{job_id}          status + live/final results
  POST /api/loadtest/{job_id}/stop     stop a running job
  GET  /api/auth/status                does this deployment ask for an access key?
  POST /api/auth/check                 is the supplied access key correct?

Hosted deployments: see deploy.py for ACCESS_KEY, FRONTEND_DIST and
ALLOWED_TARGET_HOSTS. With none of them set this behaves as it always did.
"""
from __future__ import annotations

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field, field_validator

from . import deploy
from .loadtest import manager
from .security.api import router as security_router

app = FastAPI(title="Capstone - Load, Performance & Security Platform", version="0.2.0")

# Allow the Vite dev server (and any localhost port) to call the API.
app.add_middleware(
    CORSMiddleware,
    allow_origin_regex=r"http://(localhost|127\.0\.0\.1)(:\d+)?",
    allow_origins=deploy.extra_origins(),
    allow_methods=["*"],
    allow_headers=["*"],
)

# Access-key gate for hosted deployments (a no-op unless ACCESS_KEY is set).
deploy.install(app)

# Engine 2 - differential security scanning under load.
app.include_router(security_router)


class Stage(BaseModel):
    users: int = Field(gt=0, le=100_000)
    spawn_rate: float = Field(gt=0, le=10_000)
    duration: int = Field(gt=0, le=600)


class StartRequest(BaseModel):
    url: str
    authorized: bool = Field(
        description="Consent gate: caller confirms they are allowed to test this site."
    )
    stages: list[Stage] | None = None

    @field_validator("url")
    @classmethod
    def url_not_blank(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("url must not be empty")
        return v


@app.get("/api/health")
def health():
    return {"status": "ok"}


@app.post("/api/loadtest")
def start_loadtest(req: StartRequest):
    # Server-side consent gate — mirrors the mandatory checkbox in the UI so the
    # API can't be driven around it.
    if not req.authorized:
        raise HTTPException(
            status_code=403,
            detail="Authorization required: you must confirm you are allowed to test this site.",
        )
    deploy.check_target_allowed(req.url)
    stages = [s.model_dump() for s in req.stages] if req.stages else None
    job = manager.create(req.url, stages)
    return {"job_id": job.id, "status": job.status}


@app.get("/api/loadtest/{job_id}")
def get_loadtest(job_id: str):
    job = manager.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="job not found")
    return manager.snapshot(job)


@app.post("/api/loadtest/{job_id}/stop")
def stop_loadtest(job_id: str):
    job = manager.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="job not found")
    stopped = manager.stop(job_id)
    if not stopped:
        raise HTTPException(status_code=409, detail=f"job is not running (status={job.status})")
    return {"job_id": job_id, "status": "stopped"}


# Serve the built frontend when there is one. This registers a catch-all route,
# so it has to come after every API route above.
deploy.mount_frontend(app)

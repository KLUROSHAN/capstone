# Integrating Engine 2 into the existing backend

## 1. Copy the package

    cp -r engine2/app/security  backend/app/security
    cp -r engine2/targets       backend/targets
    cp -r engine2/tests         backend/tests
    cp engine2/run_scan.py      backend/run_scan.py
    cp engine2/pytest.ini       backend/pytest.ini

## 2. Add two lines to backend/app/main.py

Below the existing imports:

    from .security.api import router as security_router

Below `app.add_middleware(...)`:

    app.include_router(security_router)

That is the whole integration. The router brings its own endpoints and its own
consent gate.

## 3. Install the one new dependency

    cd backend
    source venv/bin/activate
    pip install httpx pytest

## 4. Verify

    bash serve.sh                 # backend, with the reload fix
    python3 -m pytest             # 83 passing
    python3 run_scan.py           # end-to-end scan (needs the target running)

## New endpoints

    POST /api/scan              {url, authorized, admin_token?, low_priv_token?,
                                 audit_endpoint?, load_concurrency?}
    GET  /api/scan/{id}         status + findings
    GET  /api/scans             list

These mirror the load-test endpoints, so the frontend polling code for Engine 1
can be reused almost unchanged for Engine 2.

## Frontend note

`GET /api/scan/{id}` returns a `findings` array. Each finding carries
`severity`, `owasp`, `check_type` ("static" or "differential"), `evidence`, and
- for differential findings - `calm`, `loaded` and `recovered` objects so the UI
can show exactly what changed between phases.

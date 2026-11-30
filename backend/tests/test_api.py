"""
API tests.

The consent gate is the most important thing tested here. It is a safety
control, not a formality: it must be enforced by the server so the API cannot
be driven around the checkbox in the user interface.
"""
from __future__ import annotations

import time

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.security.api import router


@pytest.fixture
def client() -> TestClient:
    app = FastAPI()
    app.include_router(router)
    return TestClient(app)


class TestConsentGate:
    def test_scan_without_authorization_is_refused(self, client):
        r = client.post("/api/scan", json={"url": "http://127.0.0.1:9000", "authorized": False})
        assert r.status_code == 403
        assert "authoriz" in r.json()["detail"].lower()

    def test_missing_authorization_field_is_rejected(self, client):
        r = client.post("/api/scan", json={"url": "http://127.0.0.1:9000"})
        assert r.status_code == 422

    def test_authorized_scan_is_accepted(self, client):
        r = client.post("/api/scan", json={"url": "http://127.0.0.1:59999", "authorized": True})
        assert r.status_code == 200
        assert "scan_id" in r.json()


class TestValidation:
    def test_blank_url_is_rejected(self, client):
        r = client.post("/api/scan", json={"url": "   ", "authorized": True})
        assert r.status_code == 422

    def test_scheme_is_added_when_missing(self, client):
        r = client.post("/api/scan", json={"url": "example.test", "authorized": True})
        assert r.status_code == 200
        scan_id = r.json()["scan_id"]
        assert client.get(f"/api/scan/{scan_id}").json()["url"] == "https://example.test"

    def test_absurd_concurrency_is_rejected(self, client):
        r = client.post(
            "/api/scan",
            json={"url": "http://127.0.0.1:59999", "authorized": True, "load_concurrency": 100_000},
        )
        assert r.status_code == 422


class TestMode:
    def test_unauthenticated_mode_without_tokens(self, client):
        r = client.post("/api/scan", json={"url": "http://127.0.0.1:59999", "authorized": True})
        assert r.json()["mode"] == "unauthenticated"

    def test_authenticated_mode_when_a_token_is_supplied(self, client):
        r = client.post(
            "/api/scan",
            json={"url": "http://127.0.0.1:59999", "authorized": True, "low_priv_token": "t"},
        )
        assert r.json()["mode"] == "authenticated"


class TestJobLifecycle:
    def test_unknown_scan_returns_404(self, client):
        assert client.get("/api/scan/doesnotexist").status_code == 404

    def test_scan_reaches_a_terminal_state(self, client):
        """Against an unreachable port the scan must finish, not hang."""
        scan_id = client.post(
            "/api/scan",
            json={"url": "http://127.0.0.1:59999", "authorized": True, "load_concurrency": 2},
        ).json()["scan_id"]

        for _ in range(100):
            snap = client.get(f"/api/scan/{scan_id}").json()
            if snap["status"] in ("completed", "failed"):
                break
            time.sleep(0.2)

        assert snap["status"] in ("completed", "failed")
        assert snap["progress"] == 1.0

    def test_scans_are_listed(self, client):
        client.post("/api/scan", json={"url": "http://127.0.0.1:59999", "authorized": True})
        assert len(client.get("/api/scans").json()["scans"]) >= 1


class TestReportEndpoint:
    def test_report_for_unknown_scan_is_404(self, client):
        assert client.get("/api/scan/doesnotexist/report.pdf").status_code == 404

    def test_report_is_a_pdf_attachment(self, client):
        scan_id = client.post(
            "/api/scan",
            json={"url": "http://127.0.0.1:59999", "authorized": True, "static_only": True},
        ).json()["scan_id"]

        for _ in range(100):
            if client.get(f"/api/scan/{scan_id}").json()["status"] in ("completed", "failed"):
                break
            time.sleep(0.2)

        r = client.get(f"/api/scan/{scan_id}/report.pdf")
        assert r.status_code == 200
        assert r.headers["content-type"] == "application/pdf"
        # The browser must be told to save it rather than try to display it in
        # place, and the filename must say which target it describes.
        assert "attachment" in r.headers["content-disposition"]
        assert ".pdf" in r.headers["content-disposition"]
        assert r.content.startswith(b"%PDF-")

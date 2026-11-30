"""Access key, target allowlist and frontend serving for hosted deployments."""
from __future__ import annotations

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app import deploy


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    for name in ("ACCESS_KEY", "ALLOWED_TARGET_HOSTS", "FRONTEND_DIST", "ALLOWED_ORIGINS"):
        monkeypatch.delenv(name, raising=False)
    deploy._failures.clear()
    monkeypatch.setattr(deploy, "FAILURE_DELAY_S", 0.0)
    yield
    deploy._failures.clear()


@pytest.fixture
def client() -> TestClient:
    from app.main import app
    return TestClient(app)


class TestAccessKey:
    def test_without_a_key_the_api_is_open_as_before(self, client):
        assert client.get("/api/auth/status").json()["required"] is False
        assert client.get("/api/scans").status_code == 200
        assert client.post("/api/auth/check").json() == {"ok": True}

    def test_with_a_key_every_api_call_needs_it(self, client, monkeypatch):
        monkeypatch.setenv("ACCESS_KEY", "s3cret-demo")
        assert client.get("/api/auth/status").json()["required"] is True
        assert client.get("/api/health").status_code == 200            # host health check stays open
        for method, path in (("get", "/api/scans"), ("post", "/api/scan"), ("post", "/api/loadtest"),
                             ("get", "/api/scan/abc"), ("post", "/api/auth/check")):
            assert getattr(client, method)(path).status_code == 401, path
        assert client.get("/api/scans", headers={"X-Access-Key": "wrong"}).status_code == 401
        good = {"X-Access-Key": "s3cret-demo"}
        assert client.get("/api/scans", headers=good).status_code == 200
        assert client.post("/api/auth/check", headers=good).json() == {"ok": True}

    def test_a_scan_cannot_be_started_without_the_key(self, client, monkeypatch):
        monkeypatch.setenv("ACCESS_KEY", "s3cret-demo")
        body = {"url": "http://127.0.0.1:59999", "authorized": True}
        assert client.post("/api/scan", json=body).status_code == 401
        assert client.post("/api/loadtest", json=body).status_code == 401
        # and nothing was queued by the refused calls
        listed = client.get("/api/scans", headers={"X-Access-Key": "s3cret-demo"}).json()["scans"]
        assert not [j for j in listed if j["url"] == "http://127.0.0.1:59999" and j["status"] in ("queued", "running")]

    def test_repeated_wrong_keys_are_locked_out_but_the_right_key_still_works(self, client, monkeypatch):
        monkeypatch.setenv("ACCESS_KEY", "s3cret-demo")
        for _ in range(deploy.MAX_FAILURES_IN_WINDOW):
            assert client.get("/api/scans", headers={"X-Access-Key": "guess"}).status_code == 401
        assert client.get("/api/scans", headers={"X-Access-Key": "guess"}).status_code == 429
        assert client.get("/api/scans", headers={"X-Access-Key": "s3cret-demo"}).status_code == 200

    def test_the_key_never_appears_in_a_response(self, client, monkeypatch):
        monkeypatch.setenv("ACCESS_KEY", "s3cret-demo")
        for response in (client.get("/api/auth/status"), client.get("/api/scans"),
                         client.get("/api/scans", headers={"X-Access-Key": "nope"})):
            assert "s3cret-demo" not in response.text


class TestTargetAllowlist:
    def test_unset_allows_any_target(self):
        deploy.check_target_allowed("https://example.test/path")

    def test_set_refuses_other_hosts_for_scans_and_load_tests(self, client, monkeypatch):
        monkeypatch.setenv("ALLOWED_TARGET_HOSTS", "127.0.0.1, localhost")
        assert client.get("/api/auth/status").json()["allowed_target_hosts"] == ["127.0.0.1", "localhost"]
        for path in ("/api/scan", "/api/loadtest"):
            r = client.post(path, json={"url": "https://example.test", "authorized": True})
            assert r.status_code == 403 and "only accepts" in r.json()["detail"], path
        ok = client.post("/api/scan", json={"url": "http://127.0.0.1:59999", "authorized": True, "static_only": True})
        assert ok.status_code == 200

    @pytest.mark.parametrize("url", ["http://127.0.0.1.example.test", "http://example.test@127.0.0.1.evil.test",
                                     "evil.test", "http://evil.test/?h=127.0.0.1"])
    def test_lookalike_hosts_are_refused(self, monkeypatch, url):
        from fastapi import HTTPException
        monkeypatch.setenv("ALLOWED_TARGET_HOSTS", "127.0.0.1")
        with pytest.raises(HTTPException):
            deploy.check_target_allowed(url)

    def test_consent_is_still_checked_first(self, client, monkeypatch):
        monkeypatch.setenv("ALLOWED_TARGET_HOSTS", "127.0.0.1")
        r = client.post("/api/scan", json={"url": "http://127.0.0.1:59999", "authorized": False})
        assert r.status_code == 403 and "Authorization required" in r.json()["detail"]


class TestFrontendServing:
    def _app(self, tmp_path, monkeypatch, with_build=True):
        dist = tmp_path / "dist"
        if with_build:
            (dist / "assets").mkdir(parents=True)
            (dist / "index.html").write_text("<html>APP SHELL</html>")
            (dist / "assets" / "app.js").write_text("console.log('app')")
        (tmp_path / "secret.txt").write_text("outside the build folder")
        monkeypatch.setenv("FRONTEND_DIST", str(dist))
        app = FastAPI()

        @app.get("/api/health")
        def health():
            return {"status": "ok"}

        return app, deploy.mount_frontend(app)

    def test_serves_index_assets_and_spa_routes(self, tmp_path, monkeypatch):
        app, mounted = self._app(tmp_path, monkeypatch)
        client = TestClient(app)
        assert mounted
        assert "APP SHELL" in client.get("/").text
        assert "console.log" in client.get("/assets/app.js").text
        assert "APP SHELL" in client.get("/some/client/route").text
        assert client.get("/api/health").json() == {"status": "ok"}      # API routes still win
        assert client.get("/api/nope").status_code == 404                # and unknown API paths are not the shell

    def test_cannot_read_files_outside_the_build_folder(self, tmp_path, monkeypatch):
        app, _ = self._app(tmp_path, monkeypatch)
        client = TestClient(app)
        for path in ("/../secret.txt", "/%2e%2e/secret.txt", "/assets/../../secret.txt"):
            assert "outside the build folder" not in client.get(path).text

    def test_no_build_means_nothing_is_mounted(self, tmp_path, monkeypatch):
        app, mounted = self._app(tmp_path, monkeypatch, with_build=False)
        assert not mounted and TestClient(app).get("/").status_code == 404

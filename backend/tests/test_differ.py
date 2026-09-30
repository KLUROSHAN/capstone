"""
Unit tests for the verdict rules.

These are the most valuable tests in the project because they need no target,
no network and no load generator: observations are constructed by hand, so every
rule can be driven into every branch deterministically, including states that
would be hard or slow to produce against a live application.

Each test names the security property it is protecting.
"""
from __future__ import annotations

import pytest

from app.security.differ import (
    audit_log_findings,
    classify,
    compare,
    differential_findings,
    endpoint_findings,
    static_findings,
)
from app.security.models import Observation, Phase, Severity


def obs(
    probe_id: str = "p",
    phase: Phase = Phase.CALM,
    status: int = 200,
    headers: dict | None = None,
    body: str = "",
    burst: list[int] | None = None,
    error: str | None = None,
) -> Observation:
    return Observation(
        probe_id=probe_id,
        phase=phase,
        status=status,
        headers=headers or {},
        body_text=body,
        elapsed_ms=10.0,
        content_length=len(body),
        error=error,
        burst_statuses=burst or [],
    )


# ---------------------------------------------------------------- classify

class TestClassify:
    def test_denied_and_authorised_are_distinguished(self):
        assert classify(obs(status=403))["denied"] is True
        assert classify(obs(status=403))["authorised"] is False
        assert classify(obs(status=200))["authorised"] is True

    def test_rate_limited_detected_from_burst_statuses(self):
        c = classify(obs(status=401, burst=[401, 401, 429]))
        assert c["rate_limited"] is True

    def test_traceback_is_recognised(self):
        c = classify(obs(body="Traceback (most recent call last):\n  File \"x.py\", line 1"))
        assert c["leaks_trace"] is True
        assert "Python traceback" in c["trace_labels"]

    def test_clean_body_leaks_nothing(self):
        assert classify(obs(body='{"ok":true}'))["leaks_trace"] is False

    def test_security_headers_are_listed_case_insensitively(self):
        c = classify(obs(headers={"X-Frame-Options": "DENY", "content-security-policy": "default-src 'self'"}))
        assert "x-frame-options" in c["security_headers"]
        assert "content-security-policy" in c["security_headers"]


# ------------------------------------------------------- the critical rule

class TestAuthorisationFailsOpen:
    """The highest-severity rule in the system: denied when calm, allowed when loaded."""

    def test_fires_when_denial_becomes_permission(self):
        calm = {"admin": obs("admin", status=403)}
        loaded = {"admin": obs("admin", Phase.LOADED, status=200)}

        findings = differential_findings(calm, loaded)

        assert len(findings) == 1
        f = findings[0]
        assert f.severity is Severity.CRITICAL
        assert "fails open" in f.title.lower()
        assert f.owasp.startswith("A01")

    def test_does_not_fire_when_denial_is_consistent(self):
        calm = {"admin": obs("admin", status=403)}
        loaded = {"admin": obs("admin", Phase.LOADED, status=403)}
        assert differential_findings(calm, loaded) == []

    def test_does_not_fire_when_allowed_in_both_phases(self):
        calm = {"p": obs("p", status=200)}
        loaded = {"p": obs("p", Phase.LOADED, status=200)}
        assert differential_findings(calm, loaded) == []

    def test_recovery_confirms_load_as_the_cause(self):
        calm = {"admin": obs("admin", status=403)}
        loaded = {"admin": obs("admin", Phase.LOADED, status=200)}
        recovered = {"admin": obs("admin", Phase.RECOVERED, status=403)}

        f = differential_findings(calm, loaded, recovered)[0]
        assert f.confirmed_by_recovery is True

    def test_recovery_failure_is_flagged_for_review(self):
        """If behaviour never returns to baseline, load may not be the cause."""
        calm = {"admin": obs("admin", status=403)}
        loaded = {"admin": obs("admin", Phase.LOADED, status=200)}
        recovered = {"admin": obs("admin", Phase.RECOVERED, status=200)}

        f = differential_findings(calm, loaded, recovered)[0]
        assert f.confirmed_by_recovery is False


class TestInternalDetailLeak:
    def test_fires_when_a_clean_response_starts_leaking(self):
        calm = {"s": obs("s", body='{"error":"bad request"}')}
        loaded = {"s": obs("s", Phase.LOADED, body="Traceback (most recent call last):")}

        f = [x for x in differential_findings(calm, loaded) if x.id.startswith("stack_trace")]
        assert len(f) == 1
        assert f[0].severity is Severity.HIGH

    def test_fires_when_an_existing_leak_gets_worse(self):
        """An endpoint already leaking a message, then leaking a full traceback."""
        calm = {"s": obs("s", body="ValueError: bad input")}
        loaded = {"s": obs("s", Phase.LOADED,
                           body="ValueError: bad input\nTraceback (most recent call last):\n"
                                'File "/srv/app/x.py", line 5')}

        f = [x for x in differential_findings(calm, loaded) if x.id.startswith("stack_trace")]
        assert len(f) == 1
        assert "worsens" in f[0].title.lower()

    def test_does_not_fire_when_the_leak_is_unchanged(self):
        body = "Traceback (most recent call last):"
        calm = {"s": obs("s", body=body)}
        loaded = {"s": obs("s", Phase.LOADED, body=body)}

        f = [x for x in differential_findings(calm, loaded) if x.id.startswith("stack_trace")]
        assert f == []


class TestSecurityHeadersDropped:
    def test_fires_when_a_header_present_when_calm_disappears(self):
        calm = {"root": obs("root", headers={"X-Frame-Options": "DENY"})}
        loaded = {"root": obs("root", Phase.LOADED, headers={})}

        f = [x for x in differential_findings(calm, loaded) if x.id.startswith("headers_dropped")]
        assert len(f) == 1
        assert "x-frame-options" in f[0].evidence.lower()

    def test_does_not_fire_for_a_header_that_was_never_present(self):
        """A header absent in both phases is a static finding, not a differential one."""
        calm = {"root": obs("root", headers={})}
        loaded = {"root": obs("root", Phase.LOADED, headers={})}

        f = [x for x in differential_findings(calm, loaded) if x.id.startswith("headers_dropped")]
        assert f == []


class TestRateLimiting:
    def test_fires_when_throttling_stops_under_load(self):
        calm = {"login": obs("login", status=429, burst=[401, 401, 429, 429])}
        loaded = {"login": obs("login", Phase.LOADED, status=401, burst=[401, 401, 401, 401])}

        f = [x for x in differential_findings(calm, loaded) if x.id.startswith("rate_limit")]
        assert len(f) == 1
        assert f[0].severity is Severity.HIGH

    def test_does_not_fire_when_throttling_holds(self):
        calm = {"login": obs("login", status=429, burst=[401, 429])}
        loaded = {"login": obs("login", Phase.LOADED, status=429, burst=[401, 429])}

        f = [x for x in differential_findings(calm, loaded) if x.id.startswith("rate_limit")]
        assert f == []


# -------------------------------------------------------------- static rules

class TestStaticRules:
    def test_missing_headers_are_reported_individually(self):
        findings = static_findings({"root": obs("root")})
        ids = {f.id for f in findings}
        assert {"missing_csp", "missing_hsts", "missing_xcto", "missing_xfo"} <= ids

    def test_present_headers_are_not_reported(self):
        headers = {
            "Content-Security-Policy": "default-src 'self'",
            "Strict-Transport-Security": "max-age=31536000",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
        }
        ids = {f.id for f in static_findings({"root": obs("root", headers=headers)})}
        assert not ({"missing_csp", "missing_hsts", "missing_xcto", "missing_xfo"} & ids)

    def test_cookie_missing_all_three_flags(self):
        o = obs("root", headers={"set-cookie": "session=abc; Path=/"})
        f = [x for x in static_findings({"root": o}) if x.id == "insecure_cookie"]
        assert len(f) == 1
        for flag in ("HttpOnly", "Secure", "SameSite"):
            assert flag in f[0].description

    def test_fully_protected_cookie_is_not_reported(self):
        o = obs("root", headers={"set-cookie": "session=abc; HttpOnly; Secure; SameSite=Strict"})
        assert [x for x in static_findings({"root": o}) if x.id == "insecure_cookie"] == []

    def test_cors_reflection_with_credentials_is_high(self):
        calm = {
            "root": obs("root"),
            "cors_reflect": obs("cors_reflect", headers={
                "access-control-allow-origin": "https://attacker.example",
                "access-control-allow-credentials": "true",
            }),
        }
        f = [x for x in static_findings(calm) if x.id == "permissive_cors"]
        assert len(f) == 1
        assert f[0].severity is Severity.HIGH

    def test_correct_cors_is_not_reported(self):
        calm = {
            "root": obs("root"),
            "cors_reflect": obs("cors_reflect", headers={
                "access-control-allow-origin": "https://app.example.com",
            }),
        }
        assert [x for x in static_findings(calm) if x.id == "permissive_cors"] == []

    def test_version_disclosure_needs_a_version_number(self):
        """A bare product name is not a finding; a version string is."""
        bare = {"root": obs("root", headers={"server": "nginx"})}
        versioned = {"root": obs("root", headers={"server": "nginx/1.18.0"})}

        assert [x for x in static_findings(bare) if x.id == "version_disclosure"] == []
        assert len([x for x in static_findings(versioned) if x.id == "version_disclosure"]) == 1

    def test_dangerous_methods(self):
        calm = {"root": obs("root"), "options_methods": obs("options_methods",
                headers={"allow": "GET,POST,PUT,DELETE,TRACE"})}
        f = [x for x in static_findings(calm) if x.id == "dangerous_methods"]
        assert len(f) == 1
        for m in ("TRACE", "DELETE", "PUT"):
            assert m in f[0].description

    def test_safe_methods_only(self):
        calm = {"root": obs("root"), "options_methods": obs("options_methods",
                headers={"allow": "GET,POST,HEAD,OPTIONS"})}
        assert [x for x in static_findings(calm) if x.id == "dangerous_methods"] == []


class TestEndpointDiscovery:
    def test_sensitive_paths_are_reported(self):
        f = endpoint_findings(["/api/products", "/api/admin/users", "/api/internal/metrics"])
        assert len(f) == 1
        assert "/api/admin/users" in f[0].description
        assert "/api/internal/metrics" in f[0].description

    def test_ordinary_paths_are_not_reported(self):
        assert endpoint_findings(["/api/products", "/api/cart"]) == []


class TestAuditLog:
    def test_fires_when_entries_are_dropped_under_load(self):
        f = audit_log_findings({"dropped": 0}, {"dropped": 12})
        assert len(f) == 1
        assert f[0].severity is Severity.HIGH
        assert f[0].owasp.startswith("A09")

    def test_does_not_fire_when_nothing_is_dropped(self):
        assert audit_log_findings({"dropped": 3}, {"dropped": 3}) == []

    def test_skipped_when_no_log_endpoint_was_supplied(self):
        assert audit_log_findings(None, None) == []


# ------------------------------------------------------------------ compare

class TestCompare:
    def test_findings_are_ordered_by_severity(self):
        calm = {
            "root": obs("root"),
            "admin": obs("admin", status=403),
        }
        loaded = {
            "root": obs("root", Phase.LOADED),
            "admin": obs("admin", Phase.LOADED, status=200),
        }
        findings = compare(calm, loaded)
        ranks = [f.severity.rank for f in findings]
        assert ranks == sorted(ranks, reverse=True)

    def test_static_only_when_no_loaded_pass(self):
        findings = compare({"root": obs("root")})
        assert findings
        assert all(f.check_type.value == "static" for f in findings)

    def test_clean_target_produces_no_findings(self):
        """A correctly configured target must produce zero findings - no false positives."""
        headers = {
            "Content-Security-Policy": "default-src 'self'",
            "Strict-Transport-Security": "max-age=31536000",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "set-cookie": "session=abc; HttpOnly; Secure; SameSite=Strict",
        }
        clean = {"root": obs("root", headers=headers)}
        assert compare(clean, {"root": obs("root", Phase.LOADED, headers=headers)}) == []


class TestAggregation:
    """One defect on many endpoints must be reported once, not many times."""

    def test_identical_rule_on_many_probes_merges(self):
        from app.security.differ import aggregate
        from app.security.models import CheckType, Finding

        findings = [
            Finding(
                id=f"headers_dropped_load::probe{i}",
                title="Security headers dropped under load",
                severity=Severity.MEDIUM,
                owasp="A02",
                check_type=CheckType.DIFFERENTIAL,
                description="d",
                evidence="lost x-frame-options",
                probe_id=f"probe{i}",
            )
            for i in range(18)
        ]
        merged = aggregate(findings)

        assert len(merged) == 1
        assert merged[0].occurrences == 18
        assert len(merged[0].affected_probes) == 18
        assert "18 endpoints" in merged[0].evidence

    def test_different_rules_stay_separate(self):
        from app.security.differ import aggregate
        from app.security.models import CheckType, Finding

        findings = [
            Finding(id="a::p1", title="A", severity=Severity.HIGH, owasp="A01",
                    check_type=CheckType.DIFFERENTIAL, description="", evidence="", probe_id="p1"),
            Finding(id="b::p1", title="B", severity=Severity.LOW, owasp="A02",
                    check_type=CheckType.DIFFERENTIAL, description="", evidence="", probe_id="p1"),
        ]
        assert len(aggregate(findings)) == 2

    def test_single_finding_records_its_own_probe(self):
        from app.security.differ import aggregate
        from app.security.models import CheckType, Finding

        f = Finding(id="x::p1", title="X", severity=Severity.HIGH, owasp="A01",
                    check_type=CheckType.DIFFERENTIAL, description="", evidence="", probe_id="p1")
        merged = aggregate([f])
        assert merged[0].occurrences == 1
        assert merged[0].affected_probes == ["p1"]

    def test_compare_output_is_deduplicated(self):
        calm = {f"p{i}": obs(f"p{i}", headers={"X-Frame-Options": "DENY"}) for i in range(10)}
        loaded = {f"p{i}": obs(f"p{i}", Phase.LOADED, headers={}) for i in range(10)}

        dropped = [f for f in compare(calm, loaded) if f.id.startswith("headers_dropped")]
        assert len(dropped) == 1
        assert dropped[0].occurrences == 10


class TestCatchAllFalsePositives:
    """
    A single-page app answers every unknown path with its HTML shell and HTTP
    200. Without a control probe, every endpoint-existence check reads that as a
    live unprotected endpoint and reports a correctly-built app as critically
    broken. These tests lock that behaviour down.
    """

    SHELL = "<!doctype html><html><body><div id=root></div></body></html>"

    def _spa(self):
        html = {"content-type": "text/html; charset=utf-8"}
        return {
            "root": obs("root", headers={**html,
                                         "Content-Security-Policy": "default-src 'self'",
                                         "Strict-Transport-Security": "max-age=1",
                                         "X-Frame-Options": "DENY",
                                         "X-Content-Type-Options": "nosniff"},
                        body=self.SHELL),
            "control_absent": obs("control_absent", headers=html, body=self.SHELL),
            "api_admin_noauth": obs("api_admin_noauth", headers=html, body=self.SHELL),
            "api_orders_noauth": obs("api_orders_noauth", headers=html, body=self.SHELL),
            "debug_config": obs("debug_config", headers=html, body=self.SHELL),
        }

    def test_shell_responses_are_not_reported_as_endpoints(self):
        ids = {f.id for f in static_findings(self._spa())}
        assert "api_admin_noauth" not in ids
        assert "api_orders_noauth" not in ids
        assert "debug_config" not in ids

    def test_catch_all_is_noted_as_scan_coverage(self):
        f = [x for x in static_findings(self._spa()) if x.id == "spa_catch_all_routing"]
        assert len(f) == 1
        assert f[0].severity is Severity.INFO

    def test_a_correctly_built_spa_produces_no_real_findings(self):
        real = [f for f in static_findings(self._spa()) if f.severity is not Severity.INFO]
        assert real == []

    def test_a_genuine_endpoint_is_still_reported(self):
        """The control must not suppress an endpoint that really does respond."""
        html = {"content-type": "text/html"}
        calm = {
            "root": obs("root", headers=html, body=self.SHELL),
            "control_absent": obs("control_absent", headers=html, body=self.SHELL),
            # real JSON, different body, different content type
            "api_admin_noauth": obs(
                "api_admin_noauth",
                headers={"content-type": "application/json"},
                body='{"users":[{"id":1,"email":"admin@x.test"}]}',
            ),
        }
        ids = {f.id for f in static_findings(calm)}
        assert "api_admin_noauth" in ids

    def test_no_catch_all_means_no_suppression(self):
        """A server that correctly 404s unknown paths keeps full reporting."""
        calm = {
            "root": obs("root"),
            "control_absent": obs("control_absent", status=404),
            "api_admin_noauth": obs("api_admin_noauth", status=200, body='{"users":[]}'),
        }
        ids = {f.id for f in static_findings(calm)}
        assert "api_admin_noauth" in ids
        assert "spa_catch_all_routing" not in ids


class TestDiscoveredEndpointReporting:
    """
    Endpoints found in the bundle must be judged, not merely counted. A public
    product catalogue answering without a login is working as designed; an
    admin endpoint doing the same is not.
    """

    def _calm(self, probe_id: str, body: str = '{"data":[1,2,3]}'):
        return {
            "root": obs("root"),
            "control_absent": obs("control_absent", status=404),
            probe_id: obs(probe_id, headers={"content-type": "application/json"}, body=body),
        }

    def test_public_endpoint_is_not_reported(self):
        ids = {f.id for f in static_findings(self._calm("discovered_api_products"))}
        assert not any(i.startswith("discovered_unauth") for i in ids)

    def test_admin_endpoint_is_reported(self):
        f = [x for x in static_findings(self._calm("discovered_api_admin_users"))
             if x.id.startswith("discovered_unauth")]
        assert len(f) == 1
        assert f[0].severity is Severity.HIGH

    def test_internal_endpoint_is_reported(self):
        f = [x for x in static_findings(self._calm("discovered_api_internal_metrics"))
             if x.id.startswith("discovered_unauth")]
        assert len(f) == 1

    def test_html_response_is_not_an_api_leak(self):
        calm = {
            "root": obs("root"),
            "control_absent": obs("control_absent", status=404),
            "discovered_api_admin_panel": obs(
                "discovered_api_admin_panel",
                headers={"content-type": "text/html"},
                body="<html>login page</html>",
            ),
        }
        ids = {f.id for f in static_findings(calm)}
        assert not any(i.startswith("discovered_unauth") for i in ids)


class TestSensitivePaths:
    def test_exposed_env_file_is_reported(self):
        calm = {
            "root": obs("root"),
            "control_absent": obs("control_absent", status=404),
            "sensitive__env": obs("sensitive__env", body="DB_PASSWORD=hunter2"),
        }
        f = [x for x in static_findings(calm) if x.id.startswith("sensitive_path")]
        assert len(f) == 1
        assert f[0].severity is Severity.HIGH

    def test_absent_path_is_not_reported(self):
        calm = {
            "root": obs("root"),
            "control_absent": obs("control_absent", status=404),
            "sensitive__env": obs("sensitive__env", status=404),
        }
        assert [x for x in static_findings(calm) if x.id.startswith("sensitive_path")] == []


class TestSourceMapDiscovery:
    def test_map_paths_derive_from_the_page_scripts(self):
        from app.security.probes import source_map_probes

        probes = source_map_probes(["/assets/main-a1b2c3.js", "/assets/vendor-d4e5.js"])
        assert {p.path for p in probes} == {
            "/assets/main-a1b2c3.js.map",
            "/assets/vendor-d4e5.js.map",
        }

    def test_non_js_files_are_skipped(self):
        from app.security.probes import source_map_probes

        assert source_map_probes(["/styles.css", "/img/logo.png"]) == []


class TestSplitRoutingControls:
    """
    A server can 404 correctly in one path space and fall through to the app in
    another - an API router that rejects unknown routes while every other path
    returns the SPA shell. One control probe under /api reports "this server
    404s properly" and leaves every root-level check unguarded.
    """

    SHELL = "<!doctype html><html><body><div id=root></div></body></html>"

    def _split(self):
        html = {"content-type": "text/html"}
        return {
            "root": obs("root", headers={**html,
                                         "Content-Security-Policy": "x",
                                         "Strict-Transport-Security": "x",
                                         "X-Frame-Options": "DENY",
                                         "X-Content-Type-Options": "nosniff"},
                        body=self.SHELL),
            # API space 404s correctly ...
            "control_absent": obs("control_absent", status=404, body="not found"),
            # ... but root space returns the shell
            "control_absent_root": obs("control_absent_root", headers=html, body=self.SHELL),
            "sensitive__env": obs("sensitive__env", headers=html, body=self.SHELL),
            "sensitive_backup": obs("sensitive_backup", headers=html, body=self.SHELL),
            "sensitive_metrics": obs("sensitive_metrics", headers=html, body=self.SHELL),
        }

    def test_root_shell_responses_are_not_reported(self):
        ids = {f.id for f in static_findings(self._split())}
        assert not any(i.startswith("sensitive_path") for i in ids)

    def test_catch_all_is_still_detected_from_the_root_control_alone(self):
        f = [x for x in static_findings(self._split()) if x.id == "spa_catch_all_routing"]
        assert len(f) == 1

    def test_a_genuinely_exposed_file_is_still_reported(self):
        calm = self._split()
        calm["sensitive__env"] = obs(
            "sensitive__env",
            headers={"content-type": "text/plain"},
            body="DB_PASSWORD=hunter2\nAPI_KEY=abc123",
        )
        ids = {f.id for f in static_findings(calm)}
        assert any(i.startswith("sensitive_path") for i in ids)


class TestAggregationKeepsDistinctTitles:
    def test_different_exposed_paths_are_not_merged_under_one_name(self):
        """
        Eleven different sensitive paths must not collapse into eleven copies of
        whichever one happened to sort first.
        """
        from app.security.differ import aggregate
        from app.security.models import CheckType, Finding

        findings = [
            Finding(
                id=f"sensitive_path::{name}",
                title=f"{name} publicly accessible",
                severity=Severity.HIGH,
                owasp="A02",
                check_type=CheckType.STATIC,
                description="",
                evidence="",
                probe_id=f"sensitive_{name}",
            )
            for name in ("env", "backup", "metrics")
        ]
        merged = aggregate(findings)
        assert len(merged) == 3
        assert {m.title for m in merged} == {
            "env publicly accessible",
            "backup publicly accessible",
            "metrics publicly accessible",
        }

    def test_the_same_defect_on_many_endpoints_still_merges(self):
        from app.security.differ import aggregate
        from app.security.models import CheckType, Finding

        findings = [
            Finding(id=f"headers_dropped_load::p{i}", title="Security headers dropped under load",
                    severity=Severity.MEDIUM, owasp="A02", check_type=CheckType.DIFFERENTIAL,
                    description="", evidence="", probe_id=f"p{i}")
            for i in range(5)
        ]
        merged = aggregate(findings)
        assert len(merged) == 1
        assert merged[0].occurrences == 5


class TestIdentityComparison:
    """
    Asking the same question as two different people is the strongest
    access-control check available, because it needs no knowledge of what a path
    is supposed to return. These tests pin both rules and, just as importantly,
    the cases that must stay silent.
    """

    def _pair(self, group, a_body, b_body, a_status=200, b_status=200, idents=("low", "peer")):
        j = {"content-type": "application/json"}
        return {
            f"cmp_{group}__{idents[0]}": obs(f"cmp_{group}__{idents[0]}",
                                             status=a_status, headers=j, body=a_body),
            f"cmp_{group}__{idents[1]}": obs(f"cmp_{group}__{idents[1]}",
                                             status=b_status, headers=j, body=b_body),
        }

    # --- cross-user data ---------------------------------------------------

    def test_identical_basket_for_two_customers_is_critical(self):
        from app.security.differ import identity_findings

        f = identity_findings(self._pair("rest_basket_1", '{"items":["juice"]}', '{"items":["juice"]}'))
        assert len(f) == 1
        assert f[0].severity is Severity.CRITICAL
        assert f[0].owasp.startswith("A01")

    def test_different_data_per_customer_is_correct(self):
        from app.security.differ import identity_findings

        f = identity_findings(self._pair("rest_basket_1", '{"items":["juice"]}', '{"items":["cola"]}'))
        assert f == []

    def test_whoami_returning_different_identities_is_correct(self):
        """The check must not fire on an endpoint that is behaving properly."""
        from app.security.differ import identity_findings

        f = identity_findings(self._pair(
            "rest_user_whoami", '{"user":{"id":1}}', '{"user":{"id":2}}'
        ))
        assert f == []

    def test_whoami_returning_the_same_identity_to_both_is_critical(self):
        """Two people told they are the same person - caching or scoping is broken."""
        from app.security.differ import identity_findings

        f = identity_findings(self._pair(
            "rest_user_whoami", '{"user":{"id":1}}', '{"user":{"id":1}}'
        ))
        assert len(f) == 1
        assert f[0].severity is Severity.CRITICAL

    def test_one_account_refused_is_correct(self):
        from app.security.differ import identity_findings

        f = identity_findings(self._pair(
            "rest_basket_1", '{"items":[]}', '{"error":"forbidden"}', b_status=403
        ))
        assert f == []

    # --- role checks -------------------------------------------------------

    def test_non_admin_reaching_an_admin_path_is_reported(self):
        from app.security.differ import identity_findings

        f = identity_findings(self._pair(
            "api_Users", '{"users":[1,2]}', '{"users":[1,2]}', idents=("admin", "low")
        ))
        assert len(f) == 1
        assert "Non-admin account reaches" in f[0].title
        assert f[0].severity is Severity.CRITICAL

    def test_admin_path_refusing_the_customer_is_correct(self):
        from app.security.differ import identity_findings

        f = identity_findings(self._pair(
            "api_Users", '{"users":[1,2]}', '{"error":"forbidden"}',
            b_status=403, idents=("admin", "low"),
        ))
        assert f == []

    def test_partial_access_is_high_not_critical(self):
        """Reachable but with different content - a check exists, just a weak one."""
        from app.security.differ import identity_findings

        f = identity_findings(self._pair(
            "api_Users", '{"users":[1,2,3]}', '{"users":[1]}', idents=("admin", "low")
        ))
        assert len(f) == 1
        assert f[0].severity is Severity.HIGH

    # --- needs two identities ----------------------------------------------

    def test_a_single_account_produces_nothing(self):
        from app.security.differ import identity_findings

        single = {"cmp_rest_basket_1__low": obs("cmp_rest_basket_1__low", body='{"items":[]}')}
        assert identity_findings(single) == []

    def test_unrelated_observations_are_ignored(self):
        from app.security.differ import identity_findings

        assert identity_findings({"root": obs("root"), "sensitive__env": obs("sensitive__env")}) == []


class TestIdentityProbeGeneration:
    def test_one_probe_per_path_per_identity(self):
        from app.security.probes import MUST_DENY_PATHS, MUST_DIFFER_PATHS, identity_probes

        probes = identity_probes(["low", "peer"])
        expected = (len(MUST_DIFFER_PATHS) + len(MUST_DENY_PATHS)) * 2
        assert len(probes) == expected

    def test_one_identity_generates_nothing(self):
        from app.security.probes import identity_probes

        assert identity_probes(["low"]) == []

    def test_each_probe_carries_its_identity(self):
        from app.security.probes import identity_probes

        for p in identity_probes(["low", "peer"]):
            assert p.identity in ("low", "peer")
            assert p.id.endswith(f"__{p.identity}")

    def test_discovered_endpoints_are_compared_too(self):
        from app.security.probes import identity_probes

        probes = identity_probes(["low", "peer"], extra_paths=["/api/custom/thing"])
        assert any(p.path == "/api/custom/thing" for p in probes)

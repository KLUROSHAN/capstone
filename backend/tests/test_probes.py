"""
Tests for the probe catalogue and the core data model.

The catalogue is data, so these tests guard its invariants: unique ids, safe
methods, and correct gating of the checks that require credentials.
"""
from __future__ import annotations

from app.security.models import Observation, Phase, Severity
from app.security.probes import AUTH_PROBES, BASE_PROBES, all_probes, probes_for_discovered


class TestCatalogueIntegrity:
    def test_probe_ids_are_unique(self):
        ids = [p.id for p in all_probes(include_auth=True)]
        assert len(ids) == len(set(ids))

    def test_every_probe_has_a_title_and_path(self):
        for p in all_probes(include_auth=True):
            assert p.title.strip()
            assert p.path.startswith("/")

    def test_only_safe_methods_are_used(self):
        allowed = {"GET", "POST", "OPTIONS", "HEAD"}
        for p in all_probes(include_auth=True):
            assert p.method in allowed, f"{p.id} uses {p.method}"

    def test_nothing_is_marked_unsafe(self):
        """No probe in the shipped catalogue may be destructive."""
        assert not any(p.unsafe for p in all_probes(include_auth=True))

    def test_only_the_rate_limit_probe_bursts(self):
        bursting = [p.id for p in all_probes(include_auth=True) if p.burst > 1]
        assert bursting == ["login_burst"]


class TestAuthGating:
    def test_auth_probes_are_excluded_by_default(self):
        ids = {p.id for p in all_probes()}
        assert not any(p.id in ids for p in AUTH_PROBES)

    def test_auth_probes_are_included_when_requested(self):
        ids = {p.id for p in all_probes(include_auth=True)}
        assert all(p.id in ids for p in AUTH_PROBES)

    def test_auth_probes_declare_their_requirement(self):
        assert all(p.needs_auth for p in AUTH_PROBES)


class TestDiscoveredProbes:
    def test_discovered_paths_become_probes(self):
        probes = probes_for_discovered(["/api/admin/users", "/api/cart"])
        assert {p.path for p in probes} == {"/api/admin/users", "/api/cart"}

    def test_duplicates_collapse(self):
        assert len(probes_for_discovered(["/api/x", "/api/x"])) == 1

    def test_discovered_paths_do_not_duplicate_catalogue_paths(self):
        """
        A path the catalogue already covers must not gain an extra probe.

        Several catalogue probes deliberately share a path - "/" is requested
        plainly, with an Origin header, and via OPTIONS - so the assertion is
        that discovery adds nothing, not that the path appears once.
        """
        existing = BASE_PROBES[0].path
        before = len(all_probes())
        after = len(all_probes(discovered=[existing]))
        assert after == before

    def test_a_genuinely_new_path_is_added(self):
        before = len(all_probes())
        after = len(all_probes(discovered=["/api/never/seen/before"]))
        assert after == before + 1


class TestObservation:
    def test_header_lookup_ignores_case(self):
        o = Observation("p", Phase.CALM, 200, {"X-Frame-Options": "DENY"}, "", 1.0, 0)
        assert o.header("x-frame-options") == "DENY"
        assert o.has_header("X-FRAME-OPTIONS") is True
        assert o.header("missing") is None

    def test_fingerprint_is_stable_and_distinguishing(self):
        a = Observation("p", Phase.CALM, 200, {}, "same", 1.0, 4)
        b = Observation("p", Phase.LOADED, 200, {}, "same", 9.0, 4)
        c = Observation("p", Phase.CALM, 200, {}, "different", 1.0, 9)
        assert a.body_fingerprint == b.body_fingerprint
        assert a.body_fingerprint != c.body_fingerprint

    def test_errored_observation_is_not_ok(self):
        o = Observation("p", Phase.LOADED, 0, {}, "", 1.0, 0, error="ReadTimeout")
        assert o.ok is False


class TestSeverity:
    def test_ordering(self):
        assert Severity.CRITICAL.rank > Severity.HIGH.rank > Severity.MEDIUM.rank
        assert Severity.MEDIUM.rank > Severity.LOW.rank > Severity.INFO.rank

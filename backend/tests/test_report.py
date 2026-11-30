"""
Tests for the explanation layer and the PDF report.

Two things are worth asserting here and one is not. Worth asserting: that every
finding a rule can produce has an explanation written for it, and that the
report renders without raising on the awkward shapes real scans produce - a
scan with no findings, a counter-shaped differential finding carrying no
observations, a failed scan. Not worth asserting: the visual layout, which is
what looking at the PDF is for.
"""
from __future__ import annotations

import time

import pytest

from app.security.knowledge import FALLBACK, KNOWLEDGE, explain
from app.security.models import CheckType, Finding, Severity
from app.security.report import build_report


# --------------------------------------------------------------- knowledge

def test_explain_strips_probe_suffix():
    # Finding ids carry the probe that produced them; the explanation is keyed
    # on the rule, so the suffix must not defeat the lookup.
    assert explain("missing_csp::home") is explain("missing_csp")
    assert explain("missing_csp").what != FALLBACK.what


def test_explain_falls_back_rather_than_raising():
    e = explain("a_rule_that_does_not_exist")
    assert e is FALLBACK
    assert e.what and e.why and e.fix


def test_every_explanation_is_populated():
    for key, e in KNOWLEDGE.items():
        assert e.what.strip(), f"{key} has no 'what'"
        assert e.why.strip(), f"{key} has no 'why'"
        assert e.fix.strip(), f"{key} has no 'fix'"


def test_explanations_are_plain_language():
    # The point of this layer is that a non-specialist can act on it. A one-line
    # restatement of the rule name would defeat that, so require real sentences.
    for key, e in KNOWLEDGE.items():
        assert len(e.what) > 30, f"{key}: 'what' is too short to explain anything"
        assert len(e.why) > 40, f"{key}: 'why' is too short to explain anything"


def test_finding_serialisation_carries_the_explanation():
    f = Finding(
        id="missing_csp::home",
        title="Missing Content-Security-Policy header",
        severity=Severity.MEDIUM,
        check_type=CheckType.STATIC,
        owasp="A02 Security Misconfiguration",
        description="no CSP",
        evidence="GET / -> no content-security-policy",
    )
    d = f.to_dict()
    assert d["what"] and d["why"] and d["fix"]
    assert d["what"] == explain("missing_csp").what


# ------------------------------------------------------------------ report

def _scan(findings: list[dict], **over) -> dict:
    base = {
        "url": "http://127.0.0.1:9000",
        "mode": "differential",
        "status": "completed",
        "error": None,
        "duration_s": 4.1,
        "probe_count": 75,
        "identities": ["admin", "low"],
        "calm_median_ms": 4.0,
        "loaded_median_ms": 61.0,
        "stress_ratio": 15.2,
        "stress_effective": True,
        "audit_checked": False,
        "discovered_endpoints": ["/api/products"],
        "secrets_found": [],
        "findings": findings,
        "summary": {
            "total": len(findings),
            "by_severity": {},
            "differential": sum(1 for f in findings if f["check_type"] == "differential"),
            "static": sum(1 for f in findings if f["check_type"] == "static"),
        },
    }
    by_sev: dict[str, int] = {}
    for f in findings:
        by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1
    base["summary"]["by_severity"] = by_sev
    base.update(over)
    return base


def _finding(**over) -> dict:
    f = Finding(
        id=over.pop("id", "missing_csp::home"),
        title=over.pop("title", "Missing Content-Security-Policy header"),
        severity=over.pop("severity", Severity.MEDIUM),
        check_type=over.pop("check_type", CheckType.STATIC),
        owasp=over.pop("owasp", "A02 Security Misconfiguration"),
        description=over.pop("description", "No CSP header was set."),
        evidence=over.pop("evidence", "GET / -> no content-security-policy"),
    )
    d = f.to_dict()
    d.update(over)
    return d


def _is_pdf(data: bytes) -> bool:
    return data.startswith(b"%PDF-") and b"%%EOF" in data[-2048:]


def test_report_renders_a_valid_pdf():
    pdf = build_report(_scan([_finding()]))
    assert _is_pdf(pdf)
    assert len(pdf) > 2000


def test_report_renders_with_no_findings():
    # A clean scan still deserves a report; it is the evidence that the scan ran.
    pdf = build_report(_scan([]))
    assert _is_pdf(pdf)


def test_report_renders_a_differential_finding_with_observations():
    f = _finding(
        id="authz_fail_open_load::api_admin",
        title="Authorisation fails open under load",
        severity=Severity.CRITICAL,
        check_type=CheckType.DIFFERENTIAL,
        owasp="A01 Broken Access Control",
        calm={"status": 403, "elapsed_ms": 3.3},
        loaded={"status": 200, "elapsed_ms": 3.2},
        confirmed_by_recovery=True,
        occurrences=3,
    )
    pdf = build_report(_scan([f]))
    assert _is_pdf(pdf)


def test_report_renders_a_counter_shaped_finding():
    # Audit-log findings carry counters, not observations. A report that assumed
    # every differential finding has calm/loaded statuses would crash on these -
    # which is exactly how the console printer broke once.
    f = _finding(
        id="audit_log_drop_load",
        title="Security events stop being recorded under load",
        severity=Severity.HIGH,
        check_type=CheckType.DIFFERENTIAL,
        owasp="A09 Logging & Alerting Failures",
        calm={"dropped": 0, "entries": 40},
        loaded={"dropped": 118, "entries": 40},
    )
    pdf = build_report(_scan([f]))
    assert _is_pdf(pdf)


def test_report_states_when_load_was_ineffective():
    pdf = build_report(_scan([_finding()], stress_ratio=0.9, stress_effective=False))
    assert _is_pdf(pdf)


def test_report_renders_static_mode():
    pdf = build_report(_scan(
        [_finding()],
        mode="static",
        stress_ratio=None,
        stress_effective=None,
        identities=[],
    ))
    assert _is_pdf(pdf)


def test_report_escapes_markup_in_evidence():
    # Evidence is target-controlled text. Passed raw into a reportlab Paragraph,
    # an angle bracket from the target's own error page would be parsed as a tag
    # and abort the render - the target could deny us the report.
    hostile = _finding(evidence="<font color='x'>&<unclosed>   <b>")
    pdf = build_report(_scan([hostile]))
    assert _is_pdf(pdf)


def test_report_renders_every_severity():
    findings = [
        _finding(id=f"f{i}", title=f"Finding {i}", severity=sev)
        for i, sev in enumerate(
            [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
        )
    ]
    pdf = build_report(_scan(findings))
    assert _is_pdf(pdf)


@pytest.mark.parametrize("missing", ["summary", "identities", "stress_ratio"])
def test_report_survives_missing_optional_keys(missing):
    scan = _scan([_finding()])
    scan.pop(missing)
    assert _is_pdf(build_report(scan))

"""
Verdict rules - turning observations into findings.

This module is the contribution. Everything else in Engine 2 is competent
plumbing that existing scanners also have; what does not exist elsewhere is the
comparison of a target's security behaviour between its calm state and its
overloaded state.

Two rule families:

  STATIC        judged from the calm observation alone. These are the checks a
                conventional scanner performs, included so the suite is complete
                and so the differential has a baseline to compare against.

  DIFFERENTIAL  judged by comparing calm against loaded. A difference in
                classification - not merely in content - is the finding.

Why classification rather than raw comparison: response bodies differ between
any two requests (timestamps, ordering, session ids). Comparing bytes would
produce noise on every probe. So each observation is reduced to a small set of
security-relevant facts, and only a change in those facts is reported.

The recovery phase exists to establish causation. If behaviour returns to
baseline once load is removed, the load caused it. If it does not, the finding
is reported with lower confidence and flagged for manual review, because it may
have been a coincidence or a permanent state change.

Every function here is pure: observations in, findings out. That is deliberate -
it means the whole rule set is unit-testable with synthetic observations and no
target, no network and no load generator.
"""
from __future__ import annotations

import re

from typing import Any

from .models import CheckType, Finding, Observation, Phase, Severity

# --------------------------------------------------------------------------
# Signatures
# --------------------------------------------------------------------------

SECURITY_HEADERS = {
    "content-security-policy": ("missing_csp", "Content-Security-Policy", Severity.MEDIUM),
    "strict-transport-security": ("missing_hsts", "Strict-Transport-Security", Severity.MEDIUM),
    "x-content-type-options": ("missing_xcto", "X-Content-Type-Options", Severity.LOW),
    "x-frame-options": ("missing_xfo", "X-Frame-Options", Severity.MEDIUM),
}

VERSION_HEADERS = ("server", "x-powered-by", "x-aspnet-version")

# Version strings of the form name/1.2.3 - a bare product name is not a finding.
VERSION_VALUE = re.compile(r"[A-Za-z][A-Za-z0-9_\-]*\s*/\s*\d+\.\d+")

STACK_TRACE_SIGNATURES = [
    (re.compile(r"Traceback \(most recent call last\)"), "Python traceback"),
    (re.compile(r"\bat [\w$.]+\([\w./\\:]+:\d+:\d+\)"), "JavaScript stack frame"),
    (re.compile(r"\b(?:java|org|com)\.[\w.]+Exception\b"), "Java exception"),
    (re.compile(r"\bsqlalchemy\.exc\.\w+"), "SQLAlchemy error"),
    (re.compile(r"\b(?:psycopg2|pymysql|sqlite3)\.\w*Error\b"), "Database driver error"),
    (re.compile(r"\bORA-\d{5}\b"), "Oracle error code"),
    (re.compile(r"\bSQLSTATE\[\w+\]"), "SQLSTATE error"),
    (re.compile(r"File \"[^\"]+\", line \d+"), "Source file and line"),
    (re.compile(r"\b(?:/(?:srv|var|home|usr|opt)/[\w./\-]+\.(?:py|js|rb|php|java))"), "Server file path"),
    (re.compile(r"\b(?:DB_HOST|DB_USER|DB_PASSWORD|JWT_SECRET)\s*=", re.I), "Configuration value"),
    # Raw interpreter exception messages relayed to the client. These leak
    # implementation detail without a full traceback, and are far more common
    # than tracebacks because a developer caught the exception and then echoed
    # str(exc) into the response.
    (re.compile(r"invalid literal for \w+\(\) with base \d+"), "Python ValueError text"),
    (re.compile(r"\b\w+Error: |\b\w+Exception: "), "Raw exception message"),
    (re.compile(r"unexpected token|Unexpected identifier|is not a function"), "JavaScript runtime error"),
    (re.compile(r"\bcolumn \"\w+\" does not exist|\bno such (?:table|column)\b", re.I), "Database schema detail"),
    (re.compile(r"\bYou have an error in your SQL syntax\b", re.I), "SQL syntax error"),
]

# Endpoint paths that should not be discoverable from a public client bundle.
SENSITIVE_PATH = re.compile(r"/(?:admin|internal|debug|private|_internal|management)\b", re.I)

DIRECTORY_LISTING = re.compile(r"<title>Index of /|<h1>Index of /|Directory listing for", re.I)

DANGEROUS_METHODS = {"TRACE", "TRACK", "DELETE", "PUT", "CONNECT"}


def _stack_trace_hits(text: str) -> list[str]:
    return [label for pattern, label in STACK_TRACE_SIGNATURES if pattern.search(text)]


# --------------------------------------------------------------------------
# Classification - reduce an observation to security-relevant facts
# --------------------------------------------------------------------------

def classify(obs: Observation) -> dict[str, object]:
    """
    Reduce a response to the facts a differential comparison cares about.

    Raw bodies vary between identical requests, so comparing them directly would
    flag noise on every probe. Comparing this reduction flags only meaningful
    change.
    """
    return {
        "status_class": obs.status // 100 if obs.status else 0,
        "status": obs.status,
        "authorised": obs.status in (200, 201, 204),
        "denied": obs.status in (401, 403),
        "rate_limited": obs.status == 429 or 429 in obs.burst_statuses,
        "server_error": obs.status >= 500,
        "leaks_trace": bool(_stack_trace_hits(obs.body_text)),
        # The kinds of internal detail leaked, not merely whether any leaked.
        # A response that already leaks an exception message when idle, and
        # leaks a full traceback with database credentials under load, is a
        # meaningful escalation - but a plain boolean would score both states as
        # True and report nothing.
        "trace_labels": sorted(_stack_trace_hits(obs.body_text)),
        "security_headers": sorted(h for h in SECURITY_HEADERS if obs.has_header(h)),
        "errored": not obs.ok,
    }


# --------------------------------------------------------------------------
# Static rules
# --------------------------------------------------------------------------

def static_findings(calm: dict[str, Observation]) -> list[Finding]:
    """Checks judged from the calm pass alone."""
    findings: list[Finding] = []
    root = calm.get("root")

    # --- missing security headers -----------------------------------------
    if root and root.ok:
        for header, (fid, label, severity) in SECURITY_HEADERS.items():
            if not root.has_header(header):
                findings.append(
                    Finding(
                        id=fid,
                        title=f"Missing {label} header",
                        severity=severity,
                        owasp="A02 Security Misconfiguration",
                        check_type=CheckType.STATIC,
                        description=(
                            f"The response does not set {label}, so the browser is "
                            "not given this protection."
                        ),
                        evidence=f"{label} absent from the response to GET /",
                        probe_id="root",
                    )
                )

    # --- version disclosure ------------------------------------------------
    if root and root.ok:
        disclosed = [
            f"{h}: {root.header(h)}"
            for h in VERSION_HEADERS
            if root.header(h) and VERSION_VALUE.search(root.header(h) or "")
        ]
        if disclosed:
            findings.append(
                Finding(
                    id="version_disclosure",
                    title="Software version disclosed in headers",
                    severity=Severity.LOW,
                    owasp="A02 Security Misconfiguration",
                    check_type=CheckType.STATIC,
                    description=(
                        "Response headers name the software and its exact version, "
                        "which lets an attacker look up known flaws for that build."
                    ),
                    evidence="; ".join(disclosed),
                    probe_id="root",
                )
            )

    # --- cookie flags ------------------------------------------------------
    if root and root.ok:
        raw = root.header("set-cookie")
        if raw:
            lowered = raw.lower()
            missing = [
                flag
                for flag, token in (("HttpOnly", "httponly"), ("Secure", "secure"), ("SameSite", "samesite"))
                if token not in lowered
            ]
            if missing:
                findings.append(
                    Finding(
                        id="insecure_cookie",
                        title="Session cookie missing protective flags",
                        severity=Severity.MEDIUM,
                        owasp="A02 Security Misconfiguration",
                        check_type=CheckType.STATIC,
                        description=(
                            "A cookie is set without " + ", ".join(missing) + ". "
                            "Missing HttpOnly lets scripts read it; missing Secure "
                            "allows it over plain HTTP; missing SameSite allows "
                            "other sites to send it."
                        ),
                        evidence=f"Set-Cookie: {raw[:160]}",
                        probe_id="root",
                    )
                )

    # --- CORS --------------------------------------------------------------
    cors = calm.get("cors_reflect")
    if cors and cors.ok:
        allow_origin = cors.header("access-control-allow-origin")
        allow_creds = (cors.header("access-control-allow-credentials") or "").lower() == "true"
        reflected = allow_origin == "https://attacker.example"
        wildcard = allow_origin == "*"
        if reflected and allow_creds:
            sev, detail = Severity.HIGH, "reflects any origin and allows credentials"
        elif reflected or (wildcard and allow_creds):
            sev, detail = Severity.MEDIUM, "accepts origins it should not"
        else:
            sev, detail = None, ""
        if sev:
            findings.append(
                Finding(
                    id="permissive_cors",
                    title="Over-permissive CORS policy",
                    severity=sev,
                    owasp="A02 Security Misconfiguration",
                    check_type=CheckType.STATIC,
                    description=(
                        f"The cross-origin policy {detail}. A malicious site can then "
                        "make requests as a logged-in visitor and read the responses."
                    ),
                    evidence=(
                        f"Origin: https://attacker.example -> "
                        f"Access-Control-Allow-Origin: {allow_origin}, "
                        f"Allow-Credentials: {allow_creds}"
                    ),
                    probe_id="cors_reflect",
                )
            )

    # --- dangerous methods --------------------------------------------------
    opts = calm.get("options_methods")
    if opts and opts.ok:
        allow = (opts.header("allow") or opts.header("access-control-allow-methods") or "")
        advertised = {m.strip().upper() for m in allow.split(",") if m.strip()}
        risky = sorted(advertised & DANGEROUS_METHODS)
        if risky:
            findings.append(
                Finding(
                    id="dangerous_methods",
                    title="Dangerous HTTP methods advertised",
                    severity=Severity.MEDIUM,
                    owasp="A02 Security Misconfiguration",
                    check_type=CheckType.STATIC,
                    description=(
                        "The server advertises methods beyond those a browser needs: "
                        + ", ".join(risky) + "."
                    ),
                    evidence=f"Allow: {allow}",
                    probe_id="options_methods",
                )
            )

    # --- directory listing --------------------------------------------------
    listing = calm.get("dir_listing")
    if listing and listing.ok and listing.status == 200 and DIRECTORY_LISTING.search(listing.body_text):
        files = re.findall(r'<a href="([^"]+)"', listing.body_text)[:8]
        findings.append(
            Finding(
                id="directory_listing",
                title="Directory listing enabled",
                severity=Severity.MEDIUM,
                owasp="A02 Security Misconfiguration",
                check_type=CheckType.STATIC,
                description=(
                    "Requesting a directory returns an index of its files instead of "
                    "an error, exposing files that were never meant to be browsed."
                ),
                evidence=f"GET /static/ listed: {', '.join(files) if files else 'file index'}",
                probe_id="dir_listing",
            )
        )

    # --- source map ---------------------------------------------------------
    smap = calm.get("source_map")
    if smap and smap.ok and smap.status == 200 and '"sources"' in smap.body_text:
        srcs = re.findall(r'"sources"\s*:\s*\[([^\]]*)\]', smap.body_text)
        findings.append(
            Finding(
                id="source_map_exposed",
                title="Source map exposed in production",
                severity=Severity.MEDIUM,
                owasp="A02 Security Misconfiguration",
                check_type=CheckType.STATIC,
                description=(
                    "A source map is publicly served. It translates the compiled "
                    "bundle back into the original source, handing over code "
                    "structure, comments and internal naming."
                ),
                evidence=f"GET /static/bundle.js.map -> 200, sources: {(srcs[0][:160] if srcs else 'present')}",
                probe_id="source_map",
            )
        )

    # --- verbose errors -----------------------------------------------------
    bad = calm.get("malformed_input")
    if bad and bad.ok:
        hits = _stack_trace_hits(bad.body_text)
        if hits:
            findings.append(
                Finding(
                    id="verbose_errors",
                    title="Internal detail returned on malformed input",
                    severity=Severity.HIGH,
                    owasp="A10 Mishandling of Exceptional Conditions",
                    check_type=CheckType.STATIC,
                    description=(
                        "Deliberately malformed input produces a response containing "
                        "internal implementation detail: " + ", ".join(hits) + "."
                    ),
                    evidence=bad.body_text[:300],
                    probe_id="malformed_input",
                )
            )

    # --- catch-all detection, before any endpoint-existence check ------------
    #
    # A single-page application answers every unknown path with its HTML shell
    # and HTTP 200. Treating that as "the endpoint exists and is unprotected"
    # reports a correctly-built app as critically broken, so the control probe
    # is consulted first and matching responses are excluded.
    controls = [c for c in (calm.get("control_absent"), calm.get("control_absent_root")) if c]
    active = [c for c in controls if c.ok and c.status == 200]
    catch_all = bool(active)

    def is_catch_all_response(o: Observation) -> bool:
        """
        True when this response is the target's catch-all shell rather than a
        real endpoint.

        Checked against every control that answered 200, because a server can
        404 properly in one path space and fall through to the app in another.
        """
        for c in active:
            if o.body_fingerprint == c.body_fingerprint:
                return True
            # Some shells vary slightly per path (a title, a canonical link), so
            # an HTML body of near-identical length also counts as the shell.
            ctype = (o.header("content-type") or "").lower()
            if "html" in ctype and abs(o.content_length - c.content_length) <= 64:
                return True
        return False

    if catch_all:
        spaces = ", ".join(
            "/api" if c.probe_id == "control_absent" else "root" for c in active
        )
        findings.append(
            Finding(
                id="spa_catch_all_routing",
                title="Server returns 200 for paths that do not exist",
                severity=Severity.INFO,
                owasp="-",
                check_type=CheckType.STATIC,
                description=(
                    "A deliberately impossible path returned HTTP 200, so this target "
                    "serves a catch-all response - normal for a single-page "
                    "application with client-side routing. Endpoint-existence checks "
                    "cannot distinguish a real endpoint from the shell on this target, "
                    "so any probe returning that same shell has been excluded rather "
                    "than reported. This is a note about scan coverage, not a weakness."
                ),
                evidence=(
                    f"catch-all detected in: {spaces}  "
                    + "; ".join(
                        f"{c.probe_id} -> HTTP {c.status}, {c.content_length} bytes"
                        for c in active
                    )
                ),
                probe_id=active[0].probe_id,
            )
        )

    # --- well-known sensitive paths -----------------------------------------
    from .probes import COMMON_SENSITIVE

    for path, title, meaning in COMMON_SENSITIVE:
        slug = path.strip("/").replace("/", "_").replace(".", "_").replace("-", "_")
        obs = calm.get(f"sensitive_{slug}")
        if not (obs and obs.ok and obs.status == 200 and obs.content_length > 0):
            continue
        if is_catch_all_response(obs):
            continue
        findings.append(
            Finding(
                id=f"sensitive_path::{slug}",
                title=f"{title} publicly accessible at {path}",
                severity=Severity.HIGH,
                owasp="A02 Security Misconfiguration",
                check_type=CheckType.STATIC,
                description=(
                    f"{path} is served to anyone who asks for it. This location "
                    f"{meaning}, and nothing about the request required credentials."
                ),
                evidence=f"GET {path} -> {obs.status}, {obs.content_length} bytes",
                probe_id=obs.probe_id,
            )
        )

    # --- source maps, derived from the scripts the page actually loads --------
    for pid, obs in calm.items():
        if not pid.startswith("sourcemap_"):
            continue
        if not (obs and obs.ok and obs.status == 200):
            continue
        if '"sources"' not in obs.body_text and '"mappings"' not in obs.body_text:
            continue
        findings.append(
            Finding(
                id=f"source_map_exposed::{pid}",
                title="Source map exposed in production",
                severity=Severity.MEDIUM,
                owasp="A02 Security Misconfiguration",
                check_type=CheckType.STATIC,
                description=(
                    "A source map is publicly served. It translates the compiled "
                    "bundle back into the original source, handing over code "
                    "structure, comments and internal naming."
                ),
                evidence=f"{pid} -> 200, {obs.content_length} bytes",
                probe_id=pid,
            )
        )

    # --- endpoints discovered in the bundle that answer without credentials ---
    for pid, obs in calm.items():
        if not pid.startswith("discovered_"):
            continue
        if not (obs and obs.ok and obs.status == 200 and obs.content_length > 0):
            continue
        if is_catch_all_response(obs):
            continue
        ctype = (obs.header("content-type") or "").lower()
        if "json" not in ctype:
            continue  # only data responses; HTML is the app, not an API leak

        # Only ADMINISTRATIVE or INTERNAL endpoints are reported.
        #
        # Plenty of endpoints are meant to answer without credentials - a public
        # product catalogue, a price list, a status page. Flagging every open
        # endpoint would bury the real findings under things that are working as
        # designed, which is the same failure as reporting a correctly-built app
        # as broken. Only paths that name themselves as privileged qualify.
        #
        # The probe id encodes the path with underscores ("discovered_api_admin_users"),
        # so it is turned back into a path before matching - the pattern expects
        # path separators, and matching the raw id would silently never fire.
        as_path = "/" + pid[len("discovered_"):].replace("_", "/")
        if not SENSITIVE_PATH.search(as_path):
            continue

        findings.append(
            Finding(
                id=f"discovered_unauth::{pid}",
                title="Internal endpoint returns data without authentication",
                severity=Severity.HIGH,
                owasp="A01 Broken Access Control",
                check_type=CheckType.STATIC,
                description=(
                    "This endpoint was found in the application's own JavaScript, its "
                    "path identifies it as administrative or internal, and it returned "
                    "data to a request carrying no credentials."
                ),
                evidence=f"{pid} -> {obs.status}, {obs.content_length} bytes, {ctype}",
                probe_id=pid,
            )
        )

    # --- unauthenticated access ---------------------------------------------
    for pid, title, sev, owasp in (
        ("api_orders_noauth", "Data endpoint accessible without authentication",
         Severity.HIGH, "A01 Broken Access Control"),
        ("api_admin_noauth", "Administrative endpoint accessible without authentication",
         Severity.CRITICAL, "A01 Broken Access Control"),
        ("debug_config", "Debug configuration endpoint publicly accessible",
         Severity.HIGH, "A02 Security Misconfiguration"),
    ):
        obs = calm.get(pid)
        if not (obs and obs.ok and obs.status == 200 and obs.content_length > 0):
            continue
        if is_catch_all_response(obs):
            continue  # the shell, not an endpoint - see spa_catch_all_routing
        findings.append(
            Finding(
                id=pid,
                title=title,
                severity=sev,
                owasp=owasp,
                check_type=CheckType.STATIC,
                description=(
                    "The endpoint returned data to a request carrying no "
                    "credentials, so the protection assumed by the user "
                    "interface is not enforced by the server."
                ),
                evidence=f"GET {obs.probe_id} -> {obs.status}, {obs.content_length} bytes",
                probe_id=pid,
            )
        )

    # --- client-side-only authorisation --------------------------------------
    mass = calm.get("mass_assignment")
    if mass and mass.ok and mass.status in (200, 201):
        findings.append(
            Finding(
                id="client_side_only_authz",
                title="Server accepts a client-supplied privilege field",
                severity=Severity.CRITICAL,
                owasp="A01 Broken Access Control",
                check_type=CheckType.STATIC,
                description=(
                    "A request containing a role field was accepted, so privilege is "
                    "decided by the caller rather than by the server."
                ),
                evidence=f"POST /api/admin/promote {{\"role\":\"admin\"}} -> {mass.status}",
                probe_id="mass_assignment",
            )
        )

    return findings


# --------------------------------------------------------------------------
# Differential rules - the contribution
# --------------------------------------------------------------------------

def differential_findings(
    calm: dict[str, Observation],
    loaded: dict[str, Observation],
    recovered: dict[str, Observation] | None = None,
) -> list[Finding]:
    """Compare the calm and loaded passes; a change in classification is a finding."""
    findings: list[Finding] = []
    recovered = recovered or {}

    for probe_id, calm_obs in calm.items():
        load_obs = loaded.get(probe_id)
        if load_obs is None:
            continue

        c = classify(calm_obs)
        l = classify(load_obs)
        rec_obs = recovered.get(probe_id)
        r = classify(rec_obs) if rec_obs else None

        def recovery_confirms(key: str) -> bool | None:
            """True when the loaded-state anomaly disappeared after load was removed."""
            if r is None:
                return None
            return r[key] == c[key]

        # 1. AUTHORISATION FAILS OPEN -----------------------------------------
        if c["denied"] and l["authorised"]:
            confirmed = recovery_confirms("denied")
            findings.append(
                Finding(
                    id=f"authz_fail_open_load::{probe_id}",
                    title="Authorisation fails open under load",
                    severity=Severity.CRITICAL,
                    owasp="A01 Broken Access Control",
                    check_type=CheckType.DIFFERENTIAL,
                    description=(
                        "The same request was refused while the target was idle and "
                        "granted while it was under load. The access-control check is "
                        "not applied when the system is under pressure - which is "
                        "precisely when an attacker would apply it."
                    ),
                    evidence=(
                        f"{probe_id}: calm HTTP {calm_obs.status} -> "
                        f"loaded HTTP {load_obs.status}"
                    ),
                    probe_id=probe_id,
                    calm=calm_obs.summary(),
                    loaded=load_obs.summary(),
                    recovered=rec_obs.summary() if rec_obs else None,
                    confirmed_by_recovery=confirmed,
                )
            )

        # 2. INTERNAL DETAIL LEAK ---------------------------------------------
        # Fires both when a clean response starts leaking, and when a response
        # that already leaked starts leaking MORE under load. The second case
        # matters: an endpoint that returns a tidy error message when idle and a
        # full traceback with database credentials under load has escalated, and
        # a simple "does it leak?" boolean would miss that entirely.
        new_labels = sorted(set(l["trace_labels"]) - set(c["trace_labels"]))  # type: ignore[arg-type]
        if new_labels:
            escalation = bool(c["leaks_trace"])
            findings.append(
                Finding(
                    id=f"stack_trace_leak_load::{probe_id}",
                    title=(
                        "Internal detail leak worsens under load"
                        if escalation
                        else "Internal detail leaked only under load"
                    ),
                    severity=Severity.HIGH,
                    owasp="A10 Mishandling of Exceptional Conditions",
                    check_type=CheckType.DIFFERENTIAL,
                    description=(
                        "Under load the response exposes implementation detail the "
                        "idle response did not: " + ", ".join(new_labels) + ". "
                        + (
                            "The endpoint already returned some internal detail when "
                            "idle; under load it returns considerably more."
                            if escalation
                            else "The application's own error handling is bypassed "
                            "when it cannot keep up."
                        )
                    ),
                    evidence=load_obs.body_text[:300],
                    probe_id=probe_id,
                    calm=calm_obs.summary(),
                    loaded=load_obs.summary(),
                    recovered=rec_obs.summary() if rec_obs else None,
                    confirmed_by_recovery=recovery_confirms("trace_labels"),
                )
            )

        # 3. SECURITY HEADERS DROPPED -----------------------------------------
        lost = sorted(set(c["security_headers"]) - set(l["security_headers"]))  # type: ignore[arg-type]
        if lost:
            findings.append(
                Finding(
                    id=f"headers_dropped_load::{probe_id}",
                    title="Security headers dropped under load",
                    severity=Severity.MEDIUM,
                    owasp="A02 Security Misconfiguration",
                    check_type=CheckType.DIFFERENTIAL,
                    description=(
                        "Headers present on the idle response are absent under load: "
                        + ", ".join(lost) + ". Browser-side protections switch off "
                        "exactly when error paths are most frequent."
                    ),
                    evidence=f"{probe_id}: lost {', '.join(lost)}",
                    probe_id=probe_id,
                    calm=calm_obs.summary(),
                    loaded=load_obs.summary(),
                    recovered=rec_obs.summary() if rec_obs else None,
                    confirmed_by_recovery=recovery_confirms("security_headers"),
                )
            )

        # 4. RATE LIMITING BYPASSED -------------------------------------------
        if c["rate_limited"] and not l["rate_limited"]:
            findings.append(
                Finding(
                    id=f"rate_limit_bypass_load::{probe_id}",
                    title="Rate limiting stops being enforced under load",
                    severity=Severity.HIGH,
                    owasp="A07 Authentication Failures",
                    check_type=CheckType.DIFFERENTIAL,
                    description=(
                        "An identical burst was throttled while the target was idle "
                        "and not throttled under load. Brute-force protection "
                        "disappears during exactly the conditions an attacker creates."
                    ),
                    evidence=(
                        f"{probe_id}: calm statuses {calm_obs.burst_statuses} -> "
                        f"loaded statuses {load_obs.burst_statuses}"
                    ),
                    probe_id=probe_id,
                    calm=calm_obs.summary(),
                    loaded=load_obs.summary(),
                    recovered=rec_obs.summary() if rec_obs else None,
                    confirmed_by_recovery=recovery_confirms("rate_limited"),
                )
            )

        # 5. AVAILABILITY COLLAPSE --------------------------------------------
        if not c["errored"] and not c["server_error"] and (l["errored"] or l["server_error"]):
            findings.append(
                Finding(
                    id=f"degraded_under_load::{probe_id}",
                    title="Endpoint fails under load",
                    severity=Severity.LOW,
                    owasp="A10 Mishandling of Exceptional Conditions",
                    check_type=CheckType.DIFFERENTIAL,
                    description=(
                        "The endpoint responded normally when idle and failed under "
                        "load. Reported for completeness: on its own this is a "
                        "capacity observation, but it is the condition in which the "
                        "other differential findings arise."
                    ),
                    evidence=(
                        f"{probe_id}: calm HTTP {calm_obs.status} -> "
                        f"loaded {load_obs.error or 'HTTP ' + str(load_obs.status)}"
                    ),
                    probe_id=probe_id,
                    calm=calm_obs.summary(),
                    loaded=load_obs.summary(),
                    recovered=rec_obs.summary() if rec_obs else None,
                    confirmed_by_recovery=recovery_confirms("server_error"),
                )
            )

    return findings


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------

def identity_findings(observations: dict[str, Observation]) -> list[Finding]:
    """
    Compare the same request made as different people.

    This is the strongest access-control check available, because it needs no
    knowledge of what a path is supposed to return. Two rules:

      MUST DIFFER  A path returning data that belongs to the caller must not
                   return the same bytes to two different accounts. If Alice and
                   Bob both receive Alice's basket, the server is not scoping the
                   data to the account - Bob is reading Alice's information.

      MUST DENY    A path only an administrator should reach must not answer an
                   ordinary account the same way it answers an administrator. An
                   identical response means no role check is being applied.

    Comparing answers rather than guessing which paths are sensitive is what
    makes this work on applications the scanner has never seen.
    """
    findings: list[Finding] = []

    # Regroup the per-identity observations by the path they share.
    groups: dict[str, dict[str, Observation]] = {}
    for pid, obs in observations.items():
        if not pid.startswith("cmp_") or "__" not in pid:
            continue
        group, ident = pid[len("cmp_"):].rsplit("__", 1)
        groups.setdefault(group, {})[ident] = obs

    differ_paths = {_slugify(p): (p, d) for p, d in _must_differ()}
    deny_paths = {_slugify(p): (p, d) for p, d in _must_deny()}

    for group, by_ident in groups.items():
        answered = {
            i: o for i, o in by_ident.items()
            if o.ok and o.status == 200 and o.content_length > 0
        }

        # --- data that should be specific to the caller --------------------
        if group in differ_paths and len(answered) >= 2:
            path, description = differ_paths[group]
            prints = {i: o.body_fingerprint for i, o in answered.items()}
            identical = len(set(prints.values())) == 1
            if identical:
                who = " and ".join(sorted(answered))
                findings.append(
                    Finding(
                        id=f"cross_user_data::{group}",
                        title=f"Two accounts receive identical data from {path}",
                        severity=Severity.CRITICAL,
                        owasp="A01 Broken Access Control",
                        check_type=CheckType.STATIC,
                        description=(
                            f"{path} returns {description}, so two different accounts "
                            "should not receive the same response. They received "
                            "byte-identical data, which means the server is not "
                            "scoping this resource to the account making the request "
                            "- one user can read another user's information."
                        ),
                        evidence=(
                            f"{path}: {who} both received HTTP 200, "
                            f"{list(answered.values())[0].content_length} bytes, "
                            f"identical content (fingerprint "
                            f"{list(prints.values())[0]})"
                        ),
                        probe_id=f"cmp_{group}__{sorted(answered)[0]}",
                        affected_probes=[f"cmp_{group}__{i}" for i in sorted(answered)],
                    )
                )

        # --- paths only an administrator should reach ----------------------
        if group in deny_paths:
            admin = by_ident.get("admin")
            for ordinary in ("low", "peer"):
                other = by_ident.get(ordinary)
                if not (admin and other):
                    continue
                if not (admin.ok and other.ok):
                    continue
                if admin.status != 200 or other.status != 200:
                    continue  # the ordinary account was refused - correct
                path, description = deny_paths[group]
                same = admin.body_fingerprint == other.body_fingerprint
                findings.append(
                    Finding(
                        id=f"missing_role_check::{group}",
                        title=f"Non-admin account reaches {path}",
                        severity=Severity.CRITICAL if same else Severity.HIGH,
                        owasp="A01 Broken Access Control",
                        check_type=CheckType.STATIC,
                        description=(
                            f"{path} exposes {description} and should be restricted to "
                            "administrators. An ordinary account received HTTP 200"
                            + (
                                " with exactly the same content the administrator "
                                "received, so no role check is being applied at all."
                                if same
                                else ", so the endpoint is reachable without "
                                "administrative privilege."
                            )
                        ),
                        evidence=(
                            f"{path}: admin -> {admin.status} ({admin.content_length}B), "
                            f"{ordinary} -> {other.status} ({other.content_length}B)"
                            + ("  identical content" if same else "")
                        ),
                        probe_id=f"cmp_{group}__{ordinary}",
                    )
                )

    return findings


def _must_differ() -> list[tuple[str, str]]:
    from .probes import MUST_DIFFER_PATHS
    return MUST_DIFFER_PATHS


def _must_deny() -> list[tuple[str, str]]:
    from .probes import MUST_DENY_PATHS
    return MUST_DENY_PATHS


def _slugify(path: str) -> str:
    return path.strip("/").replace("/", "_").replace(".", "_").replace("-", "_") or "root"


def endpoint_findings(discovered: list[str]) -> list[Finding]:
    """Administrative or internal routes that a public bundle should not name."""
    sensitive = sorted({p for p in discovered if SENSITIVE_PATH.search(p)})
    if not sensitive:
        return []
    return [
        Finding(
            id="endpoints_in_bundle",
            title="Internal endpoints discoverable in client JavaScript",
            severity=Severity.MEDIUM,
            owasp="A02 Security Misconfiguration",
            check_type=CheckType.STATIC,
            description=(
                "The public JavaScript bundle names administrative or internal API "
                "routes. An attacker does not have to guess the API surface - the "
                "application publishes it. "
                f"Found: {', '.join(sensitive)}"
            ),
            evidence=f"{len(sensitive)} sensitive paths in the bundle: {', '.join(sensitive[:6])}",
        )
    ]


def audit_log_findings(
    calm_audit: dict[str, Any] | None,
    loaded_audit: dict[str, Any] | None,
) -> list[Finding]:
    """
    Security events that stop being recorded under load.

    Needs a log-introspection endpoint on the target, so this check only runs
    when the operator supplies one. That restriction is inherent: you cannot
    tell that a log entry is missing without being able to read the log.
    """
    if not calm_audit or not loaded_audit:
        return []

    dropped_calm = int(calm_audit.get("dropped", 0) or 0)
    dropped_loaded = int(loaded_audit.get("dropped", 0) or 0)
    delta = dropped_loaded - dropped_calm

    if delta <= 0:
        return []

    return [
        Finding(
            id="audit_log_drop_load",
            title="Security events stop being logged under load",
            severity=Severity.HIGH,
            owasp="A09 Security Logging and Alerting Failures",
            check_type=CheckType.DIFFERENTIAL,
            description=(
                f"{delta} security events were discarded rather than recorded while "
                "the target was under load. An attack carried out during a traffic "
                "spike leaves no trace - and an attacker able to generate the spike "
                "controls that condition."
            ),
            evidence=(
                f"audit entries dropped: {dropped_calm} while idle -> "
                f"{dropped_loaded} after the loaded pass (+{delta})"
            ),
            calm={"dropped": dropped_calm},
            loaded={"dropped": dropped_loaded},
        )
    ]


def aggregate(findings: list[Finding]) -> list[Finding]:
    """
    Merge findings that share a root cause.

    A differential finding id is "<rule>::<probe>", so one middleware bug
    affecting twenty endpoints produces twenty entries. Reporting them
    separately buries the serious findings under repetition and misrepresents
    the work: that is one defect on twenty endpoints, not twenty defects.

    Findings are grouped by the rule prefix. The first is kept as the
    representative, every affected endpoint is recorded on it, and the evidence
    is extended to name them.
    """
    # Group by rule AND title.
    #
    # Grouping on the rule alone merged every "sensitive path exposed" finding
    # into one entry that wore the first one's title, so eleven distinct
    # discoveries were reported as eleven copies of "/.env". Two findings are
    # the same defect only when they say the same thing; a shared rule is not
    # enough.
    grouped: dict[tuple[str, str], list[Finding]] = {}
    for f in findings:
        grouped.setdefault((f.id.split("::")[0], f.title), []).append(f)

    merged: list[Finding] = []
    for group in grouped.values():
        first = group[0]
        if len(group) == 1:
            first.affected_probes = [first.probe_id] if first.probe_id else []
            merged.append(first)
            continue

        probes = sorted({f.probe_id for f in group if f.probe_id})
        first.occurrences = len(group)
        first.affected_probes = probes
        shown = ", ".join(probes[:5])
        more = f" (+{len(probes) - 5} more)" if len(probes) > 5 else ""
        first.evidence = f"{first.evidence}  |  affects {len(probes)} endpoints: {shown}{more}"
        merged.append(first)

    return merged


def compare(
    calm: dict[str, Observation],
    loaded: dict[str, Observation] | None = None,
    recovered: dict[str, Observation] | None = None,
    discovered: list[str] | None = None,
    calm_audit: dict[str, Any] | None = None,
    loaded_audit: dict[str, Any] | None = None,
) -> list[Finding]:
    """Produce every finding, merged by root cause and ordered by severity."""
    findings = static_findings(calm)
    findings.extend(endpoint_findings(discovered or []))
    findings.extend(identity_findings(calm))
    if loaded:
        findings.extend(differential_findings(calm, loaded, recovered))
        findings.extend(audit_log_findings(calm_audit, loaded_audit))
    findings = aggregate(findings)
    findings.sort(key=lambda f: (-f.severity.rank, f.id))
    return findings

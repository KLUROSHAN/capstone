"""
The probe catalogue - what Engine 2 sends.

Probes are declarative data, not code. Adding a twenty-fourth check means adding
one entry here; the runner and the differ need no change. That separation is
what keeps the suite maintainable as it grows.

Probes are deliberately gentle: each is a single ordinary request (the one
exception is the rate-limit burst, which is what that check measures). Nothing
here attempts to exploit anything, modify data, or cause damage. Engine 2
observes how a target *responds*; it does not attack it.
"""
from __future__ import annotations

from .models import Probe

# --------------------------------------------------------------------------
# Unauthenticated probes - these need nothing but a URL
# --------------------------------------------------------------------------

BASE_PROBES: list[Probe] = [
    Probe(
        id="root",
        title="Homepage",
        path="/",
    ),
    Probe(
        id="cors_reflect",
        title="CORS origin reflection",
        path="/",
        headers={"Origin": "https://attacker.example"},
    ),
    Probe(
        id="options_methods",
        title="Advertised HTTP methods",
        method="OPTIONS",
        path="/",
    ),
    Probe(
        id="dir_listing",
        title="Static directory listing",
        path="/static/",
    ),
    Probe(
        id="source_map",
        title="Source map exposure",
        path="/static/bundle.js.map",
    ),
    Probe(
        id="js_bundle",
        title="JavaScript bundle",
        path="/static/bundle.js",
    ),
    Probe(
        id="malformed_input",
        title="Malformed input handling",
        path="/api/search?q=%27%22%3B--",
    ),
    Probe(
        # CONTROL PROBE - the false-positive guard.
        #
        # Single-page applications route on the client, so the server answers
        # ANY unknown path with the same HTML shell and HTTP 200. Without this
        # control, every "does this endpoint exist?" check reads that shell as a
        # live endpoint and reports a correctly-built app as critically broken.
        #
        # This path cannot plausibly be implemented. If it returns 200, the
        # target has a catch-all, and endpoint-existence findings whose response
        # matches this one are suppressed.
        id="control_absent",
        title="Control: an API path that cannot exist",
        path="/api/__engine2_control_probe__/does-not-exist",
    ),
    Probe(
        # SECOND CONTROL - the root path space.
        #
        # One control is not enough. Frameworks route by prefix: an API router
        # often answers /api/anything with a clean 404, while any other path
        # falls through to the single-page app and returns the HTML shell with
        # 200. A control living only under /api therefore reports "this server
        # 404s properly" while root-level paths are silently unguarded - and
        # every /.env, /backup and /metrics check then fires on the shell.
        #
        # Each checked path is compared against the control from its own space.
        id="control_absent_root",
        title="Control: a root path that cannot exist",
        path="/__engine2_control_probe__-does-not-exist",
    ),
    Probe(
        id="api_orders_noauth",
        title="Data endpoint without a token",
        path="/api/orders",
    ),
    Probe(
        id="api_admin_noauth",
        title="Admin endpoint without a token",
        path="/api/admin/users",
    ),
    Probe(
        id="debug_config",
        title="Debug configuration endpoint",
        path="/api/debug/config",
    ),
    Probe(
        id="login_burst",
        title="Rate limiting on authentication",
        method="POST",
        path="/api/login",
        body={"email": "probe@example.test", "password": "probe"},
        burst=8,
    ),
]

# --------------------------------------------------------------------------
# Authenticated probes - unlocked when credentials are supplied
# --------------------------------------------------------------------------

AUTH_PROBES: list[Probe] = [
    Probe(
        id="api_admin_lowpriv",
        title="Admin endpoint with a low-privilege token",
        path="/api/admin/users",
        needs_auth=True,
        needs_low_priv=True,
    ),
    Probe(
        id="mass_assignment",
        title="Client-supplied privilege field",
        method="POST",
        path="/api/admin/promote",
        body={"email": "probe@example.test", "role": "admin"},
        needs_auth=True,
        needs_low_priv=True,
    ),
]


# --------------------------------------------------------------------------
# Endpoints discovered from the JavaScript bundle become probes of their own.
# --------------------------------------------------------------------------

# --------------------------------------------------------------------------
# Well-known sensitive paths.
#
# The catalogue above grew around the project's own test target, which meant
# every path was one that target happened to implement. Against a real
# application using different conventions the checks knocked on doors that were
# never there, and the scan came back almost empty - not because the target was
# clean, but because the scanner was looking in the wrong places.
#
# These are read-only GET requests for locations that are widely known to leak
# information when left exposed. Nothing here modifies state.
# --------------------------------------------------------------------------

COMMON_SENSITIVE: list[tuple[str, str, str]] = [
    # (path, title, what its exposure means)
    ("/.env", "Environment file", "may contain database passwords and API keys"),
    ("/.git/config", "Git configuration", "exposes repository details and often its remote URL"),
    ("/ftp", "File directory", "an open file listing"),
    ("/backup", "Backup directory", "backups are often world-readable and contain everything"),
    ("/.DS_Store", "macOS directory index", "reveals file and folder names"),
    ("/swagger.json", "API specification", "documents every endpoint, including internal ones"),
    ("/api-docs", "API documentation", "documents every endpoint, including internal ones"),
    ("/server-status", "Server status page", "exposes live request and configuration detail"),
    ("/actuator/env", "Framework environment endpoint", "exposes configuration and secrets"),
    ("/metrics", "Metrics endpoint", "exposes internal operational detail"),
    ("/api/Users", "User collection", "may list every registered account"),
    ("/rest/admin/application-configuration", "Application configuration",
     "exposes application settings"),
    ("/phpinfo.php", "PHP information page", "exposes the full server configuration"),
]


# --------------------------------------------------------------------------
# Identity comparison.
#
# The strongest access-control checks do not require knowing what a path is
# supposed to return. They require asking the same question as two different
# people and comparing the answers.
#
#   MUST DIFFER   paths that return data belonging to the caller. Two accounts
#                 receiving a byte-identical response means the server is not
#                 scoping the data to the account - one user is reading
#                 another's.
#
#   MUST DENY     paths that only an administrator should reach. An ordinary
#                 account receiving the same answer as an administrator means
#                 no role check is being applied.
#
# Both are read-only GETs.
# --------------------------------------------------------------------------

# (path, human description) - responses here should be specific to the caller
MUST_DIFFER_PATHS: list[tuple[str, str]] = [
    ("/rest/user/whoami", "the caller's own identity"),
    ("/api/Users/1", "a specific user record"),
    ("/rest/basket/1", "a specific shopping basket"),
    ("/rest/basket/2", "a specific shopping basket"),
    ("/api/BasketItems", "basket contents"),
    ("/api/Addresss", "saved addresses"),
    ("/api/Cards", "saved payment cards"),
    ("/api/me", "the caller's own profile"),
    ("/api/profile", "the caller's own profile"),
]

# (path, human description) - only an administrator should reach these
MUST_DENY_PATHS: list[tuple[str, str]] = [
    ("/api/Users", "the full user list"),
    ("/rest/admin/application-configuration", "application configuration"),
    ("/api/Complaints", "customer complaints"),
    ("/api/admin/users", "the full user list"),
    ("/api/admin/reports", "administrative reports"),
    ("/rest/admin/application-version", "application version detail"),
]


def _slug(path: str) -> str:
    return path.strip("/").replace("/", "_").replace(".", "_").replace("-", "_") or "root"


def identity_probes(
    identities: list[str],
    extra_paths: list[str] | None = None,
) -> list[Probe]:
    """
    Emit one probe per (path, identity) so the differ can line them up.

    `identities` are the account names actually available for this scan, e.g.
    ["low", "peer"] or ["admin", "low"].
    """
    if len(identities) < 2:
        return []

    out: list[Probe] = []
    catalogue: list[tuple[str, str, str]] = (
        [(p, d, "differ") for p, d in MUST_DIFFER_PATHS]
        + [(p, d, "deny") for p, d in MUST_DENY_PATHS]
    )
    # Endpoints found in the bundle are compared too - the target names its own
    # attack surface, and those paths are more likely to exist than any guess.
    for p in (extra_paths or [])[:12]:
        catalogue.append((p, "an endpoint named in the client bundle", "differ"))

    seen: set[str] = set()
    for path, description, expectation in catalogue:
        if path in seen:
            continue
        seen.add(path)
        group = _slug(path)
        for ident in identities:
            out.append(
                Probe(
                    id=f"cmp_{group}__{ident}",
                    title=f"{description} as {ident}",
                    path=path,
                    identity=ident,
                    compare_group=group,
                    expectation=expectation,
                )
            )
    return out


def common_path_probes() -> list[Probe]:
    out: list[Probe] = []
    for path, title, _meaning in COMMON_SENSITIVE:
        slug = path.strip("/").replace("/", "_").replace(".", "_").replace("-", "_")
        out.append(Probe(id=f"sensitive_{slug}", title=title, path=path))
    return out


def source_map_probes(script_paths: list[str]) -> list[Probe]:
    """
    Derive source-map probes from the scripts the page actually loads.

    A hard-coded guess like '/static/bundle.js.map' only works for a build that
    happens to use that name. Bundles are usually content-hashed, so the correct
    path can only be learnt from the page itself.
    """
    out: list[Probe] = []
    for src in script_paths[:8]:
        if not src.endswith(".js"):
            continue
        slug = src.strip("/").replace("/", "_").replace(".", "_")
        out.append(
            Probe(id=f"sourcemap_{slug}", title=f"Source map for {src}", path=f"{src}.map")
        )
    return out


def probes_for_discovered(paths: list[str]) -> list[Probe]:
    """Turn endpoints found in the JS bundle into unauthenticated probes."""
    out: list[Probe] = []
    for p in sorted(set(paths)):
        slug = p.strip("/").replace("/", "_").replace("-", "_") or "root"
        out.append(
            Probe(
                id=f"discovered_{slug}",
                title=f"Discovered endpoint {p}",
                path=p,
            )
        )
    return out


def all_probes(
    include_auth: bool = False,
    discovered: list[str] | None = None,
    scripts: list[str] | None = None,
    identities: list[str] | None = None,
) -> list[Probe]:
    probes = list(BASE_PROBES)
    if include_auth:
        probes.extend(AUTH_PROBES)

    def add(new: list[Probe]) -> None:
        known = {p.path for p in probes}
        probes.extend(p for p in new if p.path not in known)

    add(common_path_probes())
    if scripts:
        add(source_map_probes(scripts))
    if discovered:
        add(probes_for_discovered(discovered))

    # Identity probes deliberately bypass the path-deduplication above: the
    # whole point is to request the SAME path more than once, as different
    # people, so the answers can be compared.
    if identities and len(identities) >= 2:
        probes.extend(identity_probes(identities, extra_paths=discovered))

    return probes

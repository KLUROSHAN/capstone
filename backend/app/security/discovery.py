"""
Bundle analysis - the scanner configures itself from the target's own JavaScript.

A single-page application ships its entire client to the browser, and that
bundle names every API route the app talks to. Reading it gives Engine 2 an
endpoint list without the operator having to supply one - which is exactly how a
human tester approaches an SPA.

The same bundle frequently contains credentials that were never meant to be
public, because developers forget that "in the frontend code" means "downloaded
by every visitor".

Everything here is pure text analysis of content the target served publicly.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

# Patterns for credentials that are recognisably of a known shape. Matching a
# shape avoids the false positives that a generic "long string" rule produces.
SECRET_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("aws_access_key", "AWS access key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("stripe_secret", "Stripe secret key", re.compile(r"\bsk_live_[0-9a-zA-Z]{24,}\b")),
    ("stripe_test", "Stripe test key", re.compile(r"\bsk_test_[0-9a-zA-Z]{24,}\b")),
    ("google_api_key", "Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("slack_token", "Slack token", re.compile(r"\bxox[abprs]-[0-9A-Za-z\-]{10,}\b")),
    ("github_token", "GitHub token", re.compile(r"\bgh[pousr]_[0-9A-Za-z]{36,}\b")),
    ("private_key", "Private key block", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("jwt", "JSON Web Token", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{5,}\.[A-Za-z0-9_\-]{5,}\b")),
]

# Assignments to variables whose name suggests a credential.
NAMED_SECRET = re.compile(
    r"""["']?\b(\w*(?:api[_-]?key|secret|token|passwd|password|private[_-]?key)\w*)\b["']?\s*[:=]\s*["']([^"']{8,})["']""",
    re.IGNORECASE,
)

# Quoted strings that look like API paths.
ENDPOINT = re.compile(r"""["'`](/(?:api|rest|v\d|graphql|admin|internal)[A-Za-z0-9_\-/\.]*)["'`]""")

# Script sources referenced by the HTML.
SCRIPT_SRC = re.compile(r"""<script[^>]+src\s*=\s*["']([^"']+)["']""", re.IGNORECASE)

# Values that look like secrets but are placeholders.
PLACEHOLDER = re.compile(
    r"(your[_-]?key|example|placeholder|changeme|xxx+|<[^>]+>|\$\{)", re.IGNORECASE
)


@dataclass
class Secret:
    kind: str
    label: str
    value: str
    source: str

    @property
    def redacted(self) -> str:
        """Never print a full credential, even one the target made public."""
        v = self.value
        if len(v) <= 12:
            return v[:3] + "***"
        return f"{v[:6]}...{v[-4:]}"


@dataclass
class BundleReport:
    endpoints: list[str] = field(default_factory=list)
    secrets: list[Secret] = field(default_factory=list)
    scripts: list[str] = field(default_factory=list)
    bytes_analysed: int = 0


def find_scripts(html: str) -> list[str]:
    """Script sources referenced by an HTML page."""
    return [m.group(1) for m in SCRIPT_SRC.finditer(html)]


def find_endpoints(js: str) -> list[str]:
    """API-looking paths named inside JavaScript."""
    found = {m.group(1) for m in ENDPOINT.finditer(js)}
    # Strip trailing punctuation picked up by the quote match.
    cleaned = {p.rstrip("/.") or "/" for p in found}
    return sorted(cleaned)


def find_secrets(js: str, source: str) -> list[Secret]:
    """Credentials of a recognisable shape, plus credential-named assignments."""
    out: list[Secret] = []
    seen: set[str] = set()

    # Values matching a strong shape pattern are reported regardless of the
    # placeholder heuristic.
    #
    # The heuristic looks for words like "example" anywhere in the value, and an
    # earlier version applied it here too - which silently discarded anything
    # containing that substring, including AWS's own documented key format. A
    # credential that matches a provider-specific shape is specific enough to
    # stand on its own: a rare false positive is cheap to dismiss, while a
    # missed live key is not. The heuristic is applied only to the far looser
    # "assigned to a credential-sounding name" rule below.
    for kind, label, pattern in SECRET_PATTERNS:
        for m in pattern.finditer(js):
            value = m.group(0)
            if value in seen:
                continue
            seen.add(value)
            out.append(Secret(kind=kind, label=label, value=value, source=source))

    for m in NAMED_SECRET.finditer(js):
        name, value = m.group(1), m.group(2)
        if value in seen or PLACEHOLDER.search(value):
            continue
        # Skip short or obviously non-secret values.
        if len(value) < 12 or value.startswith("/"):
            continue
        seen.add(value)
        out.append(
            Secret(kind="named_assignment", label=f"Assignment to '{name}'", value=value, source=source)
        )

    return out


def analyse(sources: dict[str, str]) -> BundleReport:
    """
    Analyse fetched JavaScript.

    sources maps a URL or filename to its text content.
    """
    report = BundleReport()
    for source, text in sources.items():
        report.bytes_analysed += len(text)
        report.endpoints.extend(find_endpoints(text))
        report.secrets.extend(find_secrets(text, source))
    report.endpoints = sorted(set(report.endpoints))
    return report

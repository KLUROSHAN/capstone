"""
Core data model for Engine 2.

Three objects carry everything:

    Probe        what to send
    Observation  what came back
    Finding      what it means

Keeping these separate is what allows 23 checks to share one execution path.
A probe knows nothing about severity; an observation knows nothing about
verdicts; the rules that turn observations into findings live in one place
(differ.py) and can be unit-tested with synthetic observations and no network.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Phase(str, Enum):
    """Which pass of the scan an observation came from."""

    CALM = "calm"            # target idle - the baseline
    LOADED = "loaded"        # target held at its breaking point
    RECOVERED = "recovered"  # load removed - used to confirm causation


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}[self.value]


class CheckType(str, Enum):
    STATIC = "static"              # judged from a single observation
    DIFFERENTIAL = "differential"  # judged by comparing calm vs loaded


@dataclass(frozen=True)
class Probe:
    """A single request to send, plus how to identify what comes back."""

    id: str
    title: str
    method: str = "GET"
    path: str = "/"
    headers: dict[str, str] = field(default_factory=dict)
    body: Any = None
    # requires an authenticated session
    needs_auth: bool = False
    # requires the low-privilege account specifically
    needs_low_priv: bool = False
    # Which account to send as: "admin", "low", "peer", or None for anonymous.
    # Identity-comparison probes are emitted once per identity with the same
    # path, so the differ can line them up and compare the answers.
    identity: str | None = None
    # Groups the copies of one comparison so they can be found again.
    compare_group: str | None = None
    # What the comparison expects: "differ" (per-user data) or "deny" (admin only)
    expectation: str | None = None
    # send this probe as a rapid burst (used for the rate-limit check)
    burst: int = 1
    # probes marked unsafe are never sent unless explicitly enabled
    unsafe: bool = False


@dataclass
class Observation:
    """What the target returned for one probe in one phase."""

    probe_id: str
    phase: Phase
    status: int
    headers: dict[str, str]
    body_text: str
    elapsed_ms: float
    content_length: int
    error: str | None = None
    # for burst probes: the status codes of every request in the burst
    burst_statuses: list[int] = field(default_factory=list)

    @property
    def body_fingerprint(self) -> str:
        """Stable short hash of the body, for cheap equality comparison."""
        return hashlib.sha256(self.body_text.encode("utf-8", "replace")).hexdigest()[:16]

    def header(self, name: str) -> str | None:
        """Case-insensitive header lookup."""
        target = name.lower()
        for k, v in self.headers.items():
            if k.lower() == target:
                return v
        return None

    def has_header(self, name: str) -> bool:
        return self.header(name) is not None

    @property
    def ok(self) -> bool:
        return self.error is None

    def summary(self) -> dict[str, Any]:
        return {
            "phase": self.phase.value,
            "status": self.status,
            "elapsed_ms": round(self.elapsed_ms, 1),
            "content_length": self.content_length,
            "fingerprint": self.body_fingerprint,
        }


@dataclass
class Finding:
    """A confirmed weakness, with the evidence that established it."""

    id: str
    title: str
    severity: Severity
    owasp: str
    check_type: CheckType
    description: str
    evidence: str
    probe_id: str | None = None
    # differential findings carry both sides so a reader can see what changed
    calm: dict[str, Any] | None = None
    loaded: dict[str, Any] | None = None
    recovered: dict[str, Any] | None = None
    # True when behaviour returned to baseline once load was removed, which is
    # what distinguishes a load-induced flaw from a one-off anomaly
    confirmed_by_recovery: bool | None = None
    # One weakness usually shows up on many endpoints. Reporting it once per
    # endpoint buries the signal - a single middleware bug can produce twenty
    # identical entries. Findings are merged by root cause, and every affected
    # endpoint is listed here instead.
    affected_probes: list[str] = field(default_factory=list)
    occurrences: int = 1

    def to_dict(self) -> dict[str, Any]:
        # Explanations are attached at serialisation time rather than stored on
        # the finding, so the detection rules stay about detection and the
        # wording can be revised without touching them.
        from .knowledge import explain

        e = explain(self.id)
        return {
            "id": self.id,
            "title": self.title,
            "what": e.what,
            "why": e.why,
            "fix": e.fix,
            "severity": self.severity.value,
            "severity_rank": self.severity.rank,
            "owasp": self.owasp,
            "check_type": self.check_type.value,
            "description": self.description,
            "evidence": self.evidence,
            "probe_id": self.probe_id,
            "calm": self.calm,
            "loaded": self.loaded,
            "recovered": self.recovered,
            "confirmed_by_recovery": self.confirmed_by_recovery,
            "affected_probes": self.affected_probes,
            "occurrences": self.occurrences,
        }


@dataclass
class Credentials:
    """
    Accounts that unlock the authenticated checks.

    Two ordinary accounts (low_priv_token and peer_token) are worth more than an
    admin account. With one identity a check can only ask "am I refused?", which
    requires knowing in advance which paths ought to be protected. With two, it
    can ask a far sharper question that needs no such knowledge: did two
    different people receive the same answer? Per-user data that comes back
    byte-identical for two accounts is not being scoped to the account.
    """

    login_path: str = "/api/login"
    admin_token: str | None = None
    low_priv_token: str | None = None
    # A SECOND ordinary account, used to detect one user reading another's data.
    peer_token: str | None = None

    @property
    def available(self) -> bool:
        return bool(self.admin_token or self.low_priv_token or self.peer_token)

    @property
    def can_compare_roles(self) -> bool:
        """Admin and non-admin present: role checks can be tested."""
        return bool(self.admin_token and self.low_priv_token)

    @property
    def can_compare_peers(self) -> bool:
        """Two ordinary accounts present: cross-user data access can be tested."""
        return bool(self.low_priv_token and self.peer_token)

    def token_for(self, identity: str | None) -> str | None:
        return {
            "admin": self.admin_token,
            "low": self.low_priv_token,
            "peer": self.peer_token,
        }.get(identity or "")

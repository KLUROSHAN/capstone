"""
Probe execution - send the suite, record what came back.

The runner deliberately knows nothing about severity or verdicts. Its only job
is to turn probes into observations faithfully, including when a request fails:
a timeout under load IS the observation, so errors are recorded rather than
raised.

Two properties matter for the differential to be meaningful:

  * the identical suite runs in every phase, in the same order
  * probes run with bounded concurrency, so the scanner does not itself
    perturb the load level it is trying to measure against
"""
from __future__ import annotations

import asyncio
import time

import httpx

from .models import Credentials, Observation, Phase, Probe

DEFAULT_TIMEOUT = 15.0
DEFAULT_CONCURRENCY = 4
MAX_BODY_CHARS = 20_000


class ProbeRunner:
    def __init__(
        self,
        base_url: str,
        credentials: Credentials | None = None,
        timeout: float = DEFAULT_TIMEOUT,
        concurrency: int = DEFAULT_CONCURRENCY,
        verify_tls: bool = True,
    ):
        self.base_url = base_url.rstrip("/")
        self.credentials = credentials or Credentials()
        self.timeout = timeout
        self.semaphore = asyncio.Semaphore(concurrency)
        self.verify_tls = verify_tls

    def _headers_for(self, probe: Probe) -> dict[str, str]:
        headers = dict(probe.headers)
        headers.setdefault("User-Agent", "Engine2-SecurityProbe/1.0 (authorised testing)")
        # An identity-comparison probe names the account it must be sent as;
        # sending it as anyone else would compare the wrong things.
        if probe.identity:
            token = self.credentials.token_for(probe.identity)
            if token:
                headers["Authorization"] = f"Bearer {token}"
        elif probe.needs_auth:
            token = (
                self.credentials.low_priv_token
                if probe.needs_low_priv
                else self.credentials.admin_token
            )
            if token:
                headers["Authorization"] = f"Bearer {token}"
        return headers

    async def _send_one(
        self, client: httpx.AsyncClient, probe: Probe, phase: Phase
    ) -> Observation:
        url = self.base_url + probe.path
        headers = self._headers_for(probe)
        started = time.perf_counter()

        try:
            if probe.burst > 1:
                statuses: list[int] = []
                last: httpx.Response | None = None
                for _ in range(probe.burst):
                    r = await client.request(
                        probe.method, url, headers=headers, json=probe.body
                    )
                    statuses.append(r.status_code)
                    last = r
                assert last is not None
                elapsed = (time.perf_counter() - started) * 1000
                return Observation(
                    probe_id=probe.id,
                    phase=phase,
                    status=last.status_code,
                    headers=dict(last.headers),
                    body_text=last.text[:MAX_BODY_CHARS],
                    elapsed_ms=elapsed,
                    content_length=len(last.content),
                    burst_statuses=statuses,
                )

            response = await client.request(
                probe.method, url, headers=headers, json=probe.body
            )
            elapsed = (time.perf_counter() - started) * 1000
            return Observation(
                probe_id=probe.id,
                phase=phase,
                status=response.status_code,
                headers=dict(response.headers),
                body_text=response.text[:MAX_BODY_CHARS],
                elapsed_ms=elapsed,
                content_length=len(response.content),
            )

        except Exception as exc:  # noqa: BLE001
            # A failure is data, not an error. A target that times out only when
            # loaded is telling us something, and discarding that would discard
            # the finding.
            elapsed = (time.perf_counter() - started) * 1000
            return Observation(
                probe_id=probe.id,
                phase=phase,
                status=0,
                headers={},
                body_text="",
                elapsed_ms=elapsed,
                content_length=0,
                error=f"{type(exc).__name__}: {exc}",
            )

    async def _guarded(self, client, probe, phase) -> Observation:
        async with self.semaphore:
            return await self._send_one(client, probe, phase)

    async def run_all(self, probes: list[Probe], phase: Phase) -> dict[str, Observation]:
        """Run the whole suite once and return observations keyed by probe id."""
        async with httpx.AsyncClient(
            timeout=self.timeout,
            follow_redirects=False,
            verify=self.verify_tls,
        ) as client:
            results = await asyncio.gather(
                *(self._guarded(client, p, phase) for p in probes)
            )
        return {o.probe_id: o for o in results}

    async def fetch_text(self, path: str) -> str:
        """Fetch a single resource as text - used for bundle analysis."""
        url = path if path.startswith("http") else self.base_url + path
        try:
            async with httpx.AsyncClient(
                timeout=self.timeout, follow_redirects=True, verify=self.verify_tls
            ) as client:
                r = await client.get(url)
                # A redirect that leaves the host we were asked to read is not
                # followed into: content from somewhere else says nothing about
                # this target, and the scan was authorised for this target only.
                if r.status_code == 200 and r.url.host == httpx.URL(url).host:
                    return r.text
        except Exception:  # noqa: BLE001
            pass
        return ""

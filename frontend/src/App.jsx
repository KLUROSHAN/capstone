import React, { useEffect, useRef, useState } from "react";
import {
  ResponsiveContainer,
  ComposedChart,
  Line,
  Bar,
  BarChart,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
  Cell,
} from "recharts";

const POLL_MS = 1500;
const AXIS = "#7b8491";
const GRID = "#e6e8ec";

// Severity palette - muted, printable, consistent with the PDF report.
const SEV = {
  critical: "#b3261e",
  high: "#c2620d",
  medium: "#946b00",
  low: "#2b6cb0",
  info: "#6b7280",
};
const SERIES = { latency: "#2456c9", error: "#b3261e", rps: "#1a7f4b", users: "#7b8491" };
const SEV_ORDER = ["critical", "high", "medium", "low", "info"];

// Parse a response as JSON, but turn the browser's cryptic "string did not match
// the expected pattern" (what Safari throws on a non-JSON body) into a clear
// message. A non-JSON body almost always means the /api request hit the dev
// server's proxy-error page instead of the backend -> the backend isn't running.
async function readJson(res) {
  const text = await res.text();
  try {
    return JSON.parse(text);
  } catch {
    throw new Error(
      "Couldn't reach the backend API — is it running on port 8000? " +
        "Start it with: bash serve.sh"
    );
  }
}

const chartTheme = {
  axis: { stroke: AXIS, fontSize: 11.5, tickLine: false, axisLine: { stroke: GRID } },
  tooltip: {
    contentStyle: {
      background: "#ffffff",
      border: "1px solid #cfd4db",
      borderRadius: 6,
      color: "#171a1f",
      fontSize: 12.5,
      boxShadow: "0 2px 8px rgba(0,0,0,0.06)",
    },
  },
};

function StatusBadge({ status }) {
  return <span className={`badge ${status}`}>{status}</span>;
}

function Headline({ bp }) {
  if (!bp) return null;
  if (bp.reached) {
    return (
      <div className="headline break">
        <div className="label">Breaking point</div>
        <div className="big">{bp.users.toLocaleString()} concurrent users</div>
        <div className="reason">{bp.reason}</div>
      </div>
    );
  }
  return (
    <div className="headline ok">
      <div className="label">Capacity</div>
      <div className="big">No breaking point reached</div>
      <div className="reason">{bp.reason}</div>
    </div>
  );
}

/* ====================================================================== */
/*  ENGINE 1 - Load & Performance                                          */
/* ====================================================================== */

function LoadTestPanel() {
  const [url, setUrl] = useState("");
  const [authorized, setAuthorized] = useState(false);
  const [job, setJob] = useState(null);
  const [error, setError] = useState(null);
  const [starting, setStarting] = useState(false);
  const pollRef = useRef(null);

  const running = job && job.status === "running";
  const canStart = url.trim() && authorized && !running && !starting;

  useEffect(() => () => clearInterval(pollRef.current), []);

  async function poll(jobId) {
    try {
      const res = await fetch(`/api/loadtest/${jobId}`);
      if (res.status === 404) {
        // The backend has no record of this job — usually because it was
        // restarted (job state is in-memory). Stop polling and reset cleanly.
        clearInterval(pollRef.current);
        setJob(null);
        setError("That job no longer exists (the backend was restarted). Start a new test.");
        return;
      }
      if (!res.ok) throw new Error(`status ${res.status}`);
      const data = await readJson(res);
      setJob(data);
      if (["completed", "failed", "stopped"].includes(data.status)) {
        clearInterval(pollRef.current);
      }
    } catch (e) {
      setError(`Lost contact with backend: ${e.message}`);
      clearInterval(pollRef.current);
    }
  }

  async function start() {
    setError(null);
    setStarting(true);
    setJob(null);
    try {
      const res = await fetch("/api/loadtest", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: url.trim(), authorized }),
      });
      const data = await readJson(res);
      if (!res.ok) throw new Error(data.detail || `status ${res.status}`);
      clearInterval(pollRef.current);
      poll(data.job_id);
      pollRef.current = setInterval(() => poll(data.job_id), POLL_MS);
    } catch (e) {
      setError(e.message);
    } finally {
      setStarting(false);
    }
  }

  async function stop() {
    if (!job) return;
    try {
      await fetch(`/api/loadtest/${job.id}/stop`, { method: "POST" });
    } catch (e) {
      /* the poll will reflect the resulting state */
    }
  }

  const stages = job?.stages || [];
  const timeseries = (job?.timeseries || []).filter((p) => p.users > 0);
  const t0 = timeseries.length ? timeseries[0].timestamp : 0;
  const liveSeries = timeseries.map((p) => ({ ...p, t: p.timestamp - t0 }));

  return (
    <>
      <div className="panel">
        <div className="field">
          <label>Target URL</label>
          <input
            type="text"
            placeholder="www.example.com  or  https://example.com/path"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            disabled={running}
          />
        </div>

        <label className={`consent ${authorized ? "" : "unchecked"}`}>
          <input
            type="checkbox"
            checked={authorized}
            onChange={(e) => setAuthorized(e.target.checked)}
            disabled={running}
          />
          <span>
            <strong>I confirm I am authorized to test this site.</strong>
            <br />
            Load testing sends real traffic. Only run this against systems you own
            or have explicit permission to test.
          </span>
        </label>

        <div className="row">
          <button className="primary" onClick={start} disabled={!canStart}>
            {starting ? "Starting…" : running ? "Running…" : "Run load test"}
          </button>
          {running && (
            <button className="ghost" onClick={stop}>
              Stop
            </button>
          )}
        </div>
        <div className="hint">Ramp: 10 → 25 → 50 → 100 → 200 concurrent users.</div>
        {error && <div className="error">{error}</div>}
      </div>

      {job && (
        <div className="panel">
          <div className="statusbar">
            <StatusBadge status={job.status} />
            <span className="hint" style={{ margin: 0 }}>
              {job.host}
              {job.path} · {job.current_users ?? 0} users · {job.elapsed_s}s /{" "}
              {job.total_duration_s}s
            </span>
          </div>
          <div className="progress">
            <div style={{ width: `${Math.round((job.progress || 0) * 100)}%` }} />
          </div>
          {job.error && <div className="error">{job.error}</div>}
        </div>
      )}

      {job && stages.length > 0 && (
        <>
          <Headline bp={job.breaking_point} />

          <div className="grid">
            <div className="panel">
              <p className="chart-title">Capacity curve</p>
              <p className="chart-sub">
                p95 latency and error rate as concurrent users climb
              </p>
              <ResponsiveContainer width="100%" height={260}>
                <ComposedChart data={stages}>
                  <CartesianGrid stroke={GRID} vertical={false} />
                  <XAxis
                    dataKey="users"
                    {...chartTheme.axis}
                    label={{ value: "users", position: "insideBottom", offset: -2, fill: AXIS, fontSize: 11 }}
                  />
                  <YAxis yAxisId="l" {...chartTheme.axis} />
                  <YAxis
                    yAxisId="r"
                    orientation="right"
                    {...chartTheme.axis}
                    domain={[0, 100]}
                    tickFormatter={(v) => `${v}%`}
                  />
                  <Tooltip {...chartTheme.tooltip} />
                  <Legend wrapperStyle={{ fontSize: 12 }} />
                  <Bar
                    yAxisId="r"
                    dataKey={(d) => Math.round(d.max_error_rate * 100)}
                    name="error rate %"
                    fill={SERIES.error}
                    barSize={22}
                    opacity={0.35}
                  />
                  <Line
                    yAxisId="l"
                    type="monotone"
                    dataKey="p95_ms"
                    name="p95 latency (ms)"
                    stroke={SERIES.latency}
                    strokeWidth={2}
                    dot={{ r: 3 }}
                  />
                </ComposedChart>
              </ResponsiveContainer>
            </div>

            <div className="panel">
              <p className="chart-title">Throughput</p>
              <p className="chart-sub">average requests/sec sustained at each level</p>
              <ResponsiveContainer width="100%" height={260}>
                <BarChart data={stages}>
                  <CartesianGrid stroke={GRID} vertical={false} />
                  <XAxis dataKey="users" {...chartTheme.axis} />
                  <YAxis {...chartTheme.axis} />
                  <Tooltip {...chartTheme.tooltip} />
                  <Bar dataKey="avg_rps" name="req/sec" fill={SERIES.rps} barSize={28} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          <div className="panel">
            <p className="chart-title">Live timeline</p>
            <p className="chart-sub">requests/sec and active users over the run</p>
            <ResponsiveContainer width="100%" height={220}>
              <ComposedChart data={liveSeries}>
                <CartesianGrid stroke={GRID} vertical={false} />
                <XAxis dataKey="t" {...chartTheme.axis} tickFormatter={(v) => `${v}s`} />
                <YAxis yAxisId="l" {...chartTheme.axis} />
                <YAxis yAxisId="r" orientation="right" {...chartTheme.axis} />
                <Tooltip {...chartTheme.tooltip} />
                <Legend wrapperStyle={{ fontSize: 12 }} />
                <Line
                  yAxisId="r"
                  type="stepAfter"
                  dataKey="users"
                  name="users"
                  stroke={SERIES.users}
                  strokeWidth={1.5}
                  dot={false}
                />
                <Line
                  yAxisId="l"
                  type="monotone"
                  dataKey="rps"
                  name="req/sec"
                  stroke={SERIES.rps}
                  strokeWidth={2}
                  dot={false}
                />
              </ComposedChart>
            </ResponsiveContainer>
          </div>

          <div className="panel">
            <p className="chart-title">Per-stage detail</p>
            <table>
              <thead>
                <tr>
                  <th>Users</th>
                  <th>Avg req/s</th>
                  <th>Median (ms)</th>
                  <th>p95 (ms)</th>
                  <th>Max error rate</th>
                </tr>
              </thead>
              <tbody>
                {stages.map((s) => (
                  <tr key={s.users}>
                    <td>{s.users}</td>
                    <td>{s.avg_rps}</td>
                    <td>{s.median_ms}</td>
                    <td>{s.p95_ms}</td>
                    <td>{(s.max_error_rate * 100).toFixed(1)}%</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </>
  );
}

/* ====================================================================== */
/*  ENGINE 2 - Security                                                    */
/* ====================================================================== */

const PHASE_LABEL = {
  queued: "queued",
  discover: "Reading the client JavaScript to map the API",
  baseline: "Probing the idle target (baseline)",
  stress: "Driving the target to its breaking point",
  probe_loaded: "Re-probing the same suite under load",
  recover: "Removing load and re-probing to confirm causation",
  analyse: "Comparing phases",
  done: "done",
};

function Finding({ f }) {
  const [open, setOpen] = useState(false);
  const differential = f.check_type === "differential";
  return (
    <div className={`finding ${f.severity}`}>
      <button className="finding-head" onClick={() => setOpen(!open)}>
        <span className={`sev ${f.severity}`}>{f.severity}</span>
        <span className="finding-title">{f.title}</span>
        {differential && <span className="tag diff">under load</span>}
        {f.occurrences > 1 && <span className="tag">{f.occurrences} endpoints</span>}
        <span className="owasp">{f.owasp}</span>
        <span className="chev">{open ? "−" : "+"}</span>
      </button>

      {open && (
        <div className="finding-body">
          <p>{f.description}</p>

          {/* Plain-English explanation. A finding nobody understands does not
              get fixed, so what/why/fix sits above the technical evidence
              rather than below it. */}
          {(f.what || f.why || f.fix) && (
            <div className="explain">
              {f.what && (
                <div className="ex">
                  <span className="ex-l">What this means</span>
                  <p>{f.what}</p>
                </div>
              )}
              {f.why && (
                <div className="ex">
                  <span className="ex-l">Why it matters</span>
                  <p>{f.why}</p>
                </div>
              )}
              {f.fix && (
                <div className="ex">
                  <span className="ex-l">How to fix it</span>
                  <p>{f.fix}</p>
                </div>
              )}
            </div>
          )}

          {differential && f.calm && f.loaded && "status" in f.calm && (
            <div className="compare">
              <div className="side calm">
                <div className="side-label">Calm</div>
                <div className="side-val">HTTP {f.calm.status}</div>
                <div className="side-sub">{f.calm.elapsed_ms} ms</div>
              </div>
              <div className="arrow">→</div>
              <div className="side loaded">
                <div className="side-label">Under load</div>
                <div className="side-val">HTTP {f.loaded.status}</div>
                <div className="side-sub">{f.loaded.elapsed_ms} ms</div>
              </div>
            </div>
          )}

          {differential && f.confirmed_by_recovery !== null && (
            <p className={`recovery ${f.confirmed_by_recovery ? "ok" : "warn"}`}>
              {f.confirmed_by_recovery
                ? "Behaviour returned to baseline once load was removed — load confirmed as the cause."
                : "Behaviour did not return to baseline — flagged for manual review."}
            </p>
          )}

          {f.evidence && <pre className="evidence">{f.evidence}</pre>}

          {f.affected_probes?.length > 1 && (
            <p className="hint" style={{ margin: "8px 0 0" }}>
              Affected: {f.affected_probes.join(", ")}
            </p>
          )}
        </div>
      )}
    </div>
  );
}

// Whether the load reached the target is judged from direct evidence: the
// target's own in-flight counter when it exposes one, or a property that
// changed under load and recovered. Response time is shown as a hint only -
// it was found to mislead in both directions.
const LOAD_VERDICT = {
  demonstrated: { cls: "ok", title: "Load reached the target" },
  not_demonstrated: { cls: "weak", title: "Load did not reach the intended level" },
  unknown: { cls: "weak", title: "Load reach could not be verified" },
};

function LoadEvidence({ evidence }) {
  const v = LOAD_VERDICT[evidence.verdict] || LOAD_VERDICT.unknown;
  const d = evidence.direct;
  const c = evidence.client;
  const lat = evidence.latency || {};
  const late = Object.keys(evidence.found_only_in_later_pass || {}).length;
  const reason = evidence.reason || "";
  return (
    <div className={`stressbar ${v.cls}`}>
      <strong>{v.title}</strong>
      <span>{reason.charAt(0).toUpperCase() + reason.slice(1)}.</span>
      {d && (
        <span>
          In flight on the target while probing: median {d.median}, min {d.min}, max {d.max}
          {d.server_peak != null ? `, peak ${d.server_peak}` : ""} (intended {evidence.target_inflight}).
        </span>
      )}
      {c && (
        <span>
          Load sent: {c.requests_sent} requests on {c.path} over {c.seconds}s, {c.errors} errors, up to{" "}
          {c.peak_inflight} at once. Suite sent {evidence.loaded_passes}× under load
          {late > 0 ? `; ${late} probe${late === 1 ? "" : "s"} showed a change only in a later pass` : ""}.
        </span>
      )}
      {lat.ratio != null && (
        <span>
          Response time (hint only, does not decide this): {lat.calm_median_ms} ms idle →{" "}
          {lat.loaded_median_ms} ms under load ({lat.ratio}×).
        </span>
      )}
      {evidence.verdict !== "demonstrated" && (
        <span>
          Under-load checks are inconclusive, not negative. Point the load at an endpoint that
          takes the server time, or raise concurrency.
        </span>
      )}
    </div>
  );
}

function SecurityPanel() {
  const [url, setUrl] = useState("");
  const [authorized, setAuthorized] = useState(false);
  const [withLoad, setWithLoad] = useState(false);
  const [advanced, setAdvanced] = useState(false);
  const [lowPriv, setLowPriv] = useState("");
  const [adminTok, setAdminTok] = useState("");
  const [peerTok, setPeerTok] = useState("");
  const [auditEp, setAuditEp] = useState("");
  const [concurrency, setConcurrency] = useState(12);
  const [loadPath, setLoadPath] = useState("/");
  const [scan, setScan] = useState(null);
  const [error, setError] = useState(null);
  const [starting, setStarting] = useState(false);
  const [reporting, setReporting] = useState(false);
  const pollRef = useRef(null);

  const running = scan && scan.status === "running";
  const canStart = url.trim() && authorized && !running && !starting;

  useEffect(() => () => clearInterval(pollRef.current), []);

  async function poll(id) {
    try {
      const res = await fetch(`/api/scan/${id}`);
      if (res.status === 404) {
        clearInterval(pollRef.current);
        setScan(null);
        setError("That scan no longer exists (the backend was restarted). Start a new one.");
        return;
      }
      if (!res.ok) throw new Error(`status ${res.status}`);
      const data = await readJson(res);
      setScan(data);
      if (["completed", "failed"].includes(data.status)) clearInterval(pollRef.current);
    } catch (e) {
      setError(`Lost contact with backend: ${e.message}`);
      clearInterval(pollRef.current);
    }
  }

  async function start() {
    setError(null);
    setStarting(true);
    setScan(null);
    try {
      const body = {
        url: url.trim(),
        authorized,
        load_concurrency: withLoad ? Number(concurrency) : 1,
        load_path: loadPath || "/",
      };
      if (lowPriv.trim()) body.low_priv_token = lowPriv.trim();
      if (adminTok.trim()) body.admin_token = adminTok.trim();
      if (peerTok.trim()) body.peer_token = peerTok.trim();
      if (auditEp.trim()) body.audit_endpoint = auditEp.trim();
      if (!withLoad) body.static_only = true;

      const res = await fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(body),
      });
      const data = await readJson(res);
      if (!res.ok) throw new Error(data.detail || `status ${res.status}`);
      clearInterval(pollRef.current);
      poll(data.scan_id);
      pollRef.current = setInterval(() => poll(data.scan_id), POLL_MS);
    } catch (e) {
      setError(e.message);
    } finally {
      setStarting(false);
    }
  }

  // Stopping removes the load from the target straight away; the scan then
  // reports itself as failed with a message saying it was stopped.
  async function stopScan() {
    if (!scan?.id) return;
    try {
      await fetch(`/api/scan/${scan.id}/stop`, { method: "POST" });
    } catch (e) {
      setError(`Could not stop the scan: ${e.message}`);
    }
  }

  // Fetched as a blob rather than opened as a plain link: a link would send the
  // browser to a raw JSON error page if the scan is gone or unfinished, whereas
  // this keeps the failure inside the interface.
  async function downloadReport() {
    if (!scan?.id) return;
    setReporting(true);
    setError(null);
    try {
      const res = await fetch(`/api/scan/${scan.id}/report.pdf`);
      if (!res.ok) {
        const data = await readJson(res).catch(() => ({}));
        throw new Error(data.detail || `status ${res.status}`);
      }
      const blob = await res.blob();
      const href = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = href;
      a.download = `security-report-${(scan.url || "target").replace(/[^a-z0-9]+/gi, "-")}.pdf`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      // Released on the next tick so the download has started before the
      // object URL is revoked.
      setTimeout(() => URL.revokeObjectURL(href), 1000);
    } catch (e) {
      setError(`Could not generate the report: ${e.message}`);
    } finally {
      setReporting(false);
    }
  }

  const findings = scan?.findings || [];
  const summary = scan?.summary;
  const sevData = summary
    ? SEV_ORDER.filter((s) => summary.by_severity?.[s]).map((s) => ({
        severity: s,
        count: summary.by_severity[s],
      }))
    : [];

  return (
    <>
      <div className="panel">
        <div className="field">
          <label>Target URL</label>
          <input
            type="text"
            placeholder="http://127.0.0.1:9000  or  https://your-app.example"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            disabled={running}
          />
        </div>

        <div className="field">
          <label>Scan mode</label>
          <div className="modes">
            <button
              className={`mode ${!withLoad ? "active" : ""}`}
              onClick={() => setWithLoad(false)}
              disabled={running}
            >
              <strong>Static</strong>
              <span>17 checks · no load · safe on production</span>
            </button>
            <button
              className={`mode ${withLoad ? "active danger" : ""}`}
              onClick={() => setWithLoad(true)}
              disabled={running}
            >
              <strong>Differential</strong>
              <span>All checks · generates load · idle vs. loaded</span>
            </button>
          </div>
        </div>

        {withLoad && (
          <div className="warnbox">
            <strong>This generates real load against the target.</strong> It drives the
            application to its breaking point and probes it there. A small instance may
            become unavailable during the scan, and some hosting providers treat
            sustained load as abuse. Keep concurrency low for free-tier hosting.
          </div>
        )}

        <label className={`consent ${authorized ? "" : "unchecked"}`}>
          <input
            type="checkbox"
            checked={authorized}
            onChange={(e) => setAuthorized(e.target.checked)}
            disabled={running}
          />
          <span>
            <strong>I confirm I am authorized to test this target.</strong>
            <br />
            Security scanning sends real requests. Only run this against systems you own
            or have explicit written permission to test.
          </span>
        </label>

        <button className="linkish" onClick={() => setAdvanced(!advanced)}>
          {advanced ? "Hide" : "Show"} authenticated options
        </button>

        {advanced && (
          <div className="advanced">
            <p className="hint" style={{ margin: "0 0 12px" }}>
              With two accounts the scanner sends the same request as each and compares
              the answers — the only way to detect one user reading another's data.
            </p>
            <div className="field">
              <label>Account 1 token (ordinary user)</label>
              <input value={lowPriv} onChange={(e) => setLowPriv(e.target.value)} disabled={running} />
            </div>
            <div className="field">
              <label>Account 2 token (a second ordinary user)</label>
              <input value={peerTok} onChange={(e) => setPeerTok(e.target.value)} disabled={running} />
            </div>
            <div className="field">
              <label>Admin token (optional)</label>
              <input value={adminTok} onChange={(e) => setAdminTok(e.target.value)} disabled={running} />
            </div>
            {[lowPriv, peerTok, adminTok].filter((t) => t.trim()).length >= 2 ? (
              <div className="cmpnote on">
                Identity comparison <strong>enabled</strong>.
              </div>
            ) : (
              <div className="cmpnote off">
                Identity comparison needs <strong>two</strong> accounts. Two ordinary users
                finds more than admin plus user.
              </div>
            )}
            <div className="field">
              <label>Log-introspection endpoint (optional)</label>
              <input
                placeholder="/__truth"
                value={auditEp}
                onChange={(e) => setAuditEp(e.target.value)}
                disabled={running}
              />
            </div>
            {withLoad && (
              <div className="grid2">
                <div className="field">
                  <label>Load concurrency</label>
                  <input
                    type="number"
                    min="1"
                    max="200"
                    value={concurrency}
                    onChange={(e) => setConcurrency(e.target.value)}
                    disabled={running}
                  />
                </div>
                <div className="field">
                  <label>Load path</label>
                  <input value={loadPath} onChange={(e) => setLoadPath(e.target.value)} disabled={running} />
                </div>
              </div>
            )}
          </div>
        )}

        <div className="row">
          <button className="primary" onClick={start} disabled={!canStart}>
            {starting ? "Starting…" : running ? "Scanning…" : withLoad ? "Run differential scan" : "Run static scan"}
          </button>
          {running && (
            <button className="ghost" onClick={stopScan}>
              Stop
            </button>
          )}
        </div>
        {error && <div className="error">{error}</div>}
      </div>

      {scan && (
        <div className="panel">
          <div className="statusbar">
            <StatusBadge status={scan.status} />
            <span className="hint" style={{ margin: 0 }}>
              {PHASE_LABEL[scan.phase] || scan.phase} · {scan.elapsed_s}s
              {scan.probe_count ? ` · ${scan.probe_count} probes` : ""}
            </span>
          </div>
          <div className="progress">
            <div style={{ width: `${Math.round((scan.progress || 0) * 100)}%` }} />
          </div>
          {scan.error && <div className="error">{scan.error}</div>}

          {scan.load_evidence ? (
            <LoadEvidence evidence={scan.load_evidence} />
          ) : (
            scan.stress_ratio != null && (
              <div className={`stressbar ${scan.stress_effective ? "ok" : "weak"}`}>
                <strong>
                  {scan.stress_effective
                    ? "Load phase stressed the target"
                    : "Load phase did not stress the target"}
                </strong>
                <span>
                  median response {scan.calm_median_ms?.toFixed(0)} ms idle →{" "}
                  {scan.loaded_median_ms?.toFixed(0)} ms under load ({scan.stress_ratio}×)
                </span>
              </div>
            )
          )}
        </div>
      )}

      {summary && (
        <>
          <div className="tiles">
            {SEV_ORDER.map((s) => (
              <div key={s} className="tile">
                <div className="tile-n" style={{ color: summary.by_severity?.[s] ? SEV[s] : "#a1a8b3" }}>
                  {summary.by_severity?.[s] || 0}
                </div>
                <div className="tile-l">{s}</div>
              </div>
            ))}
            <div className="tile">
              <div className="tile-n">{summary.differential}</div>
              <div className="tile-l">under load</div>
            </div>
          </div>

          {sevData.length > 0 && (
            <div className="panel">
              <p className="chart-title">Findings by severity</p>
              <p className="chart-sub">
                {summary.static} found on the idle target · {summary.differential} visible
                only under load
              </p>
              <ResponsiveContainer width="100%" height={200}>
                <BarChart data={sevData} layout="vertical" margin={{ left: 20 }}>
                  <CartesianGrid stroke={GRID} horizontal={false} />
                  <XAxis type="number" {...chartTheme.axis} allowDecimals={false} />
                  <YAxis type="category" dataKey="severity" width={70} {...chartTheme.axis} />
                  <Tooltip {...chartTheme.tooltip} cursor={{ fill: "#f3f4f6" }} />
                  <Bar dataKey="count" name="findings" barSize={22}>
                    {sevData.map((d) => (
                      <Cell key={d.severity} fill={SEV[d.severity]} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}

          {(scan.discovered_endpoints?.length > 0 || scan.secrets_found?.length > 0) && (
            <div className="panel">
              <p className="chart-title">Discovery</p>
              <p className="chart-sub">Read from the target's own JavaScript.</p>
              {scan.discovered_endpoints?.length > 0 && (
                <>
                  <p className="hint">API endpoints found in the bundle</p>
                  <div className="chips">
                    {scan.discovered_endpoints.map((e) => (
                      <span key={e} className="chip">{e}</span>
                    ))}
                  </div>
                </>
              )}
              {scan.secrets_found?.length > 0 && (
                <>
                  <p className="hint">Credentials found in the bundle (values redacted)</p>
                  <table>
                    <thead>
                      <tr><th>Type</th><th>Value</th><th>Source</th></tr>
                    </thead>
                    <tbody>
                      {scan.secrets_found.map((s, i) => (
                        <tr key={i}>
                          <td>{s.label}</td>
                          <td><code>{s.value}</code></td>
                          <td>{s.source}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </>
              )}
            </div>
          )}

          {scan?.status === "completed" && (
            <div className="panel reportbar">
              <div>
                <p className="chart-title" style={{ margin: 0 }}>Scan report</p>
                <p className="chart-sub" style={{ margin: "2px 0 0" }}>
                  PDF · {findings.length} finding{findings.length === 1 ? "" : "s"} with
                  explanation, evidence and fix, plus scan coverage.
                </p>
              </div>
              <button className="primary" onClick={downloadReport} disabled={reporting}>
                {reporting ? "Generating…" : "Download PDF report"}
              </button>
            </div>
          )}

          <div className="panel">
            <p className="chart-title">Findings ({findings.length})</p>
            <p className="chart-sub">Expand a finding for the explanation, evidence and phase comparison.</p>
            <div className="findings">
              {findings.length === 0 && (
                <div className="empty">No findings. Every check that ran came back clean.</div>
              )}
              {findings.map((f) => (
                <Finding key={f.id} f={f} />
              ))}
            </div>
          </div>
        </>
      )}
    </>
  );
}

/* ====================================================================== */

export default function App() {
  const [tab, setTab] = useState("load");

  return (
    <>
      <div className="topbar">
        <div className="brand">
          <span className="mark" aria-hidden="true" />
          Underload
          <small>load &amp; security testing</small>
        </div>
        <nav className="nav">
          <button className={tab === "load" ? "active" : ""} onClick={() => setTab("load")}>
            Load test
          </button>
          <button className={tab === "sec" ? "active" : ""} onClick={() => setTab("sec")}>
            Security scan
          </button>
        </nav>
        <div className="meta">
          <span><span className="dot" />local</span>
          <span>v0.9</span>
        </div>
      </div>

      <div className="wrap">
        <div className="page-head">
          <h1>{tab === "load" ? "Load test" : "Security scan"}</h1>
          <p>
            {tab === "load"
              ? "Ramps concurrent users against the target and reports where it breaks."
              : "Probes the target idle, then again at its breaking point. The difference is the finding."}
          </p>
        </div>

        {tab === "load" ? <LoadTestPanel /> : <SecurityPanel />}
      </div>
    </>
  );
}

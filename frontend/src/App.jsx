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
const AXIS = "#93a1b5";
const GRID = "#263349";

// Severity palette. Ordered hue ramp so seriousness reads without the label.
const SEV = {
  critical: "#f43f5e",
  high: "#fb923c",
  medium: "#fbbf24",
  low: "#38bdf8",
  info: "#93a1b5",
};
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
  axis: { stroke: AXIS, fontSize: 12 },
  tooltip: {
    contentStyle: {
      background: "#131c2e",
      border: "1px solid #263349",
      borderRadius: 8,
      color: "#e6edf7",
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
        <div className="hint">
          Default ramp: 10 → 25 → 50 → 100 → 200 concurrent users (demo-safe).
          Higher targets need distributed Locust workers.
        </div>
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
                  <CartesianGrid stroke={GRID} strokeDasharray="3 3" />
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
                    fill="#f87171"
                    barSize={22}
                    opacity={0.5}
                  />
                  <Line
                    yAxisId="l"
                    type="monotone"
                    dataKey="p95_ms"
                    name="p95 latency (ms)"
                    stroke="#4f8cff"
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
                  <CartesianGrid stroke={GRID} strokeDasharray="3 3" />
                  <XAxis dataKey="users" {...chartTheme.axis} />
                  <YAxis {...chartTheme.axis} />
                  <Tooltip {...chartTheme.tooltip} />
                  <Bar dataKey="avg_rps" name="req/sec" fill="#34d399" barSize={28} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          <div className="panel">
            <p className="chart-title">Live timeline</p>
            <p className="chart-sub">requests/sec and active users over the run</p>
            <ResponsiveContainer width="100%" height={220}>
              <ComposedChart data={liveSeries}>
                <CartesianGrid stroke={GRID} strokeDasharray="3 3" />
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
                  stroke="#93a1b5"
                  strokeWidth={1.5}
                  dot={false}
                />
                <Line
                  yAxisId="l"
                  type="monotone"
                  dataKey="rps"
                  name="req/sec"
                  stroke="#34d399"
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
        <span className="sev" style={{ background: SEV[f.severity] }}>
          {f.severity}
        </span>
        <span className="finding-title">{f.title}</span>
        {differential && <span className="tag diff">under load</span>}
        {f.occurrences > 1 && <span className="tag">{f.occurrences} endpoints</span>}
        <span className="owasp">{f.owasp}</span>
        <span className="chev">{open ? "−" : "+"}</span>
      </button>

      {open && (
        <div className="finding-body">
          <p>{f.description}</p>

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
              <span>15 checks · no load generated · safe on production</span>
            </button>
            <button
              className={`mode ${withLoad ? "active danger" : ""}`}
              onClick={() => setWithLoad(true)}
              disabled={running}
            >
              <strong>Differential</strong>
              <span>all 23 checks · generates load · finds what idle scans miss</span>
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
          {advanced ? "− Hide" : "+ Show"} authenticated options
        </button>

        {advanced && (
          <div className="advanced">
            <p className="hint" style={{ marginTop: 0 }}>
              Supply <strong>two accounts</strong> and the scanner can ask the same
              question as two different people and compare the answers — which finds
              access-control flaws without needing to know which paths are supposed
              to be protected.
            </p>
            <div className="field">
              <label>Account 1 — an ordinary user's token</label>
              <input value={lowPriv} onChange={(e) => setLowPriv(e.target.value)} disabled={running} />
            </div>
            <div className="field">
              <label>Account 2 — a second ordinary user (finds one user reading another's data)</label>
              <input value={peerTok} onChange={(e) => setPeerTok(e.target.value)} disabled={running} />
            </div>
            <div className="field">
              <label>Admin token (optional — finds missing role checks)</label>
              <input value={adminTok} onChange={(e) => setAdminTok(e.target.value)} disabled={running} />
            </div>
            {[lowPriv, peerTok, adminTok].filter((t) => t.trim()).length >= 2 ? (
              <div className="cmpnote on">
                Identity comparison <strong>enabled</strong> — the same request will be
                sent as each account and the answers compared.
              </div>
            ) : (
              <div className="cmpnote off">
                Identity comparison needs <strong>two</strong> accounts. Two ordinary
                users is more useful than admin plus user: it detects one customer
                reading another's data, which one account structurally cannot see.
              </div>
            )}
            <div className="field">
              <label>Log-introspection endpoint (enables the logging check)</label>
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

          {scan.stress_ratio != null && (
            <div className={`stressbar ${scan.stress_effective ? "ok" : "weak"}`}>
              <strong>
                {scan.stress_effective
                  ? "Load phase stressed the target"
                  : "Load phase did NOT stress the target"}
              </strong>
              <span>
                median response {scan.calm_median_ms?.toFixed(0)} ms idle →{" "}
                {scan.loaded_median_ms?.toFixed(0)} ms under load ({scan.stress_ratio}×)
              </span>
              {!scan.stress_effective && (
                <span>
                  The under-load checks are <em>inconclusive</em>, not negative. Point the
                  load at a path that makes the server work — a search or a data endpoint,
                  not a static page — and raise concurrency.
                </span>
              )}
            </div>
          )}
        </div>
      )}

      {summary && (
        <>
          <div className="tiles">
            {SEV_ORDER.map((s) => (
              <div key={s} className="tile" style={{ borderTopColor: SEV[s] }}>
                <div className="tile-n" style={{ color: SEV[s] }}>
                  {summary.by_severity?.[s] || 0}
                </div>
                <div className="tile-l">{s}</div>
              </div>
            ))}
            <div className="tile" style={{ borderTopColor: "#4f8cff" }}>
              <div className="tile-n" style={{ color: "#4f8cff" }}>
                {summary.differential}
              </div>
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
                  <CartesianGrid stroke={GRID} strokeDasharray="3 3" horizontal={false} />
                  <XAxis type="number" {...chartTheme.axis} allowDecimals={false} />
                  <YAxis type="category" dataKey="severity" width={70} {...chartTheme.axis} />
                  <Tooltip {...chartTheme.tooltip} cursor={{ fill: "#1a2437" }} />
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
              <p className="chart-sub">
                read from the target's own JavaScript — the scanner configures itself
              </p>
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

          <div className="panel">
            <p className="chart-title">Findings ({findings.length})</p>
            <p className="chart-sub">click any finding for evidence and the phase comparison</p>
            {findings.length === 0 && (
              <p className="hint">No findings. Every check that ran came back clean.</p>
            )}
            {findings.map((f) => (
              <Finding key={f.id} f={f} />
            ))}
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
    <div className="wrap">
      <header>
        <h1>Load, Performance &amp; Security Platform</h1>
        <p>
          Engine 1 ramps virtual users to find a site's breaking point. Engine 2 runs the
          same security probes on the idle target and again at that breaking point — the
          difference between the two is the finding.
        </p>
      </header>

      <nav className="tabs">
        <button className={tab === "load" ? "active" : ""} onClick={() => setTab("load")}>
          Engine 1 · Load &amp; Performance
        </button>
        <button className={tab === "sec" ? "active" : ""} onClick={() => setTab("sec")}>
          Engine 2 · Security
        </button>
      </nav>

      {tab === "load" ? <LoadTestPanel /> : <SecurityPanel />}
    </div>
  );
}

import React, { useEffect, useRef, useState } from "react";
import {
  ResponsiveContainer,
  ComposedChart,
  LineChart,
  Line,
  Bar,
  BarChart,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
} from "recharts";

const POLL_MS = 1500;
const AXIS = "#93a1b5";
const GRID = "#263349";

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
        "Start it with: venv/bin/uvicorn app.main:app --port 8000"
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

export default function App() {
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
  // Give the live time series a simple relative-second x value.
  const t0 = timeseries.length ? timeseries[0].timestamp : 0;
  const liveSeries = timeseries.map((p) => ({ ...p, t: p.timestamp - t0 }));

  return (
    <div className="wrap">
      <header>
        <h1>Load &amp; Performance Engine</h1>
        <p>
          Ramp virtual users against a site you're authorized to test, find its
          breaking point, and read the capacity curve. (Engine 1 of the platform.)
        </p>
      </header>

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
          Higher targets (up to 100k in the plan) need distributed Locust workers.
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
            <p className="chart-sub">
              requests/sec and active users over the run
            </p>
            <ResponsiveContainer width="100%" height={220}>
              <ComposedChart data={liveSeries}>
                <CartesianGrid stroke={GRID} strokeDasharray="3 3" />
                <XAxis
                  dataKey="t"
                  {...chartTheme.axis}
                  tickFormatter={(v) => `${v}s`}
                />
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
    </div>
  );
}

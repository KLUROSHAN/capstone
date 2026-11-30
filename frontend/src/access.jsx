// Access key for hosted deployments.
//
// A hosted backend can be started with an ACCESS_KEY; every /api call must then
// carry it in an X-Access-Key header. This file does two things:
//
//   1. wraps window.fetch once, so every existing fetch("/api/...") in the app
//      sends the key without each call site having to know about it;
//   2. renders a small prompt in place of the app until a correct key is given.
//
// When the backend has no ACCESS_KEY (running on your own machine), the status
// call says so and the app renders immediately, exactly as before.
import React, { useEffect, useState } from "react";

const STORAGE = "lasp.accessKey";
let accessKey = "";
try {
  accessKey = window.sessionStorage.getItem(STORAGE) || "";
} catch {
  // storage unavailable (private mode, embedded view): keep the key in memory
}

const listeners = new Set();
function setKey(value) {
  accessKey = value || "";
  try {
    if (accessKey) window.sessionStorage.setItem(STORAGE, accessKey);
    else window.sessionStorage.removeItem(STORAGE);
  } catch {
    // in-memory only
  }
}

const realFetch = window.fetch.bind(window);
window.fetch = (input, init = {}) => {
  const url = typeof input === "string" ? input : input?.url || "";
  const isApi = url.startsWith("/api/");
  if (isApi && accessKey) {
    const headers = new Headers(init.headers || {});
    headers.set("X-Access-Key", accessKey);
    init = { ...init, headers };
  }
  return realFetch(input, init).then((res) => {
    // The key was changed or the service restarted with a new one: ask again.
    if (isApi && res.status === 401 && !url.startsWith("/api/auth/")) {
      setKey("");
      listeners.forEach((fn) => fn());
    }
    return res;
  });
};

async function keyIsValid() {
  try {
    const res = await realFetch("/api/auth/check", {
      method: "POST",
      headers: { "X-Access-Key": accessKey },
    });
    return res.status;
  } catch {
    return 0;
  }
}

export default function AccessGate({ children }) {
  // checking | open | locked
  const [state, setState] = useState("checking");
  const [value, setValue] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      let required = false;
      try {
        const res = await realFetch("/api/auth/status");
        if (res.ok) required = Boolean((await res.json()).required);
      } catch {
        // Backend unreachable: let the app render and show its own error.
      }
      if (cancelled) return;
      if (!required) return setState("open");
      if (accessKey && (await keyIsValid()) === 200) return !cancelled && setState("open");
      if (!cancelled) setState("locked");
    })();
    const relock = () => setState("locked");
    listeners.add(relock);
    return () => {
      cancelled = true;
      listeners.delete(relock);
    };
  }, []);

  async function submit(e) {
    e.preventDefault();
    if (!value.trim() || busy) return;
    setBusy(true);
    setError("");
    setKey(value.trim());
    const status = await keyIsValid();
    setBusy(false);
    if (status === 200) {
      setValue("");
      setState("open");
      return;
    }
    setKey("");
    setError(
      status === 429
        ? "Too many wrong attempts. Wait a few minutes and try again."
        : status === 401
          ? "That access key is not correct."
          : "Could not reach the server. Try again in a moment."
    );
  }

  if (state === "open") return children;
  if (state === "checking") return null;

  return (
    <div style={{ maxWidth: 420, margin: "12vh auto", padding: "0 16px" }}>
      <form className="panel" onSubmit={submit}>
        <h2 style={{ marginTop: 0 }}>Access key required</h2>
        <p>
          This is a hosted copy of Underload. It can send load to the targets you give it, so it is
          not open to the public. Enter the access key you were given.
        </p>
        <div className="field">
          <label htmlFor="access-key">Access key</label>
          <input
            id="access-key"
            type="password"
            autoComplete="current-password"
            autoFocus
            value={value}
            onChange={(e) => setValue(e.target.value)}
            disabled={busy}
          />
        </div>
        {error && <div className="error">{error}</div>}
        <button className="primary" type="submit" disabled={busy || !value.trim()}>
          {busy ? "Checking…" : "Continue"}
        </button>
      </form>
    </div>
  );
}

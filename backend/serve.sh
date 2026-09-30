#!/usr/bin/env bash
#
# serve.sh - start the Load & Performance Engine API.
#
# WHY THIS SCRIPT EXISTS
# ----------------------
# Starting uvicorn with a bare `--reload` breaks every load test, and the failure
# looks like the target website is at fault.
#
# The reload watcher monitors the whole backend/ tree. Starting a job creates
# backend/runs/<job_id>/ and Locust then streams CSV files into it. The watcher
# sees those new files and restarts the server mid-request, which:
#
#   1. kills the HTTP response before it is sent   -> the browser shows a
#      network error ("Load failed" in Safari, "Failed to fetch" in Chrome)
#   2. kills the Locust child process               -> a zero-byte locust.log
#      and no CSV output at all
#
# `--reload-dir app` limits the watcher to backend/app/, so editing source still
# reloads the server, but a running test no longer restarts it.
#
# Usage:   bash serve.sh
#
set -euo pipefail
cd "$(dirname "$0")"

VENV="venv"

if [ ! -x "$VENV/bin/python" ]; then
  echo "ERROR: $VENV/bin/python not found."
  echo "Expected the Python 3.12 virtualenv at backend/$VENV."
  echo "Do NOT recreate it with the system python (3.14) - Locust may lack wheels."
  exit 1
fi

# Load generation opens many sockets at once. macOS defaults are low enough that
# a test can fail with "Too many open files" and look like a target failure.
ulimit -n 10000 2>/dev/null || echo "NOTE: could not raise the open-file limit; heavy runs may hit it."

echo "Python:   $("$VENV/bin/python" -V)"
echo "Watching: ./app  (runs/ deliberately excluded - see comments in this file)"
echo "API:      http://127.0.0.1:8000    docs: http://127.0.0.1:8000/docs"
echo

exec "$VENV/bin/python" -m uvicorn app.main:app \
  --host 127.0.0.1 \
  --port 8000 \
  --reload \
  --reload-dir app

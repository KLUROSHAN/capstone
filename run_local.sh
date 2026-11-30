#!/usr/bin/env bash
#
# run_local.sh - start everything needed to try the platform on this machine.
#
#   backend            http://127.0.0.1:8000   (FastAPI: load engine + security engine)
#   vulnerable target  http://127.0.0.1:9000   (deliberately flawed app to scan)
#   frontend           http://localhost:5173   (open this one)
#
# Ctrl+C stops all three. First run creates backend/venv and installs packages.
set -euo pipefail
cd "$(dirname "$0")"

PY="${PYTHON:-python3}"

cd backend
if [ ! -x venv/bin/python ]; then
  echo "Creating backend/venv ..."
  "$PY" -m venv venv
fi
venv/bin/python -m pip install -q -r requirements.txt

venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 &
BACKEND_PID=$!
venv/bin/python targets/vulnerable_app.py &
TARGET_PID=$!
trap 'kill "$BACKEND_PID" "$TARGET_PID" 2>/dev/null || true' EXIT INT TERM

cd ../frontend
if [ ! -d node_modules ]; then
  echo "Installing frontend packages ..."
  npm install
fi

cat <<'MSG'

  Open http://localhost:5173
  Security scan -> target http://127.0.0.1:9000, tick the consent box,
  enable load, concurrency 24, load path /__slow?ms=250
  (optional: low-privilege token "customer-token", log endpoint /__truth)

MSG
npm run dev

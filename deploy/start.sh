#!/bin/sh
# Container entry point: the bundled demo target plus the platform itself.
set -e

# A hosted copy can send load to any URL it is given. Refuse to start wide open
# unless that was asked for explicitly.
if [ -z "${ACCESS_KEY:-}" ] && [ "${ALLOW_OPEN_ACCESS:-0}" != "1" ]; then
  echo "ERROR: ACCESS_KEY is not set." >&2
  echo "Set ACCESS_KEY to a password of your choice in the hosting dashboard." >&2
  echo "(To run without one on a private network, set ALLOW_OPEN_ACCESS=1.)" >&2
  exit 1
fi

cd /srv/backend

# The deliberately vulnerable target, reachable only from inside this container
# at http://127.0.0.1:9000 - which is what the hosted UI should be pointed at.
if [ "${DEMO_TARGET:-1}" = "1" ]; then
  python targets/vulnerable_app.py &
fi

exec python -m uvicorn app.main:app --host 0.0.0.0 --port "${PORT:-8000}" --proxy-headers

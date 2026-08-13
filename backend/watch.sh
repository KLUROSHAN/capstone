#!/usr/bin/env bash
#
# watch.sh — stream the live Locust output of the most recent load-test job.
#
# Run this in its own terminal, then start a test from the website. It auto-
# follows the newest job's locust.log, and switches to a new job when you start
# one. Ctrl+C to stop.
#
cd "$(dirname "$0")" || exit 1

tail_pid=""
current=""
trap 'kill "$tail_pid" 2>/dev/null; echo; exit 0' INT TERM

echo "Watching for load tests… start one from the website (Ctrl+C to stop)."

while true; do
  latest=$(ls -td runs/*/ 2>/dev/null | head -1)
  if [ -n "$latest" ] && [ "$latest" != "$current" ] && [ -f "${latest}locust.log" ]; then
    [ -n "$tail_pid" ] && kill "$tail_pid" 2>/dev/null
    current="$latest"
    echo
    echo "======================================================================"
    echo "  Following job $(basename "$latest")"
    echo "======================================================================"
    tail -n +1 -F "${latest}locust.log" &
    tail_pid=$!
  fi
  sleep 1
done

#!/bin/bash
# Stop every server started by start.sh. Safe to run at any time.
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"
pids="$(rig_pids)"
if [ -n "$pids" ]; then
  kill -TERM $pids 2>/dev/null
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    pids="$(rig_pids)"
    [ -n "$pids" ] || break
    sleep 0.2
  done
  [ -z "$pids" ] || kill -KILL $pids 2>/dev/null
  echo "servers stopped"
fi
rm -f "$BUILD/pids"

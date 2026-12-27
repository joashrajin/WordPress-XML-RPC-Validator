#!/bin/bash
# Start the rig's four servers in the background: host, target, evil and raw.
# Process-group ids go to <build>/pids, server output to <build>/logs/.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"
[ -f "$BUILD/stamp" ] || die "rig not built: run tests/setup.sh first"
[ -z "$(rig_pids)" ] || die "servers are already running: run tests/stop.sh first"
# Everything is on 127.0.0.1: a proxy from the environment would only be in the way.
unset http_proxy HTTP_PROXY https_proxy HTTPS_PROXY all_proxy ALL_PROXY no_proxy NO_PROXY
for port in $RIG_PORTS; do
  if port_in_use "$port"; then die "port $port is already in use"; fi
done
rm -rf "$BUILD/logs" "$BUILD/scenario"
mkdir "$BUILD/logs"
install_mu_plugins
: > "$BUILD/pids"

set -m # each background job gets its own process group, so stop.sh can stop a server and its workers
start_one() { # name port php-arguments...
  local name=$1 port=$2
  shift 2
  # No opcache and a short realpath cache: every request runs the plugin as it is on disk now.
  PHP_CLI_SERVER_WORKERS=4 RAWPORT="$XRV_RAW_PORT" nohup "$PHP_BIN" -d opcache.enable=0 -d realpath_cache_ttl=2 \
    -d memory_limit=256M -d max_execution_time=120 -d zend.exception_ignore_args=1 \
    "$@" >> "$BUILD/logs/$name.server.log" 2>&1 < /dev/null &
  echo "$name $! $port" >> "$BUILD/pids"
}
start_one host   "$XRV_HOST_PORT"   -S "127.0.0.1:$XRV_HOST_PORT"   -t "$BUILD/host"     "$TESTS_DIR/router-wp.php"
start_one target "$XRV_TARGET_PORT" -S "127.0.0.1:$XRV_TARGET_PORT" -t "$BUILD/target"   "$TESTS_DIR/router-wp.php"
start_one evil   "$XRV_EVIL_PORT"   -S "127.0.0.1:$XRV_EVIL_PORT"   -t "$TESTS_DIR/evil" "$TESTS_DIR/evil/router.php"
start_one raw    "$XRV_RAW_PORT"    -d max_execution_time=0 "$TESTS_DIR/raw/rawsrv.php"
set +m

while read -r name pid port; do
  ok=
  for _ in $(seq 1 50); do
    if curl -s -o /dev/null --max-time 2 "http://127.0.0.1:$port/"; then ok=1; break; fi
    kill -0 "$pid" 2>/dev/null || break
    sleep 0.2
  done
  if [ -z "$ok" ]; then
    echo "the $name server on port $port did not answer:" >&2
    tail -n 5 "$BUILD/logs/$name.server.log" >&2
    "$TESTS_DIR/stop.sh"
    exit 1
  fi
done < "$BUILD/pids"
echo "started: host :$XRV_HOST_PORT  target :$XRV_TARGET_PORT  evil :$XRV_EVIL_PORT  raw :$XRV_RAW_PORT"

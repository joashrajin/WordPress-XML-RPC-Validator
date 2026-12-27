# Settings and helpers shared by the rig's scripts. Sourced, not run.
# Every setting can be overridden through the environment; see README.md.

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"

abspath() { case "$1" in /*) printf '%s' "$1" ;; *) printf '%s/%s' "$PWD" "$1" ;; esac; }
die() { echo "$*" >&2; exit 1; }

PHP_BIN="${PHP_BIN:-php}"
XRV_PLUGIN_DIR="$(abspath "${XRV_PLUGIN_DIR:-$(dirname "$TESTS_DIR")}")"
XRV_BUILD_DIR="$(abspath "${XRV_BUILD_DIR:-$TESTS_DIR/.build}")"
XRV_HOST_PORT="${XRV_HOST_PORT:-8781}"
XRV_TARGET_PORT="${XRV_TARGET_PORT:-8782}"
XRV_EVIL_PORT="${XRV_EVIL_PORT:-8783}"
XRV_RAW_PORT="${XRV_RAW_PORT:-8788}"
WP_CORE_DIR="${WP_CORE_DIR:-}"
WP_VERSION="${WP_VERSION:-}"
SQLITE_PLUGIN_VERSION="${SQLITE_PLUGIN_VERSION:-}"
if [ -n "$WP_CORE_DIR" ]; then WP_CORE_DIR="$(abspath "$WP_CORE_DIR")"; fi
export XRV_BUILD_DIR # read by lib.php, tools/ and the fixture servers

BUILD="$XRV_BUILD_DIR"
RIG_PORTS="$XRV_HOST_PORT $XRV_TARGET_PORT $XRV_EVIL_PORT $XRV_RAW_PORT"
for port in $RIG_PORTS; do
  case "$port" in *[!0-9]*) die "not a port number: $port" ;; esac
done

for tool in "$PHP_BIN" curl ps; do
  command -v "$tool" >/dev/null 2>&1 || die "command not found: $tool"
done

# What the current settings would build. setup.sh saves it; run.sh compares.
rig_stamp() {
  echo "ports=$RIG_PORTS"
  echo "plugin=$XRV_PLUGIN_DIR"
  echo "code=$(cat "$TESTS_DIR/common.sh" "$TESTS_DIR/setup.sh" "$TESTS_DIR"/tools/*.php | cksum)"
  if [ -n "$WP_CORE_DIR" ]; then
    echo "wp=copy of $WP_CORE_DIR"
  else
    echo "wp=${WP_VERSION:-latest}, sqlite=${SQLITE_PLUGIN_VERSION:-latest}"
  fi
}

# True when a finished build matches the current settings. With no WordPress
# source set in the environment, whichever WordPress is already built will do.
rig_is_built() {
  [ -f "$BUILD/stamp" ] || return 1
  if [ -n "$WP_CORE_DIR$WP_VERSION$SQLITE_PLUGIN_VERSION" ]; then
    [ "$(rig_stamp)" = "$(cat "$BUILD/stamp")" ]
  else
    [ "$(rig_stamp | grep -v '^wp=')" = "$(grep -v '^wp=' "$BUILD/stamp")" ]
  fi
}

# (Re)install the mu-plugins: templates/both on both sites, templates/<site> on one.
install_mu_plugins() {
  local site
  for site in host target; do
    rm -f "$BUILD/$site/wp-content/mu-plugins"/*.php
    cp "$TESTS_DIR/templates/both"/*.php "$TESTS_DIR/templates/$site"/*.php "$BUILD/$site/wp-content/mu-plugins/"
  done
}

# PIDs of this rig's servers that are still alive: members of the process groups
# recorded by start.sh whose command line is one of our routers. Checking the
# command line means a stale file can never make stop.sh kill something else.
rig_pids() {
  [ -s "$BUILD/pids" ] || return 0
  ps -A -ww -o pid= -o pgid= -o args= | awk -v tests="$TESTS_DIR/" '
    NR == FNR { ours[$2] = 1; next }
    ( $2 in ours ) && index( $0, tests ) { print $1 }
  ' "$BUILD/pids" -
}

port_in_use() { (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }

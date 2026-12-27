#!/bin/bash
# Lint everything, build the rig if needed, start its servers, run the suites,
# stop the servers. Exits non-zero if anything failed.
#   tests/run.sh                  every suite in tests/suites/
#   tests/run.sh happy_path       only the named ones
set -uo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"

if [ $# -eq 0 ]; then
  for file in "$TESTS_DIR"/suites/*.php; do set -- "$@" "$(basename "$file" .php)"; done
fi
for suite in "$@"; do
  [ -f "$TESTS_DIR/suites/$suite.php" ] || die "no such suite: $suite (there is no tests/suites/$suite.php)"
done

"$TESTS_DIR/lint.sh" || exit 1

"$TESTS_DIR/stop.sh" # left over from an interrupted run
if ! rig_is_built; then
  "$TESTS_DIR/setup.sh" || die "setup failed"
fi

# Only the downloads above may need a proxy; the tests stay on 127.0.0.1.
unset http_proxy HTTP_PROXY https_proxy HTTPS_PROXY all_proxy ALL_PROXY no_proxy NO_PROXY

finish() {
  "$TESTS_DIR/stop.sh"
  "$PHP_BIN" "$TESTS_DIR/tools/redact-logs.php"
}
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
"$TESTS_DIR/start.sh" || exit 1

failed=
for suite in "$@"; do
  echo
  echo "=== $suite"
  rm -f "$BUILD/scenario" # see "Simulating a broken target site" in README.md
  log="$BUILD/logs/suite-$suite.log"
  "$PHP_BIN" -d display_errors=stderr -d zend.exception_ignore_args=1 "$TESTS_DIR/suites/$suite.php" 2>&1 | tee "$log"
  # A suite passes only if it exits 0 and got as far as its own summary line.
  if [ "${PIPESTATUS[0]}" -ne 0 ] || ! grep -Eq '^-- [1-9][0-9]* passed, 0 failed$' "$log"; then
    failed="$failed $suite"
  fi
done

echo
if [ -n "$failed" ]; then
  echo "FAILED:$failed (logs: $BUILD/logs)"
  exit 1
fi
echo "ALL PASSED: $*"

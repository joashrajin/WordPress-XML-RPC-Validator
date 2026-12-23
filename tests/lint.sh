#!/bin/bash
# Syntax check. "lint.sh plugin" checks only the plugin's own PHP files, which
# must also parse on PHP 7.0; without an argument the rig (PHP 7.4+) is included.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"
GUARD='^<\?php +if ?\([^{;]*(PHP_SAPI|XRV_E2E_RIG)[^{;]*\) ?\{ *(exit|return); *\}'
failed=0
count=0

lint() { # file
  local out
  count=$((count + 1))
  if ! out="$("$PHP_BIN" -d display_errors=1 -d log_errors=0 -l "$1" 2>&1)"; then
    echo "FAIL  $1"
    printf '%s\n' "$out"
    failed=1
  fi
}

php_files() { # folder, and a find expression for what to leave out besides build folders
  find "$1" -type d \( "$2" "$3" -o -exec test -e '{}/.xrv-build' \; \) -prune -o -name '*.php' -print0
}

while IFS= read -r -d '' file; do lint "$file"; done < <(php_files "$XRV_PLUGIN_DIR" -path "$XRV_PLUGIN_DIR/tests")

if [ "${1:-}" != plugin ]; then
  while IFS= read -r -d '' file; do
    lint "$file"
    # Test files must do nothing if they ever end up on a live site, so the first
    # statement (php -w strips the comments) has to be the guard.
    if ! "$PHP_BIN" -w "$file" | tr '\n' ' ' | grep -Eq "$GUARD"; then
      echo "FAIL  $file: must start with the guard described in tests/README.md"
      failed=1
    fi
  done < <(php_files "$TESTS_DIR" -name .git)
  for file in "$TESTS_DIR"/*.sh; do bash -n "$file" || failed=1; done
fi

[ "$count" -gt 0 ] || die "no PHP files found"
[ "$failed" -eq 0 ] && echo "lint: $count PHP files are fine ($("$PHP_BIN" -r 'echo PHP_VERSION;'))"
exit "$failed"

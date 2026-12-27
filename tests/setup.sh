#!/bin/bash
# Build the rig from scratch in the build folder: two WordPress sites on SQLite
# (host runs the plugin, target gets checked), new random passwords, configs.
# run.sh calls this when needed; run it yourself to force a rebuild.
#
# WordPress comes from WP_CORE_DIR (an existing copy, only read) or else from
# wordpress.org. See README.md for all settings.
set -euo pipefail
. "$(dirname "${BASH_SOURCE[0]}")/common.sh"

for ext in curl dom intl json mbstring pdo_sqlite; do
  "$PHP_BIN" -r 'exit( extension_loaded( $argv[1] ) ? 0 : 1 );' "$ext" || die "PHP extension missing: $ext"
done
"$PHP_BIN" -r 'exit( version_compare( ( new PDO( "sqlite::memory:" ) )->query( "SELECT sqlite_version()" )->fetchColumn(), "3.37", ">=" ) ? 0 : 1 );' ||
  die "PHP's SQLite library is too old: WordPress's SQLite plugin needs 3.37 or newer"
[ -f "$XRV_PLUGIN_DIR/xml-rpc-validator.php" ] || die "no plugin in $XRV_PLUGIN_DIR"
[ -z "$(rig_pids)" ] || die "servers are running: run tests/stop.sh first"

# Only ever wipe a folder this script made.
if [ -d "$BUILD" ] && [ -n "$(ls -A "$BUILD")" ] && [ ! -f "$BUILD/.xrv-build" ]; then
  die "refusing to use $BUILD: it is not empty and was not made by this script"
fi
umask 077
mkdir -p "$BUILD"
touch "$BUILD/.xrv-build"
echo '*' > "$BUILD/.gitignore"
echo 'Require all denied' > "$BUILD/.htaccess"
cd "$BUILD"
rm -rf stamp pids rig.env credentials.env host target db evil logs out tmp src scenario
mkdir -p db evil logs out tmp src downloads

# ---- WordPress and the SQLite plugin -------------------------------------------
fetch() { # url file
  echo "downloading $1"
  curl -fsSL --proto '=https' --retry 3 --connect-timeout 15 --max-time 300 -o "$2.part" "$1"
  mv "$2.part" "$2"
}
check_version() { # what version
  printf '%s' "$2" | grep -Eq '^[0-9]+(\.[0-9]+)+(-[A-Za-z0-9.]+)?$' || die "not a $1 version: '$2'"
}
sha1_of() { "$PHP_BIN" -r 'echo sha1_file( $argv[1] );' "$1"; }

get_wordpress() { # leaves WordPress in $BUILD/src/wordpress
  local version="${WP_VERSION:-latest}" file want
  if [ "$version" = latest ]; then
    fetch https://api.wordpress.org/core/version-check/1.7/ src/wp-version.json
    version="$("$PHP_BIN" -r 'echo json_decode( file_get_contents( $argv[1] ), true )["offers"][0]["version"] ?? "";' src/wp-version.json)"
  fi
  check_version WordPress "$version"
  file="wordpress-$version.tar.gz"
  fetch "https://wordpress.org/$file.sha1" "src/$file.sha1"
  want="$(grep -Eo '[0-9a-f]{40}' "src/$file.sha1" | head -n 1 || true)"
  if [ ! -f "downloads/$file" ] || [ "$(sha1_of "downloads/$file")" != "$want" ]; then
    fetch "https://wordpress.org/$file" "downloads/$file"
  fi
  if [ -z "$want" ] || [ "$(sha1_of "downloads/$file")" != "$want" ]; then
    rm -f "downloads/$file"
    die "checksum mismatch for $file"
  fi
  echo "checksum of $file is correct"
  tar -xzf "downloads/$file" -C src
}

get_sqlite_plugin() { # leaves the plugin in $BUILD/src/sqlite-database-integration
  local version="${SQLITE_PLUGIN_VERSION:-latest}" file
  if [ "$version" = latest ]; then
    fetch https://api.wordpress.org/plugins/info/1.0/sqlite-database-integration.json src/sqlite-version.json
    version="$("$PHP_BIN" -r 'echo json_decode( file_get_contents( $argv[1] ), true )["version"] ?? "";' src/sqlite-version.json)"
  fi
  check_version "SQLite plugin" "$version"
  file="sqlite-database-integration.$version.zip"
  [ -f "downloads/$file" ] || fetch "https://downloads.wordpress.org/plugin/$file" "downloads/$file"
  unzip -q "downloads/$file" -d src
}

if [ -n "$WP_CORE_DIR" ]; then
  CORE="$WP_CORE_DIR"
else
  get_wordpress
  CORE="$BUILD/src/wordpress"
fi
[ -f "$CORE/wp-includes/version.php" ] || die "no WordPress in $CORE"

SQLITE=
for dir in "$CORE/wp-content/mu-plugins" "$CORE/wp-content/plugins"; do
  if [ -z "$SQLITE_PLUGIN_VERSION" ] && [ -f "$dir/sqlite-database-integration/db.copy" ]; then
    SQLITE="$dir/sqlite-database-integration"
    break
  fi
done
if [ -z "$SQLITE" ]; then
  get_sqlite_plugin
  SQLITE="$BUILD/src/sqlite-database-integration"
fi

# ---- the two sites: core, its default theme and SQLite, nothing else -------------
THEME="$(sed -n "s/.*define( 'WP_DEFAULT_THEME', '\([a-z0-9-]*\)' ).*/\1/p" "$CORE/wp-includes/default-constants.php")"
[ -n "$THEME" ] && [ -d "$CORE/wp-content/themes/$THEME" ] || die "default theme '$THEME' not found in $CORE"
CLONE= # on APFS, copy-on-write copies are much faster
if cp -c "$CORE/wp-load.php" tmp/clone-test 2>/dev/null; then CLONE=-c; fi
copy() { cp -R $CLONE "$@"; }

for site in host target; do
  mkdir -p "$site/wp-content/mu-plugins" "$site/wp-content/plugins" "$site/wp-content/themes"
  copy "$CORE/wp-admin" "$CORE/wp-includes" "$site/"
  for file in "$CORE"/*.php; do
    case "$file" in */wp-config.php) ;; *) copy "$file" "$site/" ;; esac
  done
  copy "$CORE/wp-content/themes/$THEME" "$site/wp-content/themes/"
  copy "$SQLITE" "$site/wp-content/mu-plugins/"
done
rm -rf src
install_mu_plugins
ln -s "$XRV_PLUGIN_DIR" host/wp-content/plugins/xml-rpc-validator

# ---- settings, credentials, installation -------------------------------------------
cat > rig.env <<RIG
HOST_URL=http://127.0.0.1:$XRV_HOST_PORT
TARGET_URL=http://127.0.0.1:$XRV_TARGET_PORT
EVIL_URL=http://127.0.0.1:$XRV_EVIL_PORT
RAW_URL=http://127.0.0.1:$XRV_RAW_PORT
RIG
new_password() { "$PHP_BIN" -r 'echo substr( str_replace( array( "+", "/", "=" ), "", base64_encode( random_bytes( 48 ) ) ), 0, 28 );'; }
MAIL_DOMAIN=example.test
cat > credentials.env <<CRED
# Made by tests/setup.sh for this throwaway rig. Never print or commit.
HOST_ADMIN_USER=e2e_host_admin
HOST_ADMIN_PASS=$(new_password)
HOST_ADMIN_EMAIL=host-admin@$MAIL_DOMAIN
TARGET_ADMIN_USER=e2e_target_admin
TARGET_ADMIN_PASS=$(new_password)
TARGET_ADMIN_EMAIL=target-admin@$MAIL_DOMAIN
TARGET_AUTHOR_USER=e2e_target_author
TARGET_AUTHOR_PASS=$(new_password)
TARGET_AUTHOR_EMAIL=target-author@$MAIL_DOMAIN
CRED

for site in target host; do
  "$PHP_BIN" "$TESTS_DIR/tools/write-config.php" "$site"
  # WordPress ends with an HTML page and exit code 0 when the database fails, so look for the success line.
  result="$("$PHP_BIN" "$TESTS_DIR/tools/install.php" "$site")" || true
  case "$result" in
    "$site installed"*) echo "$result" ;;
    *) die "could not install WordPress on the $site site: $(printf '%s' "$result" | "$PHP_BIN" "$TESTS_DIR/lib.php" text)" ;;
  esac
done
# A separate process, without WP_INSTALLING, so the plugin's activation hook runs as in wp-admin.
"$PHP_BIN" "$TESTS_DIR/tools/activate.php" >> rig.env
grep -q '^VALIDATOR_URL=http' rig.env || die "activation did not create the validator page"

rig_stamp > stamp
echo "rig built in $BUILD"

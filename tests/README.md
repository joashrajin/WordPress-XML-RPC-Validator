# Tests

End-to-end tests: the plugin runs on a real WordPress (the *host*) and checks a
second one (the *target*) and two servers that misbehave on purpose (*evil* and
*raw*). Both WordPress sites use SQLite, so no database server is needed. Once the
rig is built, the tests only connect to `127.0.0.1` (and look up one reserved
`.example` name in DNS).

    tests/run.sh                 # everything
    tests/run.sh happy_path      # only the named suites

`run.sh` checks the syntax of all PHP files, builds the rig if needed, starts the
four servers, runs the suites and always stops the servers. It exits non-zero if
anything failed. A full run takes about two minutes.

Needed: bash, curl, ps, tar, unzip and PHP 7.4 or newer with the curl, dom, intl,
mbstring and pdo_sqlite extensions. macOS and Linux both work.

## Settings (environment variables)

| Variable | Default | Meaning |
|---|---|---|
| `WP_CORE_DIR` | | Existing WordPress folder to copy core from (only read) instead of downloading. If it contains the SQLite Database Integration plugin, that is used too. |
| `WP_VERSION` | `latest` | WordPress version to download from wordpress.org (checksum verified) |
| `SQLITE_PLUGIN_VERSION` | `latest` | Version of the SQLite Database Integration plugin to download |
| `XRV_PLUGIN_DIR` | this repository | Plugin to test. It is symlinked, so edits count at once. |
| `XRV_BUILD_DIR` | `tests/.build` | Everything generated: sites, databases, random passwords, logs. Ignored by git. |
| `XRV_HOST_PORT`, `XRV_TARGET_PORT`, `XRV_EVIL_PORT`, `XRV_RAW_PORT` | 8781, 8782, 8783, 8788 | Ports of the four servers |
| `PHP_BIN` | `php` | PHP to use |

Changing a setting rebuilds the rig on the next run, and a rebuild downloads
WordPress unless `WP_CORE_DIR` is set. `tests/setup.sh` forces a rebuild, for
example to get a newer "latest" WordPress.

## Suites

- `suites/happy_path.php` (12 checks): what a visitor does. Opens the page, enters
  the target's address, signs in, and runs all nine deep tests exactly as the
  page's JavaScript would.
- `suites/results_tests.php` (193 checks): what the visitor is told. The target plays
  sites that block or break XML-RPC or the REST API (firewalls, redirects, maintenance
  mode, text before the reply and so on), and each must get the right explanation. Also
  the report, connections that fail, and passwords that a site sends back.
- `suites/security_tests.php` (86 checks): no effect on the rest of the host site,
  request loops, server-side request forgery, DTDs and hidden encodings, size and
  time limits, output escaping, forged requests, failed logins on the target,
  passwords in logs, rate limits, and clean-up on deactivation.

## Working on the tests

    tests/start.sh               # leave the servers running
    php tests/suites/happy_path.php
    php tests/tools/wp.php host eval 'echo get_option( "home" );'
    tests/stop.sh

With changed ports or build folder, `export` those variables first.

Logs are in `<build>/logs/`: each server's output, WordPress's debug logs and each
suite's results. Never commit or print `<build>/credentials.env`; `check()` and
`e2e_save()` remove its passwords from what they write.

### Adding a check

Call `check( $ok, $name, $why )` in a suite and raise the number in its
`finish( ... )` call, so that a check that gets skipped counts as a failure.

A new suite is a new file `suites/<name>.php`; `run.sh` finds it by itself:

    <?php
    if ( 'cli' !== PHP_SAPI ) {
        exit; // Test code: never runs on a live site.
    }
    require dirname( __DIR__ ) . '/lib.php';
    $page = ( new E2EBrowser() )->get( e2e_env()['VALIDATOR_URL'] );
    check( 200 === $page['code'], 'the validator page loads', 'HTTP ' . $page['code'] );
    finish( 1 );

Every PHP file here starts with that guard, so it does nothing if it ever ends up
on a live site; `lint.sh` fails without it. Only the files that PHP's own web server
has to run also accept `cli-server`. Misbehaving servers belong in
`evil/router.php`, or in `raw/rawsrv.php` if PHP's own web server cannot send the
reply.

### Changing how a site behaves

`start.sh` copies `templates/host/*.php` and `templates/target/*.php` into that
site's `mu-plugins` folder, and `templates/both/*.php` into both. Start them with
`if ( ! defined( 'XRV_E2E_RIG' ) ) { return; }`: that constant only exists in the
rig's own `wp-config.php`.

### Simulating a broken target site

A mu-plugin that makes the target block or break XML-RPC or the REST API goes in
`templates/target/`. A suite selects the scenario by writing its name to
`E2E_BUILD . '/scenario'`; the mu-plugin reads that file from
`XRV_E2E_BUILD_DIR . '/scenario'` on each request. `run.sh` deletes the file
before every suite, so the target normally behaves. The scenarios are in
`templates/target/e2e-scenarios.php`; `suites/results_tests.php` uses them.

The target has no HTTPS, and WordPress then offers application passwords only because
`write-config.php` marks the rig's sites as local. For sites that need HTTPS,
`results_tests.php` uses a `Blog_Validator` with made-up replies (`E2E_Client`).

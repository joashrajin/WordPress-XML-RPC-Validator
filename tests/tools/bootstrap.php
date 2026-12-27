<?php
if ( 'cli' !== PHP_SAPI && 'cli-server' !== PHP_SAPI ) {
	exit; // Test code: never runs on a live site.
}
// Shared by the tools, lib.php and the fixture servers.

/** Folder that holds everything generated: sites, databases, logs, credentials. */
define( 'E2E_BUILD', getenv( 'XRV_BUILD_DIR' ) ? rtrim( getenv( 'XRV_BUILD_DIR' ), '/' ) : dirname( __DIR__ ) . '/.build' );

/** Read a KEY=value file into an array. */
function e2e_read_env( $file ) {
	$out = array();
	foreach ( is_readable( $file ) ? file( $file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES ) : array() as $line ) {
		if ( '#' === $line[0] || false === strpos( $line, '=' ) ) {
			continue;
		}
		list( $k, $v ) = explode( '=', $line, 2 );
		$out[ trim( $k ) ] = $v;
	}
	return $out;
}

/** The rig's addresses: HOST_URL, TARGET_URL, EVIL_URL, RAW_URL, VALIDATOR_PAGE_ID, VALIDATOR_URL. */
function e2e_rig() {
	return e2e_read_env( E2E_BUILD . '/rig.env' );
}

/** Check a "host" or "target" command-line argument and return that site's folder. */
function e2e_site_dir( $site ) {
	if ( ! in_array( $site, array( 'host', 'target' ), true ) ) {
		fwrite( STDERR, "the first argument must be host or target\n" );
		exit( 2 );
	}
	return E2E_BUILD . '/' . $site;
}

/** Fake just enough of a web request for wp-load.php. */
function e2e_cli_server_vars( $site ) {
	$rig = e2e_rig();
	$p   = parse_url( $rig[ strtoupper( $site ) . '_URL' ] );
	$_SERVER['HTTP_HOST']       = $p['host'] . ':' . $p['port'];
	$_SERVER['SERVER_NAME']     = $p['host'];
	$_SERVER['SERVER_PORT']     = (string) $p['port'];
	$_SERVER['REQUEST_URI']     = '/';
	$_SERVER['REQUEST_METHOD']  = 'GET';
	$_SERVER['SERVER_PROTOCOL'] = 'HTTP/1.1';
	$_SERVER['REMOTE_ADDR']     = '127.0.0.1';
	$_SERVER['HTTP_USER_AGENT'] = 'e2e-rig-cli';
}

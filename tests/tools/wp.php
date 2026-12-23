<?php
if ( 'cli' !== PHP_SAPI && 'cli-server' !== PHP_SAPI ) {
	exit; // Test code: never runs on a live site.
}
/**
 * Poke a rig site from the CLI (servers may be running or not).
 *   php tools/wp.php host|target option-get NAME
 *   php tools/wp.php host|target option-set NAME VALUE      (VALUE parsed as JSON when valid, else string)
 *   php tools/wp.php host|target option-delete NAME
 *   php tools/wp.php host|target flush-transients            (keeps the seeded update_core)
 *   php tools/wp.php host|target eval 'PHP CODE'           ($rig holds the addresses from rig.env)
 * e.g. turn the validator's real rate limits on:  php tools/wp.php host option-set xrv_e2e_strict_limits 1
 */
require __DIR__ . '/bootstrap.php';
$site = $argv[1] ?? '';
$cmd  = $argv[2] ?? '';
$dir  = e2e_site_dir( $site );
$rig  = e2e_rig();
e2e_cli_server_vars( $site );
require $dir . '/wp-load.php';

switch ( $cmd ) {
	case 'option-get':
		echo wp_json_encode( get_option( $argv[3] ) ), "\n";
		break;
	case 'option-set':
		$v = json_decode( $argv[4] ?? '', true );
		update_option( $argv[3], null === $v && 'null' !== ( $argv[4] ?? '' ) ? ( $argv[4] ?? '' ) : $v );
		echo "ok\n";
		break;
	case 'option-delete':
		delete_option( $argv[3] );
		echo "ok\n";
		break;
	case 'flush-transients':
		global $wpdb;
		$n = $wpdb->query( "DELETE FROM {$wpdb->options} WHERE ( option_name LIKE '\\_transient\\_%' OR option_name LIKE '\\_site\\_transient\\_%' OR option_name LIKE 'xrv\\_rl\\_%' ) AND option_name NOT IN ( '_site_transient_update_core', '_site_transient_timeout_update_core' )" );
		wp_cache_flush();
		echo "deleted $n transient rows\n";
		break;
	case 'eval':
		eval( $argv[3] ?? '' );
		echo "\n";
		break;
	default:
		fwrite( STDERR, "usage: php wp.php host|target option-get|option-set|option-delete|flush-transients|eval ...\n" );
		exit( 2 );
}

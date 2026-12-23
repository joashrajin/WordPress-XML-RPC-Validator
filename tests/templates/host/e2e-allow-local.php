<?php
if ( ! defined( 'XRV_E2E_RIG' ) ) {
	return; // Test rig only: does nothing on any other site.
}
/**
 * Plugin Name: E2E rig - allow local test servers
 * Description: Lets the XML-RPC Validator reach the rig's own servers on 127.0.0.1. Test rig only.
 *
 * This file exists ONLY so the validator can talk to the rig's four servers.
 * It does not relax anything else.
 */

// Plugin-side allow-list for its own SSRF guard.
add_filter( 'xml_rpc_validator_allowed_internal_hosts', fn( $h ) => array_merge( (array) $h, array( '127.0.0.1', 'localhost' ) ) );

// Core-side: let 'reject_unsafe_urls' (wp_http_validate_url) accept loopback hosts.
add_filter(
	'http_request_host_is_external',
	static function ( $external, $host ) {
		return in_array( strtolower( (string) $host ), array( '127.0.0.1', 'localhost' ), true ) ? true : $external;
	},
	10,
	2
);

// Core-side: allow the rig's ports through wp_http_validate_url().
add_filter(
	'http_allowed_safe_ports',
	static function ( $ports ) {
		return array_values( array_unique( array_merge( (array) $ports, array_map( 'intval', explode( ',', XRV_E2E_PORTS ) ) ) ) );
	}
);

// Relax the validator's rate limits x1000 unless a test opts into the real ones:
//   php tools/wp.php host option-set xrv_e2e_strict_limits 1
add_filter(
	'xml_rpc_validator_rate_limits',
	static function ( $limits ) {
		if ( get_option( 'xrv_e2e_strict_limits' ) ) {
			$over = get_option( 'xrv_e2e_limit_overrides' ); // e.g. array( 'target_max' => 2 )
			return is_array( $over ) ? array_merge( $limits, $over ) : $limits;
		}
		$scale = static function ( $v ) use ( &$scale ) {
			if ( is_array( $v ) ) {
				return array_map( $scale, $v );
			}
			if ( is_int( $v ) || is_float( $v ) ) {
				return $v * 1000;
			}
			if ( is_string( $v ) && is_numeric( $v ) ) {
				return $v + 0 === (int) $v ? (int) $v * 1000 : (float) $v * 1000;
			}
			return $v;
		};
		return $scale( $limits );
	}
);

// Emulate WordPress < 6.8, whose nocache headers have no "no-store" for visitors:
//   php tools/wp.php host option-set xrv_e2e_old_nocache 1
add_filter(
	'nocache_headers',
	static function ( $headers ) {
		if ( get_option( 'xrv_e2e_old_nocache' ) ) {
			$headers['Cache-Control'] = 'no-cache, must-revalidate, max-age=0';
		}
		return $headers;
	}
);

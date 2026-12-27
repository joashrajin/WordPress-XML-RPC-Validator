<?php
/**
 * AJAX endpoint for the deep test. Reached by POSTing action=ajax_calls to the
 * validator page (see xml_rpc_validator_page_template()). Replies with JSON:
 * ["ok", log] or ["error", error_html, log].
 */

defined( 'ABSPATH' ) || exit;

global $xml_rpc_validator_utils;
require_once __DIR__ . '/commons.php';

$xml_rpc_validator_utils->logging_buffer = '';

$xrv_reply = function ( $ok, $error_html = '' ) {
	global $xml_rpc_validator_utils;
	nocache_headers();
	if ( ! headers_sent() ) {
		header( 'Cache-Control: no-cache, no-store, private, must-revalidate, max-age=0' ); // WordPress < 6.8 omits no-store
	}
	if ( $ok ) {
		wp_send_json( array( 'ok', $xml_rpc_validator_utils->logging_buffer ) );
	}
	wp_send_json( array( 'error', $error_html, $xml_rpc_validator_utils->logging_buffer ) );
};
$xrv_fail = function ( $message ) use ( $xrv_reply ) {
	$xrv_reply( false, '<p>' . xml_rpc_validator_esc( $message ) . '</p>' );
};

if ( xml_rpc_validator_loop_detected() ) {
	$xrv_fail( 'Refusing to run: this request came from an XML-RPC validator.' );
}
if ( ! isset( $_SERVER['REQUEST_METHOD'] ) || 'POST' !== $_SERVER['REQUEST_METHOD'] ) {
	$xrv_fail( 'Invalid request.' );
}
if ( false === check_ajax_referer( 'xml-rpc-ajax-nonce', '_ajax_nonce', false ) ) {
	$xrv_fail( 'Your session expired. Please reload the page and run the check again.' );
}

$method_name = xml_rpc_validator_post( 'method_name' );
if ( ! in_array( $method_name, xml_rpc_validator_deep_test_methods(), true ) ) {
	$xrv_fail( 'Unknown test.' );
}

$site_url   = xml_rpc_validator_post( 'site_url' );
$xmlrpc_url = xml_rpc_validator_post( 'xmlrpc_url' );
if ( ! xml_rpc_validator_endpoint_token_valid( $xmlrpc_url, xml_rpc_validator_post( 'endpoint_token' ) ) ) {
	$xrv_fail( 'This check has expired. Please start it again.' );
}

$user_login = xml_rpc_validator_post( 'user_login' );
$user_pass  = xml_rpc_validator_post( 'user_pass' );
if ( '' === $user_login || '' === $user_pass ) {
	$xrv_fail( 'Please enter a username and password.' );
}
if ( xml_rpc_validator_credentials_too_long() ) {
	$xrv_fail( __( 'Usernames and passwords longer than 256 bytes cannot be checked.' ) );
}

$xrv_limits = array(
	'login'  => XML_RPC_Validator_Limits::client_key(),
	'target' => XML_RPC_Validator_Limits::target_key( $xmlrpc_url ),
	'global' => 'all',
);
$admitted = XML_RPC_Validator_Limits::admit( $xrv_limits );
if ( is_wp_error( $admitted ) ) {
	$xrv_fail( $admitted->get_error_message() );
}
$slot = XML_RPC_Validator_Limits::acquire_slot();
if ( is_wp_error( $slot ) ) {
	$xrv_fail( $slot->get_error_message() );
}

XML_RPC_Validator_HTTP::start_run();
$client = new Blog_Validator( esc_url_raw( $site_url ) );
$client->xmlrpc_endpoint_URL = $xmlrpc_url;
$client->setWPCredential( $user_login, $user_pass );
$client->setUserAgent( xml_rpc_validator_post( 'user_agent' ) );

if ( '' !== xml_rpc_validator_post( 'enable_401_auth' ) ) {
	xml_rpc_validator_logIO( 'O', 'HTTP auth enabled' );
	$client->setHTTPCredential( xml_rpc_validator_post( 'HTTP_auth_user_login' ), xml_rpc_validator_post( 'HTTP_auth_user_pass' ) );
}

if ( 'check_wp_version' === $method_name ) {
	// WordPress.com is always up to date.
	if ( false !== stripos( $xmlrpc_url, 'wordpress.com/xmlrpc.php' ) ) {
		$result = true;
	} else {
		$result = $client->check_wp_version( $client->execute_call( 'wp.getOptions' ) );
	}
} elseif ( 'wp.getComments' === $method_name ) {
	$result = $client->execute_call(
		$method_name,
		array(
			'offset' => 0,
			'number' => 10,
		)
	);
} elseif ( 'metaWeblog.newMediaObject' === $method_name ) {
	$picture = file_get_contents( __DIR__ . '/test_picture.jpg' ); // phpcs:ignore WordPress.WP.AlternativeFunctions
	$result  = $client->execute_call(
		$method_name,
		array(
			'name' => 'xml-rpc-validator-test-' . wp_rand( 100000, 999999 ) . '.jpg',
			'type' => 'image/jpeg',
			'bits' => new IXR_Base64( (string) $picture ),
		)
	);
} else {
	$result = $client->execute_call( $method_name );
}

if ( is_wp_error( $result ) ) {
	$xrv_reply( false, $xml_rpc_validator_utils->printErrors( $result ) );
}
$xrv_reply( true );

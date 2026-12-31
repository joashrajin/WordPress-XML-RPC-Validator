<?php
/*
Plugin Name: XML-RPC Validator
Version: 0.5
Description: Checks the validity of the XML-RPC endpoint of a WordPress site, including detection of blocked/redirected endpoints, and whether the site offers the sign-in that the WordPress apps use. Runs as a public page with built-in abuse controls (address checks, rate limits, time and size limits).
Author: Danilo E and Joash Rajin
Author URI:
Plugin URI: https://github.com/joashrajin/WordPress-XML-RPC-Validator
Requires at least: 4.7
Requires PHP: 7.0
*/

defined( 'ABSPATH' ) || exit;

global $wp_version;
if ( version_compare( $wp_version, '4.7', '<' ) || version_compare( PHP_VERSION, '7.0', '<' ) ) {
	return; // Too old: do nothing rather than stop the whole site.
}

define( 'XMLRPC_VALIDATOR_VERSION', '0.5' );
define( 'XMLRPC_VALIDATOR_PLUGIN_DIR', __DIR__ );
define( 'XMLRPC_VALIDATOR__PLUGIN_URL', plugins_url( '', __FILE__ ) );

/*
 * Nothing else is loaded here on purpose: commons.php (the validator itself) is
 * required only by page.php and xml-rpc-validator-ajax.php, so the rest of the
 * site is unaffected by this plugin.
 */

/** ID of the page that hosts the validator, or 0. */
function xml_rpc_validator_page_id() {
	$options = get_option( 'xml_rpc_validator' );
	return ( is_array( $options ) && ! empty( $options['pageId'] ) ) ? (int) $options['pageId'] : 0;
}

/** Serve the validator (or its AJAX endpoint) on its own page. */
function xml_rpc_validator_page_template( $template ) {
	$page_id = xml_rpc_validator_page_id();
	if ( ! $page_id || (int) get_the_ID() !== $page_id ) {
		return $template;
	}
	if ( post_password_required( $page_id ) ) {
		return $template; // Let the theme show the password form.
	}
	if ( isset( $_REQUEST['action'] ) && 'ajax_calls' === $_REQUEST['action'] ) {
		return __DIR__ . '/xml-rpc-validator-ajax.php';
	}
	return __DIR__ . '/page.php';
}
add_filter( 'page_template', 'xml_rpc_validator_page_template' );

register_activation_hook( __FILE__, 'xml_rpc_validator_activation' );
register_deactivation_hook( __FILE__, 'xml_rpc_validator_deactivation' );

/**
 * Delete rate-limit counters whose window has ended. Counter names are
 * xrv_rl_<10-digit window end>_<hash>, so expired ones are one index range.
 */
function xml_rpc_validator_delete_expired_counters( $now = null ) {
	global $wpdb;
	$now = null === $now ? time() : (int) $now;
	return (int) $wpdb->query(
		$wpdb->prepare(
			"DELETE FROM {$wpdb->options} WHERE option_name LIKE %s AND option_name < %s",
			$wpdb->esc_like( 'xrv_rl_' ) . '%',
			'xrv_rl_' . sprintf( '%010d', $now + 1 )
		)
	);
}
// Daily clean-up even when nobody uses the validator (core runs this event once a day).
add_action( 'delete_expired_transients', 'xml_rpc_validator_delete_expired_counters', 10, 0 );

function xml_rpc_validator_deactivation() {
	global $wpdb;
	// Rate-limit counters and concurrency slots are only useful while active.
	foreach ( array( 'xrv_rl_', 'xrv_slot_' ) as $prefix ) {
		$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s", $wpdb->esc_like( $prefix ) . '%' ) );
	}

	$page_id = xml_rpc_validator_page_id();
	$post    = $page_id ? get_post( $page_id ) : null;
	if ( $post && 'page' === $post->post_type ) {
		wp_update_post(
			array(
				'ID'          => $page_id,
				'post_status' => 'draft',
			)
		);
	}
}

function xml_rpc_validator_activation() {
	$options = get_option( 'xml_rpc_validator' );
	if ( ! is_array( $options ) ) {
		$options = array();
	}
	$page_id = isset( $options['pageId'] ) ? (int) $options['pageId'] : 0;
	$post    = $page_id ? get_post( $page_id ) : null;
	if ( ! $post || 'page' !== $post->post_type ) {
		$options['pageId'] = xml_rpc_validator_create_main_page();
		update_option( 'xml_rpc_validator', $options );
	} else {
		wp_update_post(
			array(
				'ID'          => $page_id,
				'post_status' => 'publish',
			)
		);
	}
}

function xml_rpc_validator_create_main_page() {
	$page_id = wp_insert_post(
		array(
			'post_title'     => 'XML-RPC Validator',
			'post_content'   => '',
			'post_status'    => 'publish',
			'post_type'      => 'page',
			'comment_status' => 'closed',
		)
	);
	return is_wp_error( $page_id ) ? 0 : (int) $page_id;
}

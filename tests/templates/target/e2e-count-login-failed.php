<?php
if ( ! defined( 'XRV_E2E_RIG' ) ) {
	return; // Test rig only: does nothing on any other site.
}
/**
 * Plugin Name: E2E rig - count failed logins
 * Description: Counts wp_login_failed in the e2e_login_failed option, so tests can prove the validator causes no failed logins. Test rig only.
 */
add_action(
	'wp_login_failed',
	static function () {
		update_option( 'e2e_login_failed', (int) get_option( 'e2e_login_failed', 0 ) + 1, false );
	}
);

<?php
if ( ! defined( 'XRV_E2E_RIG' ) ) {
	return; // Test rig only: does nothing on any other site.
}
/**
 * Plugin Name: E2E rig - hermetic
 * Description: Never send real mail from the throwaway rig; log it to the build folder instead.
 */
add_filter(
	'pre_wp_mail',
	static function ( $short, $atts ) {
		$line = gmdate( 'c' ) . ' to=' . wp_json_encode( $atts['to'] ?? '' ) . ' subject=' . wp_json_encode( $atts['subject'] ?? '' ) . "\n";
		@file_put_contents( XRV_E2E_BUILD_DIR . '/logs/mail.log', $line, FILE_APPEND );
		return true;
	},
	10,
	2
);

<?php
if ( 'cli' !== PHP_SAPI && 'cli-server' !== PHP_SAPI ) {
	exit; // Test code: never runs on a live site.
}
// php activate.php : activates the plugin on the host site, prints VALIDATOR_PAGE_ID= and VALIDATOR_URL=
require __DIR__ . '/bootstrap.php';
$cred = e2e_read_env( E2E_BUILD . '/credentials.env' );
e2e_cli_server_vars( 'host' );
require e2e_site_dir( 'host' ) . '/wp-load.php';
require_once ABSPATH . 'wp-admin/includes/plugin.php';

$admin = get_user_by( 'login', $cred['HOST_ADMIN_USER'] );
wp_set_current_user( $admin ? $admin->ID : 1 );

// Offline stand-in for the wordpress.org version check (the validator's check_wp_version reads it):
// "latest" == installed version. Seeded here, not in install.php: under WP_INSTALLING transients
// only go to the non-persistent object cache.
global $wp_version;
$offer = (object) array(
	'response'        => 'latest',
	'download'        => '',
	'locale'          => 'en_US',
	'packages'        => (object) array( 'full' => '', 'no_content' => '', 'new_bundled' => '', 'partial' => false, 'rollback' => false ),
	'current'         => $wp_version,
	'version'         => $wp_version,
	'php_version'     => '7.2.24',
	'mysql_version'   => '5.5.5',
	'new_bundled'     => '6.7',
	'partial_version' => false,
);
set_site_transient( 'update_core', (object) array(
	'updates'         => array( $offer ),
	'last_checked'    => time(),
	'version_checked' => $wp_version,
	'translations'    => array(),
) );

$r = activate_plugin( 'xml-rpc-validator/xml-rpc-validator.php' );
if ( is_wp_error( $r ) && 'unexpected_output' === $r->get_error_code() ) {
	// Same as wp-admin's "generated N characters of unexpected output": the plugin IS active.
	$data = (string) $r->get_error_data();
	fwrite( STDERR, 'WARNING: plugin generated ' . strlen( $data ) . ' characters of unexpected output during activation: ' . json_encode( substr( $data, 0, 80 ) ) . "\n" );
} elseif ( is_wp_error( $r ) ) {
	fwrite( STDERR, 'activate_plugin failed: ' . $r->get_error_message() . "\n" );
	exit( 1 );
}
if ( ! is_plugin_active( 'xml-rpc-validator/xml-rpc-validator.php' ) ) {
	fwrite( STDERR, "plugin is not active after activate_plugin()\n" );
	exit( 1 );
}
$opt = get_option( 'xml_rpc_validator' );
$id  = is_array( $opt ) && ! empty( $opt['pageId'] ) ? (int) $opt['pageId'] : 0;
if ( ! $id || 'publish' !== get_post_status( $id ) ) {
	fwrite( STDERR, "plugin activated but no published validator page (pageId=$id)\n" );
	exit( 1 );
}
echo 'VALIDATOR_PAGE_ID=' . $id . "\n";
echo 'VALIDATOR_URL=' . get_permalink( $id ) . "\n";

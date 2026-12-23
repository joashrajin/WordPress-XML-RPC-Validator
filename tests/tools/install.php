<?php
if ( 'cli' !== PHP_SAPI && 'cli-server' !== PHP_SAPI ) {
	exit; // Test code: never runs on a live site.
}
// php install.php host|target : installs WordPress on that site.
require __DIR__ . '/bootstrap.php';
$role     = $argv[1] ?? '';
$site_dir = e2e_site_dir( $role );
$cred     = e2e_read_env( E2E_BUILD . '/credentials.env' );
e2e_cli_server_vars( $role );

define( 'WP_INSTALLING', true );
// No mail from a throwaway install (pluggable; upgrade.php only defines it if missing).
function wp_new_blog_notification( $blog_title, $blog_url, $user_id, $password ) {}

require $site_dir . '/wp-load.php';
require_once ABSPATH . 'wp-admin/includes/upgrade.php';
require_once ABSPATH . 'wp-includes/pluggable.php';

if ( is_blog_installed() ) {
	fwrite( STDERR, "$role: already installed\n" );
	exit( 1 );
}

$prefix = strtoupper( $role );
$res = wp_install(
	'E2E ' . ucfirst( $role ),
	$cred[ "{$prefix}_ADMIN_USER" ],
	$cred[ "{$prefix}_ADMIN_EMAIL" ],
	true,                                   // public site
	'',
	wp_slash( $cred[ "{$prefix}_ADMIN_PASS" ] )
);
if ( empty( $res['user_id'] ) || is_wp_error( $res['user_id'] ) ) {
	fwrite( STDERR, "$role: wp_install failed\n" );
	exit( 1 );
}

switch_theme( WP_DEFAULT_THEME );

// Pretty permalinks (php -S router sends unknown paths to index.php).
global $wp_rewrite;
$wp_rewrite->set_permalink_structure( '/%postname%/' );
flush_rewrite_rules( false );

if ( 'target' === $role ) {
	$author = wp_insert_user( array(
		'user_login' => $cred['TARGET_AUTHOR_USER'],
		'user_pass'  => $cred['TARGET_AUTHOR_PASS'],
		'user_email' => $cred['TARGET_AUTHOR_EMAIL'],
		'role'       => 'author',
	) );
	if ( is_wp_error( $author ) ) {
		fwrite( STDERR, "target: author user failed: " . $author->get_error_message() . "\n" );
		exit( 1 );
	}
}
echo "$role installed (WordPress $wp_version, PHP " . PHP_VERSION . ")\n";

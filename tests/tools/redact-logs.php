<?php
if ( 'cli' !== PHP_SAPI && 'cli-server' !== PHP_SAPI ) {
	exit; // Test code: never runs on a live site.
}
// Remove the rig's passwords from everything in <build>/logs, which CI may upload.
require dirname( __DIR__ ) . '/lib.php';
foreach ( glob( E2E_BUILD . '/logs/*' ) as $file ) {
	$log = file_get_contents( $file );
	if ( e2e_redact( $log ) !== $log ) {
		file_put_contents( $file, e2e_redact( $log ) );
	}
}

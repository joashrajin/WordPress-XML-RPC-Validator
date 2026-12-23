<?php
if ( 'cli' !== PHP_SAPI && 'cli-server' !== PHP_SAPI ) {
	exit; // Test code: never runs on a live site.
}
/**
 * php -S router for the host/target WordPress docroots.
 * Serves existing files as-is, routes everything else to index.php (pretty permalinks).
 */
$root = rtrim( $_SERVER['DOCUMENT_ROOT'], '/' );
$path = rawurldecode( (string) parse_url( $_SERVER['REQUEST_URI'], PHP_URL_PATH ) );
if ( '' === $path ) {
	$path = '/';
}

// Never serve config, databases, logs or dotfiles.
if ( false !== strpos( $path, '..' ) || preg_match( '#(^|/)\.|(^|/)wp-config\.php$|\.(sqlite|log|env)$#i', $path ) ) {
	http_response_code( 403 );
	echo 'Forbidden';
	return true;
}

// A plugin that builds its asset URLs from its real path would use the repository's folder name
// instead of "xml-rpc-validator" here, because the rig symlinks it. Alias static assets of any
// non-existent plugin folder to the symlinked plugin so a browser still gets the CSS/JS.
// (PHP is never served through this alias.)
if ( preg_match( '#^/wp-content/plugins/([^/]+)/([A-Za-z0-9_./-]+\.(css|js|png|jpe?g|gif|svg))$#', $path, $m )
	&& ! is_dir( $root . '/wp-content/plugins/' . $m[1] ) ) {
	$f     = $root . '/wp-content/plugins/xml-rpc-validator/' . $m[2];
	$ext   = strtolower( $m[3] );
	$types = array( 'css' => 'text/css', 'js' => 'application/javascript', 'png' => 'image/png', 'jpg' => 'image/jpeg', 'jpeg' => 'image/jpeg', 'gif' => 'image/gif', 'svg' => 'image/svg+xml' );
	if ( is_file( $f ) ) {
		header( 'Content-Type: ' . $types[ $ext ] );
		header( 'Content-Length: ' . filesize( $f ) );
		readfile( $f );
		return true;
	}
}

$file = $root . $path;
if ( '/' !== $path && ( is_file( $file ) || ( is_dir( $file ) && is_file( rtrim( $file, '/' ) . '/index.php' ) ) ) ) {
	return false; // let the built-in server serve/execute it
}

$_SERVER['SCRIPT_NAME']     = '/index.php';
$_SERVER['PHP_SELF']        = '/index.php';
$_SERVER['SCRIPT_FILENAME'] = $root . '/index.php';
chdir( $root );
require $root . '/index.php';
return true;

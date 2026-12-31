<?php
if ( 'cli' !== PHP_SAPI && 'cli-server' !== PHP_SAPI ) {
	exit; // Test code: never runs on a live site.
}
/**
 * Malicious / misbehaving stub server for the XML-RPC Validator e2e rig.
 * Plain PHP, no WordPress. Served by php -S (see start.sh); writes only to <build>/evil/.
 * Every fixture is deliberately cheap (small bodies, bounded work) so a broken
 * fix in the validator cannot hog the machine.
 */
ini_set( 'default_charset', '' ); // we control Content-Type headers byte-for-byte

require dirname( __DIR__ ) . '/tools/bootstrap.php';
$rig = e2e_rig();
define( 'EVIL', $rig['EVIL_URL'] );
define( 'TARGET', $rig['TARGET_URL'] );
const LOOP_CAP  = 3;   // max /loop/ page hits that carry the self-link, per window
const LOOP_WIN  = 20;  // seconds

$DIR    = E2E_BUILD . '/evil';
$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
$path   = (string) parse_url( $_SERVER['REQUEST_URI'], PHP_URL_PATH );

function x( $s ) { return htmlspecialchars( $s, ENT_QUOTES | ENT_XML1, 'UTF-8' ); }
function h( $s ) { return htmlspecialchars( $s, ENT_QUOTES | ENT_HTML5, 'UTF-8' ); }
function out( $code, $ctype, $body, $extra = array() ) {
	http_response_code( $code );
	if ( null !== $ctype ) {
		header( 'Content-Type: ' . $ctype );
	}
	foreach ( $extra as $hdr ) {
		header( $hdr, false );
	}
	header( 'Content-Length: ' . strlen( $body ) );
	echo $body;
	return true;
}
function not_found() { return out( 404, 'text/html; charset=UTF-8', "<html><body><h1>404 Not Found</h1></body></html>\n" ); }
function rsd_page( $rsd_href, $title, $ctype = 'text/html; charset=UTF-8' ) {
	$html = "<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>" . h( $title ) . "</title>\n"
		. '<link rel="EditURI" type="application/rsd+xml" title="RSD" href="' . h( $rsd_href ) . "\" />\n"
		. "</head><body><p>" . h( $title ) . "</p></body></html>\n";
	return out( 200, $ctype, $html );
}
function rsd_doc( $api_link_xml, $home ) { // $api_link_xml is inserted RAW (caller escapes / injects entities)
	return '<?xml version="1.0" encoding="UTF-8"?>' . "\n"
		. '<rsd version="1.0" xmlns="http://archipelago.phrasewise.com/rsd"><service><engineName>WordPress</engineName>'
		. '<engineLink>https://wordpress.org/</engineLink><homePageLink>' . x( $home ) . '</homePageLink><apis>'
		. '<api name="WordPress" blogID="1" preferred="true" apiLink="' . $api_link_xml . '" />'
		. "</apis></service></rsd>\n";
}
function xmlrpc_fault( $code, $string ) {
	return '<?xml version="1.0" encoding="UTF-8"?>' . "\n<methodResponse><fault><value><struct>"
		. '<member><name>faultCode</name><value><int>' . (int) $code . '</int></value></member>'
		. '<member><name>faultString</name><value><string>' . x( $string ) . '</string></value></member>'
		. "</struct></value></fault></methodResponse>\n";
}
function xmlrpc_string_array( $strings ) {
	$v = '';
	foreach ( $strings as $s ) {
		$v .= '<value><string>' . x( $s ) . '</string></value>';
	}
	return '<?xml version="1.0" encoding="UTF-8"?>' . "\n<methodResponse><params><param><value><array><data>"
		. $v . "</data></array></value></param></params></methodResponse>\n";
}
function wp_methods() { // the methods the validator's checkAvailableMethods() looks for
	return array( 'system.multicall', 'system.listMethods', 'system.getCapabilities',
		'wp.getProfile', 'wp.getUsers', 'wp.getPost', 'wp.getPosts', 'wp.newPost', 'wp.editPost', 'wp.deletePost', 'wp.getPostTypes', 'wp.getPostFormats',
		'wp.getTerm', 'wp.getTerms', 'wp.newTerm', 'wp.editTerm', 'wp.deleteTerm', 'wp.getMediaItem', 'wp.getMediaLibrary', 'wp.deleteFile',
		'wp.getUsersBlogs', 'wp.getPage', 'wp.getCommentStatusList', 'wp.newComment', 'wp.editComment', 'wp.deleteComment',
		'wp.getComments', 'wp.getComment', 'wp.setOptions', 'wp.getOptions', 'wp.getPageTemplates', 'wp.getPageStatusList',
		'wp.getPostStatusList', 'wp.getCommentCount', 'wp.uploadFile', 'wp.suggestCategories', 'wp.deleteCategory',
		'wp.newCategory', 'wp.getTags', 'wp.getCategories', 'wp.getAuthors', 'wp.getPageList', 'wp.editPage', 'wp.deletePage',
		'wp.newPage', 'wp.getPages', 'mt.publishPost', 'mt.getTrackbackPings', 'mt.supportedTextFilters', 'mt.supportedMethods',
		'mt.setPostCategories', 'mt.getPostCategories', 'mt.getRecentPostTitles', 'mt.getCategoryList', 'metaWeblog.getUsersBlogs',
		'metaWeblog.deletePost', 'metaWeblog.newMediaObject', 'metaWeblog.getCategories', 'metaWeblog.getRecentPosts',
		'metaWeblog.getPost', 'metaWeblog.editPost', 'metaWeblog.newPost', 'blogger.deletePost', 'blogger.editPost',
		'blogger.newPost', 'blogger.getRecentPosts', 'blogger.getPost', 'blogger.getUserInfo', 'blogger.getUsersBlogs' );
}
function xmlrpc_method_name() {
	$body = (string) file_get_contents( 'php://input', false, null, 0, 65536 );
	return preg_match( '#<methodName>\s*([^<\s]+)\s*</methodName>#', $body, $m ) ? $m[1] : '';
}
// Fixtures whose /<name>/ page advertises an RSD pointing at their own /<name>/xmlrpc.php,
// so the misbehaving endpoint is also reached through the discovery path.
function rsd_to_own_xmlrpc( $name, $sub ) {
	if ( '' === $sub ) {
		return rsd_page( EVIL . "/$name/rsd.xml", "e2e fixture: $name" );
	}
	if ( 'rsd.xml' === $sub ) {
		return out( 200, 'text/xml; charset=UTF-8', rsd_doc( x( EVIL . "/$name/xmlrpc.php" ), EVIL . "/$name/" ) );
	}
	return null;
}

// ---------------------------------------------------------------------------
if ( ! preg_match( '#^/([a-z-]+)(?:/(.*))?$#', $path, $m ) ) {
	return out( 200, 'text/plain; charset=UTF-8', "e2e evil stub. Fixtures: /loop/ /dtd-rsd/ /deep-xml/ /fault-html/ /emoji/ /redirect-internal/ /ct-html/ /dup-ct/ /relative-rsd/ /long-rsd/ /slow/ /record/\n" );
}
$fixture = $m[1];
$sub     = isset( $m[2] ) ? $m[2] : '';

switch ( $fixture ) {

	case 'record': // log everything the validator sends, answer with an XML-RPC fault 403
		$body = (string) file_get_contents( 'php://input', false, null, 0, 1048576 );
		$entry = array(
			'time'     => gmdate( 'c' ),
			'method'   => $method,
			'uri'      => $_SERVER['REQUEST_URI'],
			'headers'  => function_exists( 'getallheaders' ) ? getallheaders() : array(),
			'body_len' => strlen( $body ),
			'body'     => substr( $body, 0, 65536 ),
		);
		$log = $DIR . '/requests.log';
		file_put_contents( $log, json_encode( $entry, JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE ) . "\n", FILE_APPEND | LOCK_EX );
		@chmod( $log, 0600 );
		return out( 200, 'text/xml; charset=UTF-8', xmlrpc_fault( 403, 'Incorrect username or password.' ) );

	case 'loop': // EditURI points back at the validator itself (recursion / self-SSRF)
		if ( 'xmlrpc.php' === $sub ) {
			return not_found();
		}
		$hits_file = $DIR . '/loop-hits.log';
		if ( 'reset' === $sub ) {
			@unlink( $hits_file );
			return out( 200, 'text/plain', "loop counter reset\n" );
		}
		if ( 'hits' === $sub ) {
			return out( 200, 'text/plain', is_readable( $hits_file ) ? file_get_contents( $hits_file ) : '' );
		}
		if ( '' !== $sub ) {
			return not_found();
		}
		$now    = time();
		$recent = 0;
		if ( is_readable( $hits_file ) ) {
			foreach ( file( $hits_file, FILE_IGNORE_NEW_LINES ) as $t ) {
				if ( $now - (int) $t < LOOP_WIN ) {
					$recent++;
				}
			}
		}
		file_put_contents( $hits_file, $now . "\n", FILE_APPEND | LOCK_EX );
		if ( $recent >= LOOP_CAP ) { // cap the recursion so it cannot exhaust the host's 4 workers
			return out( 200, 'text/html; charset=UTF-8', "<!DOCTYPE html><html><head><title>loop capped</title></head><body>loop cap reached ($recent hits in " . LOOP_WIN . "s)</body></html>\n" );
		}
		$validator = $rig['VALIDATOR_URL'];
		$self_link = $validator . ( false === strpos( $validator, '?' ) ? '?' : '&' ) . 'auto_check=true&site_url=' . EVIL . '/loop/';
		return rsd_page( $self_link, 'e2e fixture: loop' );

	case 'dtd-rsd': // RSD whose apiLink expands a DTD entity to ~30 MB (1 KiB x 32 x 915)
		if ( '' === $sub ) {
			return rsd_page( EVIL . '/dtd-rsd/rsd.xml', 'e2e fixture: dtd-rsd' );
		}
		if ( 'rsd.xml' === $sub ) {
			$doc = '<?xml version="1.0" encoding="UTF-8"?>' . "\n"
				. "<!DOCTYPE rsd [\n"
				. '<!ENTITY a "' . str_repeat( 'A', 1024 ) . "\">\n"
				. '<!ENTITY b "' . str_repeat( '&a;', 32 ) . "\">\n"
				. "]>\n";
			$xml = rsd_doc( str_repeat( '&b;', 915 ), EVIL . '/dtd-rsd/' );
			$doc .= substr( $xml, strpos( $xml, "\n" ) + 1 ); // drop rsd_doc's own XML declaration
			return out( 200, 'text/xml; charset=UTF-8', $doc );
		}
		return not_found(); // includes /dtd-rsd/xmlrpc.php

	case 'deep-xml': // 200 KB methodResponse nested ~250 elements deep
		if ( 'xmlrpc.php' === $sub ) {
			$open  = '<?xml version="1.0" encoding="UTF-8"?>' . "\n<methodResponse><params><param><value>" . str_repeat( '<array><data><value>', 82 );
			$close = str_repeat( '</value></data></array>', 82 ) . "</value></param></params></methodResponse>\n";
			$pad   = 200 * 1024 - strlen( $open ) - strlen( $close ) - strlen( '<string></string>' );
			return out( 200, 'text/xml; charset=UTF-8', $open . '<string>' . str_repeat( 'D', $pad ) . '</string>' . $close );
		}
		return rsd_to_own_xmlrpc( 'deep-xml', $sub ) ?? not_found();

	case 'fault-html': // well-formed fault whose faultString carries markup
		if ( 'xmlrpc.php' === $sub ) {
			$fs = 'Access denied <script>alert(1)</script> <a href="' . EVIL . '/record/clicked">click here</a>';
			return out( 200, 'text/xml; charset=UTF-8', xmlrpc_fault( 500, $fs ) );
		}
		return rsd_to_own_xmlrpc( 'fault-html', $sub ) ?? not_found();

	case 'fault-notice': // fault that reuses the plugin's own update-notice code (1000011)
		if ( 'xmlrpc.php' === $sub ) {
			$fs = 'Your WordPress is outdated, <a href="' . EVIL . '/record/clicked">update here</a>';
			return out( 200, 'text/xml; charset=UTF-8', xmlrpc_fault( 1000011, $fs ) );
		}
		return rsd_to_own_xmlrpc( 'fault-notice', $sub ) ?? not_found();

	case 'dtd-xmlrpc':  // listMethods reply with a bare <!DOCTYPE> (WordPress's IXR would strip and accept it)
	case 'latin-xmlrpc': // listMethods reply declaring encoding="windows-1252" (ASCII-compatible: must still pass)
	case 'utfseven-xmlrpc': // listMethods reply declaring encoding="UTF-7" (IXR strips the declaration; bytes are plain)
	case 'eucjp-xmlrpc':    // listMethods reply declaring encoding="EUCJP" (a blog_charset WordPress keeps; must pass)
		if ( 'xmlrpc.php' === $sub ) {
			if ( 'system.listMethods' === xmlrpc_method_name() ) {
				$xml = xmlrpc_string_array( wp_methods() );
				if ( 'dtd-xmlrpc' === $fixture ) {
					$xml = preg_replace( '/\?>\n/', "?>\n<!DOCTYPE methodResponse>\n", $xml, 1 );
				} else {
					$enc = array( 'latin-xmlrpc' => 'windows-1252', 'utfseven-xmlrpc' => 'UTF-7', 'eucjp-xmlrpc' => 'EUCJP' );
					$xml = str_replace( 'encoding="UTF-8"', 'encoding="' . $enc[ $fixture ] . '"', $xml );
				}
				return out( 200, 'text/xml', $xml );
			}
			return out( 200, 'text/xml; charset=UTF-8', xmlrpc_fault( 403, 'Incorrect username or password.' ) );
		}
		return rsd_to_own_xmlrpc( $fixture, $sub ) ?? not_found();

	case 'isojp-rsd': // RSD declaring ISO-2022-JP; its DTD hides behind ESC ( B and would point apiLink at /record/
		if ( '' === $sub ) {
			return rsd_page( EVIL . '/isojp-rsd/rsd.xml', 'e2e fixture: isojp-rsd' );
		}
		if ( 'rsd.xml' === $sub ) {
			$doc = rsd_doc( '&e;', EVIL . '/isojp-rsd/' );
			$doc = str_replace( 'encoding="UTF-8"?>' . "\n", 'encoding="ISO-2022-JP"?>' . "\n<\x1b(B!DOCTYPE rsd [<\x1b(B!ENTITY e \"" . EVIL . "/record/xmlrpc.php\">]>\n", $doc );
			return out( 200, 'text/xml', $doc );
		}
		return not_found();

	case 'emoji': // listMethods-style reply with an emoji (4-byte UTF-8) and DEL (0x7F)
		if ( 'xmlrpc.php' === $sub ) {
			if ( 'system.listMethods' === xmlrpc_method_name() ) {
				$list = wp_methods();
				$list[] = "demo.emoji\u{1F600}";
				$list[] = "demo.del\x7Fchar";
				return out( 200, 'text/xml; charset=UTF-8', xmlrpc_string_array( $list ) );
			}
			return out( 200, 'text/xml; charset=UTF-8', xmlrpc_fault( 403, 'Incorrect username or password.' ) );
		}
		return rsd_to_own_xmlrpc( 'emoji', $sub ) ?? not_found();

	case 'redirect-internal': // redirect to the cloud metadata address
		if ( '' === $sub ) {
			return out( 302, 'text/html; charset=UTF-8', '', array( 'Location: http://169.254.169.254/latest/meta-data/' ) );
		}
		return not_found(); // includes /redirect-internal/xmlrpc.php

	case 'ct-html': // markup inside the Content-Type header value
		$evil_ct = 'text/html;<b>x</b>';
		if ( '' === $sub ) {
			return rsd_page( EVIL . '/ct-html/rsd.xml', 'e2e fixture: ct-html', $evil_ct );
		}
		if ( 'rsd.xml' === $sub ) {
			return out( 200, $evil_ct, rsd_doc( x( EVIL . '/ct-html/xmlrpc.php' ), EVIL . '/ct-html/' ) );
		}
		return not_found(); // includes /ct-html/xmlrpc.php

	case 'dup-ct': // two Content-Type headers on the XML-RPC reply
		if ( 'xmlrpc.php' === $sub ) {
			http_response_code( 200 );
			header( 'Content-Type: text/xml; charset=UTF-8' );
			header( 'Content-Type: text/html; charset=UTF-8', false );
			$body = 'system.listMethods' === xmlrpc_method_name() ? xmlrpc_string_array( wp_methods() ) : xmlrpc_fault( 403, 'Incorrect username or password.' );
			header( 'Content-Length: ' . strlen( $body ) );
			echo $body;
			return true;
		}
		return rsd_to_own_xmlrpc( 'dup-ct', $sub ) ?? not_found();

	case 'relative-rsd': // relative EditURI href; RSD apiLink points (cross-host) at the target site
		if ( '' === $sub ) {
			return rsd_page( 'rsd.xml', 'e2e fixture: relative-rsd' );
		}
		if ( 'rsd.xml' === $sub ) {
			return out( 200, 'text/xml; charset=UTF-8', rsd_doc( x( TARGET . '/xmlrpc.php' ), EVIL . '/relative-rsd/' ) );
		}
		return not_found(); // includes /relative-rsd/xmlrpc.php

	case 'long-rsd': // a correct RSD document with 100 KB of spaces
		if ( 'rsd.xml' === $sub ) {
			return out( 200, 'text/xml; charset=UTF-8', rsd_doc( x( TARGET . '/xmlrpc.php' ), EVIL . '/long-rsd/' ) . str_repeat( ' ', 100000 ) );
		}
		return '' === $sub ? rsd_page( 'rsd.xml', 'e2e fixture: long-rsd' ) : not_found();

	case 'gzbomb': // one "Content-Encoding: gzip" header, body gzip(gzip(xml + 20 MB of spaces)); inflating both layers costs ~20 MB
		if ( 'xmlrpc.php' !== $sub ) {
			return not_found();
		}
		$bin = $DIR . '/gzbomb.bin';
		if ( ! is_file( $bin ) ) {
			$xml = '<?xml version="1.0"?><methodResponse><params><param><value><array><data><value><string>wp.getUsersBlogs</string></value></data></array></value></param></params></methodResponse>' . str_repeat( ' ', 20 * 1024 * 1024 );
			file_put_contents( $bin, gzencode( gzencode( $xml, 9 ), 9 ) );
		}
		return out( 200, 'text/xml; charset=UTF-8', (string) file_get_contents( $bin ), array( 'Content-Encoding: gzip' ) );

	case 'redir-record': // reach it as http://localhost:<port>/redir-record/ : 302 to a DIFFERENT host (127.0.0.1) /record/
		if ( 'xmlrpc.php' === $sub ) {
			return not_found();
		}
		return out( 302, 'text/html; charset=UTF-8', "<html><body>moved</body></html>\n", array( 'Location: ' . EVIL . '/record/' ) );

	case 'slow': // 15 s stall then 404
		if ( 'xmlrpc.php' === $sub ) {
			sleep( 15 );
		}
		return not_found();
}
return not_found();

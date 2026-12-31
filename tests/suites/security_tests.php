<?php
if ( 'cli' !== PHP_SAPI ) {
	exit; // Test code: never runs on a live site.
}
/**
 * Security / regression tests for the XML-RPC Validator against the live rig.
 * One PASS/FAIL line per check; exit 1 on any FAIL. Never prints credentials.
 */
require dirname( __DIR__ ) . '/lib.php';

$env  = e2e_env();
$HOST = rtrim( $env['HOST_URL'], '/' );
$TGT  = rtrim( $env['TARGET_URL'], '/' );
$EVIL = rtrim( $env['EVIL_URL'], '/' );
$RAW  = rtrim( $env['RAW_URL'], '/' );
$VAL  = $env['VALIDATOR_URL'];
$PASS = $env['TARGET_ADMIN_PASS'];
$EVIL_PORT = parse_url( $EVIL, PHP_URL_PORT );
$TGT_ADDR  = preg_replace( '#^http://#', '', $TGT ); // host:port, as a person might type it
$closed_port = 8799; // any port the validator is not allowed to use
while ( in_array( $closed_port, array_map( function ( $u ) { return parse_url( $u, PHP_URL_PORT ); }, array( $HOST, $TGT, $EVIL, $RAW ) ), true ) ) { $closed_port++; }
function evil_log_lines() {
	$f = E2E_BUILD . '/evil/requests.log';
	return is_file( $f ) ? count( file( $f ) ) : 0;
}
function evil_log_tail( $k ) {
	$f = E2E_BUILD . '/evil/requests.log';
	return is_file( $f ) ? implode( '', array_slice( file( $f ), -$k ) ) : '';
}
/** Load the home form, then submit step 1 with $fields merged in. */
function step1( $site_url, $extra = array() ) {
	global $VAL;
	$b    = new E2EBrowser();
	$home = $b->get( $VAL );
	$f    = e2e_form_fields( $home['body'], 'loginform', 'wp-submit' );
	if ( null === $f ) { return array( null, null, $b ); }
	$f['site_url'] = $site_url;
	foreach ( $extra as $k => $v ) { $f[ $k ] = $v; }
	$t0 = microtime( true );
	$r  = $b->post( e2e_form_action( $home['body'], 'loginform', $home['url'] ), $f );
	$r['elapsed'] = round( microtime( true ) - $t0, 1 );
	return array( $r, $home, $b );
}
function main_text( $html ) {
	return e2e_xpath_text( $html, '//*[@id="xmlrpc_validator_main"]', 4000 );
}
function log_div( $html ) { // raw inner HTML of the log container
	$x = e2e_xpath( $html );
	$n = $x ? $x->query( '//*[@id="xmlrpc_validator_log"]' )->item( 0 ) : null;
	return $n ? $n->ownerDocument->saveHTML( $n ) : '';
}

echo "security_tests: host $HOST  target $TGT  evil $EVIL\n";
wpcli( 'host', array( 'option-delete', 'xrv_e2e_strict_limits' ) );
wpcli( 'host', array( 'flush-transients' ) );

// ---- 1. The plugin must not affect the rest of the host site ---------------------
$b    = new E2EBrowser();
$home = $b->get( $HOST . '/' );
check( 0 === strpos( ltrim( $home['body'], "\xEF\xBB\xBF" ), '<!DOCTYPE' ) || 0 === stripos( $home['body'], '<!doctype' ), 'host home page has no stray leading output', 'first bytes: ' . json_encode( substr( $home['body'], 0, 12 ) ) );
check( false !== stripos( $home['body'], 'EditURI' ), "host keeps its own RSD (EditURI) link" );
check( false === stripos( $home['body'], 'Eritreo' ), 'host generator tag untouched' );
$feed = $b->get( $HOST . '/feed/' );
check( 200 === $feed['code'] && false !== stripos( $feed['body'], '<rss' ), 'host RSS feed works', "HTTP {$feed['code']} {$feed['ctype']}" );

// ---- 2. Validator page headers -----------------------------------------------------
$vp = $b->get( $VAL );
$cc = implode( ',', $vp['headers']['cache-control'] ?? array() );
$xf = implode( ',', $vp['headers']['x-frame-options'] ?? array() );
check( false !== stripos( $cc, 'no-store' ), 'validator page sends Cache-Control: no-store', $cc );
check( 'SAMEORIGIN' === strtoupper( $xf ), 'validator page sends X-Frame-Options: SAMEORIGIN', $xf );
$settings = e2e_ajax_settings( $vp['body'] );
check( ! empty( $settings['ajax_url'] ) && 0 === strpos( $settings['ajax_url'], $VAL ), 'JS posts deep tests to the validator page itself', $settings['ajax_url'] ?? 'missing' );

// ---- 3. Loop protection / auto_check -------------------------------------------
$before = evil_log_lines();
$r = $b->get( $VAL . '?auto_check=true&site_url=' . rawurlencode( $EVIL . '/record/xmlrpc.php' ) );
check( evil_log_lines() === $before, 'GET ?auto_check=true makes no outbound request', ( evil_log_lines() - $before ) . ' request(s) reached the evil server' );
check( false !== strpos( $r['body'], 'form.submit()' ) && false === strpos( $r['body'], 'credentialInfoform' ), 'auto_check renders a pre-filled, self-submitting form only' );
$loop = $b->request( 'GET', $VAL, null, array( 'X-XML-RPC-Validator: 1' ) );
check( 508 === $loop['code'], 'request carrying the validator marker is refused', 'HTTP ' . $loop['code'] );
// On Linux, PHP 7.4's built-in server gives each worker its own queue. One time in five the validator's
// request to its own page is queued behind the very request that makes it, until that times out after
// 10 s. PHP 8.0 fixed this. On 7.4 only such a time-out is tried again; what is checked stays the same.
$tries = PHP_VERSION_ID < 80000 ? 8 : 1;
do {
	$b->get( $EVIL . '/loop/reset' );
	list( $r ) = step1( $EVIL . '/loop/' );
} while ( --$tries > 0 && $r && $r['elapsed'] >= 10 );
check( $r && $r['elapsed'] < 20 && false !== strpos( $r['body'], 'xrv-result xrv-failed' ), 'self-loop fixture ends quickly with an error', $r ? "{$r['elapsed']}s: " . main_text( $r['body'] ) : 'no form' );
check( $r && false !== strpos( log_div( $r['body'] ), '508' ), 'the validator saw its own page refuse the loop (508 in log)' );

// ---- 4. Parsing / resource limits ---------------------------------------
list( $r ) = step1( $EVIL . '/dtd-rsd/' );
check( $r && false !== stripos( main_text( $r['body'] ), 'document type declaration' ) && $r['elapsed'] < 15, 'RSD with a DTD is refused before parsing', $r ? "{$r['elapsed']}s" : '' );
list( $r ) = step1( $EVIL . '/slow/xmlrpc.php' );
// The time of that one request, from the report. The rest of the check can take 5 s more: PHP 7.4's test server sometimes
// gives the next request to the process that is still asleep.
$slow = $r && preg_match( '#1\. POST \S+/slow/xmlrpc\.php -> .{0,200}?\((\d+\.\d+) s\)#', main_text( $r['body'] ), $m ) ? (float) $m[1] : 0;
check( $slow >= 8 && $slow < 11 && $r['elapsed'] < 18, 'a stalling server is cut off by the 10 s request timeout', $r ? "{$slow}s, the whole check {$r['elapsed']}s" : '' );
list( $r ) = step1( $EVIL . '/deep-xml/xmlrpc.php' );
check( $r && 200 === $r['code'] && strlen( $r['body'] ) < 1500000 && false !== strpos( $r['body'], 'site-footer' ), 'deeply nested response: page completes, stays small', $r ? strlen( $r['body'] ) . ' bytes, ' . $r['elapsed'] . 's' : '' );
list( $r ) = step1( $EVIL . '/dup-ct/xmlrpc.php' );
check( $r && false !== strpos( $r['body'], 'site-footer' ) && false === stripos( $r['body'], 'Fatal error' ), 'duplicate Content-Type headers do not crash the page' );
list( $r ) = step1( $EVIL . '/gzbomb/xmlrpc.php' );
check( $r && false !== strpos( main_text( $r['body'] ), '1000007' ) && $r['elapsed'] < 15, 'double-gzip body is not decompressed past the size cap', $r ? "{$r['elapsed']}s: " . main_text( $r['body'] ) : '' );

// ---- 5. Output escaping (XSS) ----------------------------------------------------------
list( $r ) = step1( $EVIL . '/fault-html/xmlrpc.php' );
$main = '';
if ( $r ) { $x = e2e_xpath( $r['body'] ); $m = $x->query( '//*[@id="xmlrpc_validator_main"]' )->item( 0 ); $main = $m ? $m->ownerDocument->saveHTML( $m ) : ''; }
check( $r && false === stripos( $main, '<script>alert' ) && false !== strpos( $main, '&lt;script' ), 'remote faultString is escaped in the error table' );
list( $r ) = step1( $EVIL . '/ct-html/' );
$raw = $r ? $r['body'] : '';
check( $r && false === strpos( $raw, '<b>x</b>' ) && false !== strpos( $raw, '&lt;b&gt;x&lt;/b&gt;' ), 'remote Content-Type value is escaped (no live <b> markup)', $r ? main_text( $r['body'] ) : '' );

// ---- 6. SSRF ----------------------------------------------------------------------------
list( $r ) = step1( $EVIL . '/redirect-internal/' );
check( $r && false !== stripos( main_text( $r['body'] ), 'cannot be checked' ), 'redirect to 169.254.169.254 is refused', $r ? main_text( $r['body'] ) : '' );
list( $r ) = step1( $EVIL . '/relative-rsd/' );
$f2 = $r ? e2e_form_fields( $r['body'], 'credentialInfoform', 'wp-submit' ) : null;
check( $f2 && rtrim( $f2['xmlrpc_url'], '/' ) === $TGT . '/xmlrpc.php', 'relative RSD href is resolved and discovery succeeds', $f2 ? $f2['xmlrpc_url'] : ( $r ? main_text( $r['body'] ) : '' ) );

// ---- 7. Emoji in responses -----------------------------------------------------------
list( $r ) = step1( $EVIL . '/emoji/xmlrpc.php' );
check( $r && false === strpos( main_text( $r['body'] ), '1000009' ), 'emoji / DEL are not reported as invalid characters', $r ? main_text( $r['body'] ) : '' );

// ---- 8. Malformed input never fatals -----------------------------------------------------
$b2 = new E2EBrowser();
$h  = $b2->get( $VAL );
$f  = e2e_form_fields( $h['body'], 'loginform', 'wp-submit' );
$q  = http_build_query( $f ) . '&site_url%5B%5D=x&user_agent%5B%5D=y&HTTP_auth_user_pass%5B%5D=z';
$r  = $b2->request( 'POST', e2e_form_action( $h['body'], 'loginform', $h['url'] ), $q, array( 'Content-Type: application/x-www-form-urlencoded' ) );
check( 200 === $r['code'] && false !== strpos( $r['body'], 'site-footer' ), 'array-valued parameters do not cause a fatal error', 'HTTP ' . $r['code'] );

// ---- 9. Open-relay controls -------------------------------------------------------
$ajax_url = $settings['ajax_url'];
$base = array( 'action' => 'ajax_calls', '_ajax_nonce' => $settings['nonce'], 'user_login' => 'admin', 'user_pass' => 'guess-1' );
$before = evil_log_lines();
$r = $b->ajax( $ajax_url, $base + array( 'method_name' => 'pingback.ping', 'xmlrpc_url' => $EVIL . '/record/xmlrpc.php', 'endpoint_token' => 'x' ), $VAL );
$d = e2e_ajax_decode( $r['body'] );
check( 'error' === $d['status'] && false !== stripos( $d['message'], 'Unknown test' ), 'AJAX refuses methods outside the deep-test list', $d['message'] ?? $d['status'] );
$r = $b->ajax( $ajax_url, $base + array( 'method_name' => 'wp.getOptions', 'xmlrpc_url' => $EVIL . '/record/xmlrpc.php', 'endpoint_token' => 'forged' ), $VAL );
$d = e2e_ajax_decode( $r['body'] );
check( 'error' === $d['status'] && false !== stripos( $d['message'], 'expired' ) && evil_log_lines() === $before, 'AJAX refuses an endpoint it did not discover itself', ( $d['message'] ?? $d['status'] ) . '; evil hits +' . ( evil_log_lines() - $before ) );

list( $r, , $b3 ) = step1( $TGT );
$f2 = $r ? e2e_form_fields( $r['body'], 'credentialInfoform', 'wp-submit' ) : null;
if ( $f2 ) {
	$forged = $f2;
	$forged['xmlrpc_url']     = $EVIL . '/record/xmlrpc.php';
	$forged['xrv_user_login'] = 'admin';
	$forged['xrv_user_pass']  = 'guess-2';
	$before = evil_log_lines();
	$r2 = $b3->post( e2e_form_action( $r['body'], 'credentialInfoform', $r['url'] ), $forged );
	check( false !== stripos( main_text( $r2['body'] ), 'expired' ) && evil_log_lines() === $before, 'step 2 refuses a swapped-in endpoint', main_text( $r2['body'] ) );
} else {
	check( false, 'step 2 refuses a swapped-in endpoint', 'step 1 against the target failed: ' . ( $r ? main_text( $r['body'] ) : 'no form' ) );
}

// ---- 10. No failed logins on the target from step 1; counter control via step 2 --------
wpcli( 'target', array( 'option-set', 'e2e_login_failed', '0' ) );
list( $r, , $b4 ) = step1( $TGT );
check( '0' === wpcli( 'target', array( 'option-get', 'e2e_login_failed' ) ), 'step 1 causes no failed login on the target', 'wp_login_failed count = ' . wpcli( 'target', array( 'option-get', 'e2e_login_failed' ) ) );
$f2 = $r ? e2e_form_fields( $r['body'], 'credentialInfoform', 'wp-submit' ) : null;
if ( $f2 ) {
	$f2['xrv_user_login'] = $env['TARGET_ADMIN_USER'];
	$f2['xrv_user_pass']  = 'definitely-wrong';
	$b4->post( e2e_form_action( $r['body'], 'credentialInfoform', $r['url'] ), $f2 );
	check( '1' === wpcli( 'target', array( 'option-get', 'e2e_login_failed' ) ), '(control) a wrong password in step 2 is counted', 'count = ' . wpcli( 'target', array( 'option-get', 'e2e_login_failed' ) ) );
}

// ---- 11. Credentials never reach the log ---------------------------------------------------
$basic_user = 'basicuser'; $basic_pass = 'Basic-Secret-9x';
list( $r, , $b5 ) = step1( $TGT, array( 'enable_401_auth' => 'yes', 'HTTP_auth_user_login' => $basic_user, 'HTTP_auth_user_pass' => $basic_pass ) );
$log1 = $r ? log_div( $r['body'] ) : '';
check( $r && '' !== $log1 && false === strpos( $log1, $basic_pass ) && false === strpos( $log1, base64_encode( "$basic_user:$basic_pass" ) ), 'step-1 log hides the HTTP Basic password and blob' );
$f2 = $r ? e2e_form_fields( $r['body'], 'credentialInfoform', 'wp-submit' ) : null;
if ( $f2 ) {
	$f2['xrv_user_login'] = $env['TARGET_ADMIN_USER'];
	$f2['xrv_user_pass']  = $PASS;
	$s2 = $b5->post( e2e_form_action( $r['body'], 'credentialInfoform', $r['url'] ), $f2 );
	$log2 = log_div( $s2['body'] );
	check( '' !== $log2 && false === strpos( $log2, $PASS ) && false === strpos( $log2, htmlspecialchars( $PASS ) ), 'step-2 log hides the WordPress password' );
	$radio_token = '';
	$x = e2e_xpath( $s2['body'] );
	$node = $x ? $x->query( '//input[@name="single_site_xmlrpc_url"]' )->item( 0 ) : null;
	if ( $node ) {
		$st = e2e_ajax_settings( $s2['body'] );
		$a = $b5->ajax( $st['ajax_url'], array(
			'action' => 'ajax_calls', '_ajax_nonce' => $st['nonce'], 'method_name' => 'wp.getOptions',
			'xmlrpc_url' => $node->getAttribute( 'value' ), 'endpoint_token' => $node->getAttribute( 'data-token' ),
			'site_url' => e2e_element_value( $s2['body'], 'xrv_site_url' ), 'user_login' => $env['TARGET_ADMIN_USER'], 'user_pass' => $PASS,
			'user_agent' => e2e_element_value( $s2['body'], 'user_agent' ), 'enable_401_auth' => 'yes',
			'HTTP_auth_user_login' => $basic_user, 'HTTP_auth_user_pass' => $basic_pass,
		), $s2['url'] );
		$d = e2e_ajax_decode( $a['body'] );
		check( 'ok' === $d['status'] && false === strpos( $a['body'], $PASS ) && false === strpos( $a['body'], $basic_pass ), 'AJAX reply (log included) contains no password', $d['status'] . ( $d['message'] ?? '' ) );
	}
}
$before = evil_log_lines(); // the log also has lines of earlier runs
list( $r ) = step1( 'http://localhost:' . $EVIL_PORT . '/redir-record/', array( 'enable_401_auth' => 'yes', 'HTTP_auth_user_login' => $basic_user, 'HTTP_auth_user_pass' => $basic_pass ) );
$new  = evil_log_lines() - $before;
$tail = $new > 0 ? evil_log_tail( $new ) : '';
$last = strrpos( $tail, '/record/' );
$seg  = false === $last ? '' : substr( $tail, $last );
check( '' !== $seg && false === stripos( $seg, 'authorization' ), 'Basic credentials are not sent to another host after a redirect', '' === $seg ? 'record endpoint not reached' : '' );

// ---- 12. Rate limits (real number, longer window) and slot cleanup ---------------------------------------
wpcli( 'host', array( 'flush-transients' ) );
wpcli( 'host', array( 'option-set', 'xrv_e2e_strict_limits', '1' ) );
// The real window of 10 minutes could end between two of these checks.
wpcli( 'host', array( 'eval', 'update_option( "xrv_e2e_limit_overrides", array( "check_window" => 86400 ) );' ) );
$limited_at = 0;
for ( $i = 1; $i <= 12; $i++ ) {
	list( $r ) = step1( $EVIL . '/record/xmlrpc.php' );
	if ( $r && false !== stripos( main_text( $r['body'] ), 'Too many checks' ) ) { $limited_at = $i; break; }
}
wpcli( 'host', array( 'option-delete', 'xrv_e2e_limit_overrides' ) );
wpcli( 'host', array( 'option-delete', 'xrv_e2e_strict_limits' ) );
wpcli( 'host', array( 'flush-transients' ) );
check( 11 === $limited_at, 'step 1 is rate limited after 10 checks per IP', $limited_at ? "limited at attempt $limited_at" : 'never limited' );
$slots = wpcli( 'host', array( 'eval', 'global $wpdb; echo (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->options} WHERE option_name LIKE \'xrv_slot_%\'" );' ) );
check( '0' === $slots, 'concurrency slots are released after each request', "$slots slot row(s) left" );
// When the visitor has gone, PHP ends while WordPress sends the buffered page during shutdown.
wpcli( 'host', array( 'eval', 'require_once WP_PLUGIN_DIR . "/xml-rpc-validator/commons.php"; XML_RPC_Validator_Limits::acquire_slot(); add_action( "shutdown", function () { exit; }, 1 );' ) );
$slots = wpcli( 'host', array( 'eval', 'global $wpdb; echo (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->options} WHERE option_name LIKE \'xrv_slot_%\'" );' ) );
check( '0' === $slots, 'a slot is released when the visitor closes the page during the check', "$slots slot row(s) left" );

// ---- 13. Page passwords are respected -------------------------------------------------------
$pid = (int) $env['VALIDATOR_PAGE_ID'];
wpcli( 'host', array( 'eval', "wp_update_post( array( 'ID' => $pid, 'post_password' => 'e2e-page-pw' ) );" ) );
$pw = ( new E2EBrowser() )->get( $VAL );
wpcli( 'host', array( 'eval', "wp_update_post( array( 'ID' => $pid, 'post_password' => '' ) );" ) );
check( ! e2e_has_id( $pw['body'], 'loginform' ) && false !== stripos( $pw['body'], 'post_password' ), 'a password-protected validator page shows the password form instead' );


// ---- 14. Second gzip layer, host-name forms, ports, HTTP fallback, IPv6 -----------------------
list( $r ) = step1( $RAW . '/lf/xmlrpc.php' );
check( $r && false === strpos( $r['body'], 'xrv-result xrv-passed' ) && false !== strpos( main_text( $r['body'] ), '1000007' ), 'bare-LF Content-Encoding cannot smuggle a second gzip layer', $r ? "{$r['elapsed']}s: " . substr( main_text( $r['body'] ), 0, 120 ) : '' );
list( $r ) = step1( $RAW . '/badenc/xmlrpc.php' );
check( $r && $r['elapsed'] < 13, "curl's internal retry stays inside the 10 s request limit", $r ? "{$r['elapsed']}s" : '' );
list( $r ) = step1( 'http://127%2e0.0.1:' . $EVIL_PORT . '/record/xmlrpc.php' );
check( $r && false === strpos( $r['body'], 'credentialInfoform' ) && ( false !== stripos( main_text( $r['body'] ), 'not allowed' ) || false !== stripos( main_text( $r['body'] ), 'valid blog URL' ) ), 'percent-encoded host typed by a visitor is refused', $r ? substr( main_text( $r['body'] ), 0, 140 ) : '' );
list( $r ) = step1( 'http://2130706433:' . $EVIL_PORT . '/record/xmlrpc.php' );
check( $r && false !== stripos( main_text( $r['body'] ), 'dotted form' ), 'decimal/hex IP host forms are refused', $r ? substr( main_text( $r['body'] ), 0, 140 ) : '' );
list( $r ) = step1( 'http://127.0.0.1:' . $closed_port . '/' );
check( $r && false !== stripos( main_text( $r['body'] ), 'Only these ports' ), 'disallowed ports get a clear message', $r ? substr( main_text( $r['body'] ), 0, 140 ) : '' );

wpcli( 'target', array( 'option-set', 'using_application_passwords', '1' ) );
wpcli( 'target', array( 'option-set', 'e2e_login_failed', '0' ) );
list( $r ) = step1( $TGT );
$count = wpcli( 'target', array( 'option-get', 'e2e_login_failed' ) );
wpcli( 'target', array( 'option-delete', 'using_application_passwords' ) );
check( $r && false !== strpos( $r['body'], 'credentialInfoform' ) && '0' === $count, 'step 1 causes no failed login even with Application Passwords in use', "count = $count" );

list( $r ) = step1( $TGT_ADDR );
$f2 = $r ? e2e_form_fields( $r['body'], 'credentialInfoform', 'wp-submit' ) : null;
check( $f2 && $TGT . '/xmlrpc.php' === $f2['xmlrpc_url'], 'scheme-less address falls back to HTTP when HTTPS fails', $f2 ? $f2['xmlrpc_url'] : ( $r ? substr( main_text( $r['body'] ), 0, 120 ) : '' ) );
list( $r ) = step1( $TGT_ADDR, array( 'enable_401_auth' => 'yes', 'HTTP_auth_user_login' => 'u', 'HTTP_auth_user_pass' => 'Basic-Secret-9x' ) );
check( $r && false === strpos( $r['body'], 'credentialInfoform' ) && false !== strpos( $r['body'], 'starting with http://' ), 'no silent HTTP fallback while HTTP Basic credentials are set' );

$unit = wpcli( 'host', array( 'eval', <<<'PHP'
require_once WP_PLUGIN_DIR . '/xml-rpc-validator/commons.php';
global $xml_rpc_validator_utils;
$o = array();
$o['www_com']   = xml_rpc_validator_same_site( 'https://victim.com', 'https://www.com/' );
$o['parent']    = xml_rpc_validator_same_site( 'https://blog.victim.com', 'https://victim.com/' );
$o['child']     = xml_rpc_validator_same_site( 'https://victim.com', 'https://blog.victim.com/' );
$o['www_equal'] = xml_rpc_validator_same_site( 'https://www.victim.com', 'https://victim.com/' );
$o['downgrade'] = xml_rpc_validator_same_site( 'https://victim.com', 'http://victim.com/' );
$_SERVER['REMOTE_ADDR'] = '2001:db8:1:2:aaaa:bbbb:cccc:1';
$o['v6key'] = XML_RPC_Validator_Limits::client_key();
$_SERVER['REMOTE_ADDR'] = '::ffff:203.0.113.9';
$o['mapped'] = XML_RPC_Validator_Limits::client_key();
$u = new xml_rpc_validator_utils(); $u->add_sensitive( 'xml' );
$o['short_redact'] = $u->redact( 'text/xml xmlrpc.php' );
$html = $xml_rpc_validator_utils->printErrors( new WP_Error( 'http_request_not_executed', 'blocked <a href="https://phish.example/">x</a>' ) );
$o['err_escaped'] = false === strpos( $html, '<a href="https://phish' ) && false !== strpos( $html, '&lt;a href' );
$o['utf16'] = xml_rpc_validator_xml_is_plain( mb_convert_encoding( '<?xml version="1.0" encoding="UTF-16"?><!DOCTYPE x [<!ENTITY a "b">]><x/>', 'UTF-16LE', 'UTF-8' ) );
$o['plain_ok'] = xml_rpc_validator_xml_is_plain( '<?xml version="1.0" encoding="UTF-8"?><rsd/>' );
$pct = xml_rpc_validator_resolve_url( 'http://127-0-0-1%2ex.1-1-1-1.sslip.io:' . parse_url( $rig['RAW_URL'], PHP_URL_PORT ) . '/crlf/' ); // as it would arrive in an RSD link; the port is an allowed one, so only the host can be the reason
$o['pct_refused'] = is_wp_error( $pct ) && 'unsafe_url' === $pct->get_error_code();
$idn = xml_rpc_validator_resolve_url( "http://b\u{00FC}cher.example/" );
$o['idn'] = is_wp_error( $idn ) ? $idn->get_error_message() : $idn['url'];
echo wp_json_encode( $o );
PHP
) );
$u = json_decode( $unit, true );
check( is_array( $u ) && false === $u['www_com'] && false === $u['parent'] && true === $u['child'] && true === $u['www_equal'] && false === $u['downgrade'], 'Basic credentials: same site or child subdomain only, never downgraded', $unit );
check( is_array( $u ) && '2001:db8:1:2::/64' === $u['v6key'] && '203.0.113.9' === $u['mapped'], 'IPv6 visitors are rate limited per /64 (IPv4-mapped per IPv4)', is_array( $u ) ? $u['v6key'] . ' / ' . $u['mapped'] : $unit );
check( is_array( $u ) && 'text/xml xmlrpc.php' === $u['short_redact'], 'short passwords do not mangle (and reveal themselves in) the log' );
check( is_array( $u ) && true === $u['err_escaped'], 'error messages from WordPress core are shown as text, not markup' );
check( is_array( $u ) && false === $u['utf16'] && true === $u['plain_ok'], 'UTF-16 XML (which can hide a DTD) is refused before parsing' );
check( is_array( $u ) && true === $u['pct_refused'], 'percent-encoded host arriving via discovery is refused before any request' );
// bücher.example does not exist: reaching the DNS stage (generic refusal) proves the
// non-ASCII name was converted to punycode instead of failing the character checks.
check( is_array( $u ) && ( 0 === strpos( (string) $u['idn'], 'http://xn--bcher-kva.example/' ) || false !== stripos( (string) $u['idn'], 'could not be resolved' ) ), 'international host names are converted to punycode before checking', is_array( $u ) ? (string) $u['idn'] : '' );


// Replies that would keep the server busy, fill its memory or use up its traffic.
$sent_log = E2E_BUILD . '/logs/raw.requests.log.sent';
@unlink( $sent_log );
$out  = wpcli( 'host', array( 'eval', <<<'PHP'
set_time_limit( 60 );
require_once WP_PLUGIN_DIR . '/xml-rpc-validator/commons.php';
require_once WP_PLUGIN_DIR . '/xml-rpc-validator/diagnosis.php';
$o   = array();
$get = function ( $path ) use ( $rig ) {
	$start = microtime( true );
	$r     = XML_RPC_Validator_HTTP::request( $rig['RAW_URL'] . "/$path/" );
	$time  = round( microtime( true ) - $start, 1 );
	if ( is_wp_error( $r ) ) {
		return array( $r->get_error_code(), $r->get_error_message(), $time );
	}
	$h = array();
	foreach ( array( 'x-early', 'x-own', 'x-folded', 'x-trailer', 'set-cookie', 'transfer-encoding' ) as $name ) {
		$h[] = xml_rpc_validator_header_value( $r, $name );
	}
	$body = wp_remote_retrieve_body( $r );
	return array( wp_remote_retrieve_response_code( $r ), strlen( $body ) < 100 ? $body : strlen( $body ), $time, $h );
};
$private = array();
foreach ( array( 'cpu_start', 'stopped', 'rounds', 'parts' ) as $name ) {
	$private[ $name ] = new ReflectionProperty( 'XML_RPC_Validator_HTTP', $name );
	if ( PHP_VERSION_ID < 80100 ) {
		$private[ $name ]->setAccessible( true );
	}
}
$used     = $private['cpu_start'];
$trip     = $private['stopped'];
$warnings = 0; // PHP 8 logs a warning for each header without a name, and for XML-RPC names and values that do not belong together
$count    = function () use ( &$warnings ) { $warnings++; return true; };
set_error_handler( $count, E_WARNING | E_NOTICE );
foreach ( array( 'endless', 'nothing', 'chunkext', 'bytes', 'trailers', 'interim', 'headers', 'chunks', 'unpacks', 'twice', 'twice2', 'twice3', 'noname', 'cuthead' ) as $path ) {
	$o[ $path ] = $get( $path );
	if ( 'chunkext' === $path || 'bytes' === $path ) {
		$o['then'][] = $get( 'chunks' )[0]; // the limit is for the whole check, not for each request
	}
	$private['rounds']->setValue( null, 0 );
	$private['parts']->setValue( null, 0 );
}
restore_error_handler();
$o['header_warnings'] = $warnings;
$o['memory']          = memory_get_peak_usage( true ) >> 20;
$before = $used->getValue();
$used->setValue( null, $before - 100 );
$o['cpu'] = $get( 'chunks' );
$trip->setValue( null, '' );
$o['cpu_transfer'] = XML_RPC_Validator_HTTP::on_progress( null, 0, 0 );
$trip->setValue( null, '' );
$used->setValue( null, $before );
$o['cpu_transfer'] .= XML_RPC_Validator_HTTP::on_progress( null, 0, 0 );

$warnings = 0;
set_error_handler( $count, E_WARNING | E_NOTICE );
foreach ( array(
	str_repeat( '<i4/>', 1000 ),
	'<member><name>a</name><value>1</value><value><array><data><member></member></data></array></value></member><member><value>2</value></member>',
	'<member><name>a</name><name>b</name><value>1</value></member>',
	'<member><name>a</name><value><struct></struct></value></member><struct></struct>',
	'<member><value>1</value><name>a</name></member>',
) as $inside ) {
	foreach ( array( '', '<x><name>k</name></x>' ) as $outside ) {
		$message = new XML_RPC_Validator_Message( "<methodResponse><params><param><value>$outside<struct>$inside</struct></value></param></params></methodResponse>" );
		try {
			$o['parsed'][] = $message->parse();
		} catch ( Exception $e ) {
			$o['parsed'][] = 'refused';
		}
	}
}
restore_error_handler();
$o['warnings'] = $warnings;
$xml = '<methodResponse><params><param><value><struct><member><name>a</name><value><struct><member><name>a</name><value><array><data><value><struct></struct></value><value><i4>1</i4></value></data></array></value></member><member><name> b </name><value> x </value></member></struct></value></member><member><name>c</name><value><boolean>1</boolean></value></member></struct></value></param></params></methodResponse>';
$one = new XML_RPC_Validator_Message( $xml );
$two = new IXR_Message( $xml );
$o['same'] = $one->parse() && $two->parse() && $one->params === $two->params && 'x' === trim( $one->params[0]['a']['b'] );

// 32,768 different method names that PHP keeps in the same place of a table.
$names = array( '' );
for ( $i = 0; $i < 15; $i++ ) {
	foreach ( $names as $k => $name ) {
		$names[ $k ] = $name . 'Ez';
		$names[]     = $name . 'FY';
	}
}
$check = new ReflectionMethod( 'Blog_Validator', 'checkAvailableMethods' );
if ( PHP_VERSION_ID < 80100 ) {
	$check->setAccessible( true );
}
$start        = microtime( true );
$o['methods'] = array( $check->invoke( new Blog_Validator( 'http://127.0.0.1/' ), $names )->get_error_code(), 0 );
$o['methods'][1] = round( microtime( true ) - $start, 1 );
echo wp_json_encode( $o );
PHP
) );
$b    = (array) json_decode( $out, true ) + array_fill_keys( array( 'endless', 'nothing', 'chunkext', 'trailers', 'interim', 'headers', 'chunks', 'unpacks', 'twice', 'twice2', 'twice3', 'bytes', 'noname', 'cuthead', 'cpu', 'parsed', 'methods' ), array( '', '', 99, array() ) ) + array( 'then' => array(), 'header_warnings' => 99, 'memory' => 999, 'warnings' => 99, 'same' => false, 'cpu_transfer' => '' );
$sent = is_file( $sent_log ) ? file_get_contents( $sent_log ) : '';
preg_match_all( '/^(\w+) (\d+)$/m', $sent, $m );
$sent = array_combine( $m[1], array_map( 'intval', $m[2] ) );
check( 200 === $b['endless'][0] && 2097152 === $b['endless'][1] && $b['endless'][2] < 5 && isset( $sent['endless'] ) && $sent['endless'] < 20000000, 'a page without end: the download stops at 2 MB', json_encode( array( $b['endless'], $sent ) ) );
check( 200 === $b['unpacks'][0] && 2097152 === $b['unpacks'][1] && $b['unpacks'][2] < 3, 'a small file that unpacks to 30 MB: unpacking stops at 2 MB', json_encode( $b['unpacks'] ) );
$codes = array();
$times = array();
foreach ( array( 'nothing', 'chunkext', 'bytes', 'trailers', 'interim', 'headers' ) as $path ) {
	$codes[ $b[ $path ][0] ] = true;
	$times[]                 = $b[ $path ][2];
}
check( array( 'reply_too_large' ) === array_keys( $codes ) && max( $times ) < 5 && isset( $sent['chunkext'], $sent['nothing'] ) && max( $sent ) < 400000000, 'endless headers, and data that is never part of a page, are stopped', json_encode( array( $codes, $times, $sent ) ) );
check( array( 'time_budget_exceeded', 'time_budget_exceeded' ) === $b['then'], 'these limits are for the whole check, not for each request', json_encode( $b['then'] ) );
check( array( 200, 'hello' ) === array_slice( $b['noname'], 0, 2 ) && array( '', '1' ) === array_slice( $b['noname'][3], 0, 2 ) && 0 === $b['header_warnings'], 'headers without a name are left out and do not fill the error log', json_encode( array( $b['noname'], $b['header_warnings'] ) ) );
check( 'http_request_failed' === $b['cuthead'][0] && 0 === strpos( $b['cuthead'][1], 'cURL error 52:' ), 'a reply that ends inside its headers is not taken for an empty reply', json_encode( $b['cuthead'] ) );
check( 'http_request_failed' === $b['twice'][0] && $b['twice'][1] === $b['twice2'][1] && $b['twice'][1] === $b['twice3'][1] && false !== strpos( $b['twice'][1], 'compressed more than once' ), 'a reply that is compressed twice is not unpacked', json_encode( array( $b['twice'], $b['twice2'], $b['twice3'] ) ) );
check( array( 200, "5\r\nhello\r\n0\r\n\r\n" ) === array_slice( $b['chunks'], 0, 2 ) && array( '', '1', 'one two', '', '', '' ) === $b['chunks'][3], 'chunks are decoded once; interim replies, trailers and cookies are left out', json_encode( $b['chunks'] ) );
check( $b['memory'] < 100, 'none of these replies needs much memory', $b['memory'] . ' MB' );
check( 'time_budget_exceeded' === $b['cpu'][0] && '10' === $b['cpu_transfer'], 'a check that used too much processor time is stopped', json_encode( array( $b['cpu'], $b['cpu_transfer'] ) ) );
check( array_fill( 0, 10, 'refused' ) === $b['parsed'] && 0 === $b['warnings'] && true === $b['same'], 'XML-RPC names and values that do not match are refused without filling the error log', json_encode( array( $b['parsed'], $b['warnings'], $b['same'] ) ) );
check( 1000005 === $b['methods'][0] && $b['methods'][1] < 1, 'a hostile list of methods does not keep the server busy', json_encode( $b['methods'] ) );


function wp_json_encode_safe( $v ) { return json_encode( $v, JSON_UNESCAPED_SLASHES ); }

// ---- 15. Remote links, international names, concurrent counters, proxies, clean-up ------------
list( $r ) = step1( $EVIL . '/fault-notice/' );
check( $r && false !== strpos( $r['body'], '1000011' ) && false === strpos( $r['body'], '<a href="' . $EVIL . '/record/clicked"' ) && false !== strpos( $r['body'], '&lt;a href' ), 'a remote fault using the update-notice code cannot inject a link' );

list( $r ) = step1( "http://b\u{00FC}cher.example/" );
$txt = $r ? main_text( $r['body'] ) : '';
check( $r && false === stripos( $txt, 'valid blog URL' ) && false !== strpos( $txt, 'xn--bcher-kva.example' ), 'an international domain typed in step 1 is converted to punycode', substr( $txt, 0, 160 ) );

// Many processes hitting one counter at once: no lost increments, never above the limit.
wpcli( 'host', array( 'eval', 'global $wpdb; $wpdb->query( "DELETE FROM {$wpdb->options} WHERE option_name LIKE \'xrv\\\\_rl\\\\_%\'" ); update_option( "xrv_e2e_strict_limits", 1 );' ) );
$procs = array();
for ( $i = 0; $i < 8; $i++ ) {
	$code = 'require_once WP_PLUGIN_DIR . "/xml-rpc-validator/commons.php"; add_filter( "xml_rpc_validator_rate_limits", function ( $s ) { $s["check_max"] = 25; $s["check_window"] = 86400; return $s; }, 99 ); $ok = 0; $err = 0; for ( $j = 0; $j < 10; $j++ ) { $r = XML_RPC_Validator_Limits::hit( "check", "race-key" ); if ( true === $r ) { $ok++; } elseif ( "busy" === $r->get_error_code() ) { $err++; } } echo "OK=$ok ERR=$err";';
	$procs[] = popen( escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( dirname( __DIR__ ) . '/tools/wp.php' ) . ' host eval ' . escapeshellarg( $code ) . ' 2>&1', 'r' );
}
$ok = 0; $dberr = 0; $raw = '';
foreach ( $procs as $p ) {
	$out = stream_get_contents( $p ); pclose( $p ); $raw .= trim( $out ) . ' ';
	if ( preg_match( '/OK=(\d+) ERR=(\d+)/', $out, $m ) ) { $ok += (int) $m[1]; $dberr += (int) $m[2]; }
}
wpcli( 'host', array( 'option-delete', 'xrv_e2e_strict_limits' ) );
check( 25 === $ok, '80 concurrent hits on a limit of 25: exactly 25 allowed', "allowed $ok, db-busy $dberr; $raw" );

$px = wpcli( 'host', array( 'eval', <<<'PHP'
require_once WP_PLUGIN_DIR . '/xml-rpc-validator/commons.php';
$o = array();
// A listener that never answers: if curl uses it as a proxy the request stalls into it.
$srv = stream_socket_server( 'tcp://127.0.0.1:0', $en, $es );
$port = (int) substr( strrchr( stream_socket_get_name( $srv, false ), ':' ), 1 );
putenv( 'no_proxy' ); putenv( 'NO_PROXY' ); // these would exempt 127.0.0.1
putenv( "http_proxy=http://127.0.0.1:$port" ); putenv( "HTTP_PROXY=http://127.0.0.1:$port" ); putenv( "ALL_PROXY=http://127.0.0.1:$port" );
add_filter( 'xml_rpc_validator_request_timeout', function () { return 2; } );
// control: plain curl does honour the environment proxy
$ch = curl_init( $rig['TARGET_URL'] . '/xmlrpc.php' ); curl_setopt_array( $ch, array( CURLOPT_RETURNTRANSFER => true, CURLOPT_TIMEOUT => 1 ) ); curl_exec( $ch ); unset( $ch );
$c = @stream_socket_accept( $srv, 0.5 ); $o['control_used_proxy'] = (bool) $c; if ( $c ) { fclose( $c ); }
// the validator, to a literal IP: must go direct
XML_RPC_Validator_HTTP::start_run();
$res = XML_RPC_Validator_HTTP::request( $rig['TARGET_URL'] . '/xmlrpc.php', array( 'method' => 'GET' ) );
$c = @stream_socket_accept( $srv, 0.5 ); $o['validator_used_proxy'] = (bool) $c; if ( $c ) { fclose( $c ); }
$o['validator_ok'] = ! is_wp_error( $res );
putenv( 'http_proxy' ); putenv( 'HTTP_PROXY' ); putenv( 'ALL_PROXY' );
// another plugin (or Requests itself) picking a non-curl transport is overridden
$fs = class_exists( 'WpOrg\Requests\Transport\Fsockopen' ) ? 'WpOrg\Requests\Transport\Fsockopen' : 'Requests_Transport_fsockopen';
add_action( 'requests-requests.before_request', function ( $u, $h, $d, $t, &$opts ) use ( $fs ) { $opts['transport'] = $fs; }, 10, 5 );
$used = '';
add_action( 'requests-curl.before_request', function () use ( &$used ) { $used = 'curl'; } );
$res = XML_RPC_Validator_HTTP::request( $rig['TARGET_URL'] . '/xmlrpc.php', array( 'method' => 'GET' ) );
$o['forced_curl'] = 'curl' === $used && ! is_wp_error( $res );
// the genuine update notice still renders its link
$bv = new Blog_Validator( $rig['TARGET_URL'] . '/' );
global $xml_rpc_validator_utils;
$notice = $xml_rpc_validator_utils->printErrors( $bv->check_wp_version( array( 'software_version' => array( 'value' => '1.0' ) ) ) );
$o['notice_link'] = 1 === preg_match( '#<a href="https://wordpress\.org/documentation/wordpress-version/version-[0-9-]+/" #', $notice ) && 1 === substr_count( $notice, '<a ' );
// IDN: non-transitional conversion on every ICU version; STD3 rejects fullwidth separators
$o['idn_sharp_s'] = xml_rpc_validator_idn_to_ascii( "fa\u{00DF}.de" );
$o['idn_fullwidth_colon'] = xml_rpc_validator_idn_to_ascii( "b\u{00FC}cher.example\u{FF1A}8080" );
// counter clean-up: expired rows go, live and unrelated rows stay
global $wpdb;
$now = time();
$names = array( 'dead' => 'xrv_rl_' . sprintf( '%010d', $now - 5 ) . '_deadbeefdeadbeefdeadbeef', 'live' => 'xrv_rl_' . sprintf( '%010d', $now + 600 ) . '_livelivelivelivelivelive', 'other' => 'xrv_rlx_unrelated' );
foreach ( $names as $nm ) {
	$wpdb->query( $wpdb->prepare( "INSERT IGNORE INTO {$wpdb->options} (option_name, option_value, autoload) VALUES (%s, '1', 'no')", $nm ) );
}
$deleted = xml_rpc_validator_delete_expired_counters();
$exists = function ( $nm ) use ( $wpdb ) { return (bool) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->options} WHERE option_name = %s", $nm ) ); };
$o['cleanup'] = array( 'deleted' => $deleted, 'dead' => $exists( $names['dead'] ), 'live' => $exists( $names['live'] ), 'other' => $exists( $names['other'] ), 'daily_hook' => (bool) has_action( 'delete_expired_transients', 'xml_rpc_validator_delete_expired_counters' ) );
// deactivation removes all counters and slots (then the page is published again for later runs)
$wpdb->query( "INSERT IGNORE INTO {$wpdb->options} (option_name, option_value, autoload) VALUES ('xrv_slot_3', '1:x', 'no')" );
$page = xml_rpc_validator_page_id();
xml_rpc_validator_deactivation();
$o['deactivate_left'] = (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->options} WHERE option_name LIKE 'xrv\\_rl\\_%' OR option_name LIKE 'xrv\\_slot\\_%'" );
wp_update_post( array( 'ID' => $page, 'post_status' => 'publish' ) );
$o['page_back'] = 'publish' === get_post_status( $page );
$wpdb->query( "DELETE FROM {$wpdb->options} WHERE option_name = 'xrv_rlx_unrelated'" );
echo wp_json_encode( $o );
PHP
) );
$pj = json_decode( $px, true );
check( is_array( $pj ) && true === $pj['control_used_proxy'] && false === $pj['validator_used_proxy'] && true === $pj['validator_ok'], 'environment proxies are ignored for literal-IP targets too', $px );
check( is_array( $pj ) && true === $pj['forced_curl'], 'requests always go through curl, even if another transport was chosen', $px );
check( is_array( $pj ) && true === $pj['notice_link'], "the plugin's own update notice still shows its link (and no other)", $px );
check( is_array( $pj ) && 'xn--fa-hia.de' === $pj['idn_sharp_s'] && false === $pj['idn_fullwidth_colon'], 'IDN conversion is non-transitional (faß.de stays its own domain) and rejects fullwidth separators', is_array( $pj ) ? var_export( array( $pj['idn_sharp_s'], $pj['idn_fullwidth_colon'] ), true ) : '' );
check( is_array( $pj ) && $pj['cleanup']['deleted'] >= 1 && false === $pj['cleanup']['dead'] && true === $pj['cleanup']['live'] && true === $pj['cleanup']['other'] && true === $pj['cleanup']['daily_hook'], 'expired rate-limit counters are deleted (live and unrelated rows kept), also daily', is_array( $pj ) ? wp_json_encode_safe( $pj['cleanup'] ) : '' );
check( is_array( $pj ) && 0 === $pj['deactivate_left'] && true === $pj['page_back'], 'deactivation removes all counters and slots', is_array( $pj ) ? $pj['deactivate_left'] . ' left' : '' );


// ---- 16. DTDs and encodings, same-site rule, allowances ---------------------------------------
list( $r ) = step1( $EVIL . '/dtd-xmlrpc/' );
check( $r && false === strpos( $r['body'], 'credentialInfoform' ) && false !== strpos( main_text( $r['body'] ), 'document type declaration' ), 'an XML-RPC reply with a DTD is refused before parsing (IXR alone would accept it)', $r ? substr( main_text( $r['body'] ), 0, 160 ) : '' );
list( $r ) = step1( $EVIL . '/utfseven-xmlrpc/' );
check( $r && false !== strpos( $r['body'], 'credentialInfoform' ), "an XML-RPC reply's declared encoding is ignored, as WordPress's parser does (UTF-7 declaration, plain bytes)", $r ? substr( main_text( $r['body'] ), 0, 160 ) : '' );
list( $r ) = step1( $EVIL . '/eucjp-xmlrpc/' );
check( $r && false !== strpos( $r['body'], 'credentialInfoform' ), 'a site whose blog_charset is outside the RSD allow-list (EUCJP) still passes', $r ? substr( main_text( $r['body'] ), 0, 160 ) : '' );
$before = evil_log_lines();
list( $r ) = step1( $EVIL . '/isojp-rsd/' );
check( $r && false === strpos( $r['body'], 'credentialInfoform' ) && evil_log_lines() === $before, 'an RSD declaring ISO-2022-JP with a DTD hidden behind escape bytes is refused (its entity is never used)', ( $r ? substr( main_text( $r['body'] ), 0, 120 ) : '' ) . '; record hits +' . ( evil_log_lines() - $before ) );
list( $r ) = step1( $EVIL . '/latin-xmlrpc/' );
check( $r && false !== strpos( $r['body'], 'credentialInfoform' ), 'an XML-RPC reply declaring windows-1252 (ASCII-compatible) still passes', $r ? substr( main_text( $r['body'] ), 0, 160 ) : '' );

$u2 = wpcli( 'host', array( 'eval', <<<'PHP'
require_once WP_PLUGIN_DIR . '/xml-rpc-validator/commons.php';
global $wpdb;
$o = array();
$o['same'] = array(
	'www_tenant'   => xml_rpc_validator_same_site( 'https://www.github.io', 'https://attacker.github.io/' ),
	'www_to_apex'  => xml_rpc_validator_same_site( 'https://www.example.com', 'https://example.com/' ),
	'apex_to_www'  => xml_rpc_validator_same_site( 'https://example.com', 'https://www.example.com/' ),
	'www_sibling'  => xml_rpc_validator_same_site( 'https://www.example.com', 'https://blog.example.com/' ),
	'www_com'      => xml_rpc_validator_same_site( 'https://www.com', 'https://com/' ),
	'child'        => xml_rpc_validator_same_site( 'https://example.com', 'https://blog.example.com/' ),
);
// A spelling that PHP's URL parser keeps must get the canonical key; one it mangles
// (bytes 0x80-0x9F on some platforms) is refused by the resolver, so no request is made.
$fw = "http://\u{FF45}\u{FF58}\u{FF41}\u{FF4D}\u{FF50}\u{FF4C}\u{FF45}\u{3002}com/xmlrpc.php";
$o['fullwidth_ok'] = 'example.com' === XML_RPC_Validator_Limits::target_key( $fw ) || is_wp_error( xml_rpc_validator_resolve_url( $fw ) );
$o['keys'] = array_map( array( 'XML_RPC_Validator_Limits', 'target_key' ), array(
	"http://b\u{00FC}cher.example/xmlrpc.php", 'http://XN--BCHER-KVA.example./xmlrpc.php', 'http://EXAMPLE.com./xmlrpc.php', 'https://www.example.com/xmlrpc.php',
	'http://[2001:0db8:0:0::1]/', 'http://[2001:db8::1]/', 'http://[::ffff:203.0.113.9]/', 'http://203.0.113.9/',
) );
// global allowance is checked before per-key counters are created
add_filter( 'xml_rpc_validator_rate_limits', function ( $s ) { $s['global_max'] = 3; $s['global_window'] = 86400; $s['check_max'] = 2; $s['check_window'] = 86400; return $s; }, 99 );
$wpdb->query( "DELETE FROM {$wpdb->options} WHERE option_name LIKE 'xrv\\_rl\\_%'" );
$seq = array();
for ( $i = 1; $i <= 6; $i++ ) { $r = XML_RPC_Validator_Limits::admit( array( 'check' => "pre-$i", 'global' => 'pre-global' ) ); $seq[] = true === $r ? 'ok' : 'no'; }
$o['global_seq'] = implode( ',', $seq );
$o['rows_after_global_exhausted'] = (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->options} WHERE option_name LIKE 'xrv\\_rl\\_%'" );
// a visitor stopped by its own limit does not use up the site-wide allowance
$wpdb->query( "DELETE FROM {$wpdb->options} WHERE option_name LIKE 'xrv\\_rl\\_%'" );
$seq = array();
for ( $i = 1; $i <= 5; $i++ ) { $r = XML_RPC_Validator_Limits::admit( array( 'check' => 'same-visitor', 'global' => 'pre-global2' ) ); $seq[] = true === $r ? 'ok' : 'no'; }
$o['own_limit_seq'] = implode( ',', $seq );
$o['global_after_own_limit'] = XML_RPC_Validator_Limits::exhausted( 'global', 'pre-global2' );
// a used-up per-target allowance creates no new per-visitor rows either
$wpdb->query( "DELETE FROM {$wpdb->options} WHERE option_name LIKE 'xrv\_rl\_%'" );
add_filter( 'xml_rpc_validator_rate_limits', function ( $s ) { $s['login_max'] = 5; $s['login_window'] = 86400; $s['target_max'] = 1; $s['target_window'] = 86400; $s['global_max'] = 100; return $s; }, 100 );
$seq = array();
for ( $i = 0; $i <= 5; $i++ ) { $r = XML_RPC_Validator_Limits::admit( array( 'login' => "visitor-$i", 'target' => 'one-target', 'global' => 'pre-global3' ) ); $seq[] = true === $r ? 'ok' : 'no'; }
$o['target_seq'] = implode( ',', $seq ) . ' rows=' . $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->options} WHERE option_name LIKE 'xrv\_rl\_%'" );
// encodings and plainness
$o['enc'] = array();
foreach ( array( 'UTF-8', 'windows-1252', 'ISO-8859-15', 'Shift_JIS', 'EUC-JP', 'GB18030', 'Big5', 'KOI8-R', 'ISO-2022-JP', 'ISO-2022-KR', 'HZ-GB-2312', 'UTF-7', 'UTF-16', 'IBM037', 'bogus' ) as $e ) { $o['enc'][ $e ] = xml_rpc_validator_encoding_is_ascii_compatible( $e ); }
$dtd = '!DOCTYPE r [<!ENTITY e "X">]><r a="&e;"/>';
$o['plain'] = array(
	'iso2022jp_esc' => xml_rpc_validator_xml_is_plain( '<?xml version="1.0" encoding="ISO-2022-JP"?>' . "<\x1b(B" . $dtd ),
	'iso2022kr_si'  => xml_rpc_validator_xml_is_plain( '<?xml version="1.0" encoding="ISO-2022-KR"?>' . "<\x0f" . $dtd, false ),
	'hz'            => xml_rpc_validator_xml_is_plain( '<?xml version="1.0" encoding="HZ-GB-2312"?>' . "<~\n" . $dtd ),
	'bom_utf7'      => xml_rpc_validator_xml_is_plain( "\xEF\xBB\xBF" . '<?xml version="1.0" encoding="UTF-7"?><r/>' ),
	'ebcdic'        => xml_rpc_validator_xml_is_plain( "\x4C\x6F\xA7\x94\x93\x40\xA5\x85" ),
	'bom_utf8_ok'   => xml_rpc_validator_xml_is_plain( "\xEF\xBB\xBF" . '<?xml version="1.0" encoding="UTF-8"?><r/>' ),
	'sjis_ok'       => xml_rpc_validator_xml_is_plain( '<?xml version="1.0" encoding="Shift_JIS"?><r>' . "\x82\xa0" . '</r>' ),
);
$wpdb->query( "DELETE FROM {$wpdb->options} WHERE option_name LIKE 'xrv\\_rl\\_%'" );
echo wp_json_encode( $o );
PHP
) );
$v = json_decode( $u2, true );
check( is_array( $v ) && false === $v['same']['www_tenant'] && true === $v['same']['www_to_apex'] && true === $v['same']['apex_to_www'] && false === $v['same']['www_sibling'] && false === $v['same']['www_com'] && true === $v['same']['child'], 'Basic credentials: "www.github.io" does not trust "attacker.github.io" (www. is only an exact alias)', is_array( $v ) ? wp_json_encode_safe( $v['same'] ) : $u2 );
check( is_array( $v ) && array( 'xn--bcher-kva.example', 'xn--bcher-kva.example', 'example.com', 'example.com', '2001:db8::1', '2001:db8::1', '203.0.113.9', '203.0.113.9' ) === $v['keys'] && true === $v['fullwidth_ok'], 'per-target rate-limit keys are canonical (fullwidth/IDN spellings, case, trailing dot, www., IP forms)', is_array( $v ) ? wp_json_encode_safe( $v['keys'] ) : $u2 );
check( is_array( $v ) && 'ok,ok,ok,no,no,no' === $v['global_seq'] && 4 === $v['rows_after_global_exhausted'], 'once the site-wide allowance is used up, new visitors create no counter rows', is_array( $v ) ? $v['global_seq'] . ' / rows ' . $v['rows_after_global_exhausted'] : $u2 );
check( is_array( $v ) && 'ok,ok,no,no,no' === $v['own_limit_seq'] && false === $v['global_after_own_limit'], 'a visitor stopped by its own limit does not use up the site-wide allowance', is_array( $v ) ? $v['own_limit_seq'] : $u2 );
check( is_array( $v ) && 'ok,no,no,no,no,no rows=3' === $v['target_seq'], 'once a target is used up, new visitors to it create no counter rows', is_array( $v ) ? $v['target_seq'] : $u2 );
$want_enc = array( 'UTF-8' => true, 'windows-1252' => true, 'ISO-8859-15' => true, 'Shift_JIS' => true, 'EUC-JP' => true, 'GB18030' => true, 'Big5' => true, 'KOI8-R' => true, 'ISO-2022-JP' => false, 'ISO-2022-KR' => false, 'HZ-GB-2312' => false, 'UTF-7' => false, 'UTF-16' => false, 'IBM037' => false, 'bogus' => false );
check( is_array( $v ) && $want_enc === $v['enc'], 'only stateless ASCII-compatible encodings are accepted (no ISO-2022, HZ, UTF-7/16, EBCDIC)', is_array( $v ) ? wp_json_encode_safe( $v['enc'] ) : $u2 );
check( is_array( $v ) && array( 'iso2022jp_esc' => false, 'iso2022kr_si' => false, 'hz' => false, 'bom_utf7' => false, 'ebcdic' => false, 'bom_utf8_ok' => true, 'sjis_ok' => true ) === $v['plain'], 'DTDs hidden by escape/shift bytes, a BOM or EBCDIC are refused before parsing', is_array( $v ) ? wp_json_encode_safe( $v['plain'] ) : $u2 );


// ---- 17. no-store on old WordPress, HTTP Basic counts against the target ----------------------
wpcli( 'host', array( 'option-set', 'xrv_e2e_old_nocache', '1' ) );
$b3   = new E2EBrowser();
$ctl  = $b3->get( $HOST . '/wp-login.php' );
$ctlc = implode( ',', $ctl['headers']['cache-control'] ?? array() );
$vp3  = $b3->get( $VAL );
$vpc  = implode( ',', $vp3['headers']['cache-control'] ?? array() );
$aj3  = $b3->ajax( $settings['ajax_url'], array( 'action' => 'ajax_calls', '_ajax_nonce' => 'stale' ), $VAL );
$ajc  = implode( ',', $aj3['headers']['cache-control'] ?? array() );
wpcli( 'host', array( 'option-delete', 'xrv_e2e_old_nocache' ) );
$lp  = $b3->get( $VAL, array( 'X-XML-RPC-Validator: 1' ) );
$lpc = implode( ',', $lp['headers']['cache-control'] ?? array() );
check( false === stripos( $ctlc, 'no-store' ) && false !== stripos( $vpc, 'no-store' ) && false !== stripos( $ajc, 'no-store' ) && false !== stripos( $ajc, 'private' ) && 508 === $lp['code'] && false !== stripos( $lpc, 'no-store' ), 'no-store is sent even where WordPress (< 6.8) leaves it out: page, AJAX reply and loop refusal', "control: $ctlc | page: $vpc | ajax: $ajc | 508: $lpc" );

wpcli( 'host', array( 'flush-transients' ) );
wpcli( 'host', array( 'option-set', 'xrv_e2e_strict_limits', '1' ) );
wpcli( 'host', array( 'eval', 'update_option( "xrv_e2e_limit_overrides", array( "target_max" => 2, "target_window" => 86400 ) );' ) );
$basic = array( 'enable_401_auth' => 'yes', 'HTTP_auth_user_login' => 'u', 'HTTP_auth_user_pass' => 'Basic-Secret-9x' );
$res = array();
for ( $i = 0; $i < 3; $i++ ) {
	list( $r ) = step1( $TGT, $basic );
	$res[] = ! $r ? 'none' : ( false !== strpos( $r['body'], 'credentialInfoform' ) ? 'ok' : ( false !== stripos( main_text( $r['body'] ), 'tested too many times' ) ? 'target-limited' : 'other' ) );
}
list( $r ) = step1( $TGT );
$res[] = $r && false !== strpos( $r['body'], 'credentialInfoform' ) ? 'ok-without-basic' : 'other';
wpcli( 'host', array( 'option-delete', 'xrv_e2e_limit_overrides' ) );
wpcli( 'host', array( 'option-delete', 'xrv_e2e_strict_limits' ) );
wpcli( 'host', array( 'flush-transients' ) );
check( 'ok,ok,target-limited,ok-without-basic' === implode( ',', $res ), 'step 1 with HTTP Basic credentials counts against the target site (without them it does not)', implode( ',', $res ) );

finish( 86 );

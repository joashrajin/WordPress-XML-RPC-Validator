<?php
if ( 'cli' !== PHP_SAPI ) {
	exit; // Test code: never runs on a live site.
}
/**
 * What visitors are told. The target plays sites that block or break XML-RPC in
 * different ways (templates/target/e2e-scenarios.php); each one must get an
 * explanation that names the real cause.
 */
require dirname( __DIR__ ) . '/lib.php';

$env  = e2e_env();
$TGT  = rtrim( $env['TARGET_URL'], '/' );
$EVIL = rtrim( $env['EVIL_URL'], '/' );
$RAW  = rtrim( $env['RAW_URL'], '/' );
$VAL  = $env['VALIDATOR_URL'];
$LOG  = E2E_BUILD . '/logs/target-requests.log';

function scenario( $name ) {
	file_put_contents( E2E_BUILD . '/scenario', $name );
}
/** Submit the address form. Returns the browser, the result page and the fields that were sent. */
function submit( $fields ) {
	global $VAL;
	$b    = new E2EBrowser();
	$home = $b->get( $VAL );
	$f    = array_merge( (array) e2e_form_fields( $home['body'], 'loginform', 'wp-submit' ), $fields );
	return array( $b, $b->post( e2e_form_action( $home['body'], 'loginform', $home['url'] ), $f ), $f );
}
/** Check the target while it plays $scenario. Returns the page and the requests the target got. */
function run_scenario( $scenario, $fields = array() ) {
	global $TGT, $LOG;
	scenario( $scenario );
	file_put_contents( $LOG, '' );
	list( , $r ) = submit( $fields + array( 'site_url' => $TGT ) );
	$got         = file( $LOG, FILE_IGNORE_NEW_LINES );
	unlink( $LOG );
	scenario( '' );
	return array( $r['body'], $got );
}
/** Pass step 1 on the working target, then sign in while it plays $scenario. */
function sign_in( $scenario, $login, $password ) {
	global $TGT;
	list( $b, $r ) = submit( array( 'site_url' => $TGT ) );
	$f             = (array) e2e_form_fields( $r['body'], 'credentialInfoform', 'wp-submit' );
	scenario( $scenario );
	$r = $b->post( e2e_form_action( $r['body'], 'credentialInfoform', $r['url'] ), array_merge( $f, array( 'xrv_user_login' => $login, 'xrv_user_pass' => $password ) ) );
	scenario( '' );
	return $r['body'];
}
/** The text of the first element with this class in the result. */
function part( $html, $class ) {
	return e2e_xpath_text( $html, '//*[@id="xmlrpc_validator_main"]//*[contains(concat(" ",@class," ")," ' . $class . ' ")]', 6000 );
}
/** The text that "Copy report" copies, with its line breaks. */
function report( $html ) {
	$x = e2e_xpath( $html );
	$n = $x ? $x->query( '//textarea[@id="xrv_report"]' )->item( 0 ) : null;
	return $n ? $n->textContent : '';
}
/** Whether any 8 characters in a row of $secret are in $text. */
function leaks( $text, $secret ) {
	for ( $i = 0; $i + 8 <= strlen( $secret ); $i++ ) {
		if ( false !== strpos( $text, substr( $secret, $i, 8 ) ) ) {
			return true;
		}
	}
	return false;
}

wpcli( 'host', array( 'option-delete', 'xrv_e2e_strict_limits' ) );
wpcli( 'host', array( 'flush-transients' ) );

// ---- 1. Each cause gets its own explanation ------------------------------------
$failures = array(
	// scenario             => title, words from the advice
	'blocked'              => array( 'The site is blocking xmlrpc.php (403)', 'allow POST requests to xmlrpc.php' ),
	'cloudflare-challenge' => array( 'Cloudflare is blocking the request', 'Ray ID 8f0123456789abcd-AMS' ),
	'cloudflare-block'     => array( 'Cloudflare is blocking the request', 'Change the rule' ),
	'cloudflare-proxy'     => array( 'The site is blocking xmlrpc.php (403)', 'from Cloudflare or from the server behind it' ),
	'cloudflare-wordfence' => array( 'Wordfence is blocking the request', 'Live Traffic' ),
	'cloudflare-522'       => array( 'Cloudflare cannot reach the site (522)', 'error number' ),
	'cloudflare-530'       => array( 'Cloudflare cannot reach the site (530)', 'error number' ),
	'cloudflare-limit'     => array( 'The site is limiting requests', 'Wait a few minutes' ),
	'530-other-provider'   => array( 'The site has a server error (530)', 'PHP error log' ),
	'digest'               => array( 'The site asks for a server password', 'password protection' ),
	'bot-check'            => array( 'A bot check is blocking the request', 'out of the bot check' ),
	'accepted'             => array( 'The site sent a web page instead of an XML-RPC reply', 'runs WordPress' ),
	'wordfence'            => array( 'Wordfence is blocking the request', 'Live Traffic' ),
	'sucuri'               => array( 'Sucuri is blocking the request', 'Sucuri dashboard' ),
	'modsecurity'          => array( 'ModSecurity is blocking the request', 'Ask your host' ),
	'password'             => array( 'The site asks for a server password', 'password protection' ),
	'limited'              => array( 'The site is limiting requests', 'Wait a few minutes' ),
	'server-error'         => array( 'The site has a server error (500)', 'PHP error log' ),
	'maintenance'          => array( 'The site has a server error (503)', 'being updated' ),
	'not-found'            => array( 'No XML-RPC address was found', 'https://example.com/blog' ),
	'home-refuses'         => array( 'xmlrpc.php was not found (404)', 'https://example.com/blog' ),
	'no-post'              => array( 'The site does not accept requests to xmlrpc.php (405)', 'runs WordPress' ),
	'redirect'             => array( 'The site redirects the XML-RPC address', 'hiding xmlrpc.php' ),
	'redirect-home'        => array( 'The site redirects the XML-RPC address', 'hiding xmlrpc.php' ),
	'redirect-private'     => array( 'The site redirects the XML-RPC address', 'http://10.0.0.1/' ),
	'redirect-loop'        => array( 'The site redirects to itself', 'SSL/TLS to Full' ),
	'home-loop'            => array( 'The site redirects too many times', $TGT . '/en/' ),
	'redirect-dead'        => array( 'The site redirects the XML-RPC address', '/hangup/xmlrpc.php' ),
	'redirect-dead-all'    => array( 'The site redirects the XML-RPC address', '/hangup/xmlrpc.php' ),
	'redirect-hangup'      => array( 'The site closed the connection', 'cURL error 52' ),
	'rsd-to-private'       => array( 'http://10.1.2.3/wp/xmlrpc.php?rsd. That address does not exist', 'Settings → General' ),
	'rsd-to-local'         => array( 'http://localhost:8888/wp/xmlrpc.php?rsd. That address does not exist', 'Settings → General' ),
	'rsd-to-port'          => array( 'https://example.com:8443/wp/xmlrpc.php?rsd. Only these ports can be checked', 'does not mean that something is wrong' ),
	'rsd-redirects'        => array( 'The site is blocking xmlrpc.php (403)', 'allow POST requests to xmlrpc.php' ),
	'web-page'             => array( 'The site sent a web page instead of an XML-RPC reply', 'runs WordPress' ),
	'empty'                => array( 'xmlrpc.php sent an empty reply', 'PHP error log' ),
	'text-before'          => array( 'Extra text comes before the XML-RPC reply', 'names the plugin or theme' ),
	'text-before-html'     => array( 'Extra text comes before the XML-RPC reply', 'names the plugin or theme' ),
	'folder-text'          => array( 'Extra text comes before the XML-RPC reply', 'names the plugin or theme' ),
	'folder-empty'         => array( 'xmlrpc.php sent an empty reply', 'PHP error log' ),
	'wrong-type'           => array( 'The reply has the wrong Content-Type', 'Content-Type: text/html' ),
	'too-many-methods'     => array( 'The reply is too large to check', 'does not mean that something is wrong' ),
	'method-missing'       => array( 'XML-RPC methods that the apps need are missing', 'wp.getUsersBlogs' ),
	'publish-missing'      => array( 'XML-RPC methods that the apps need are missing', 'metaWeblog.newPost' ),
	'refused'              => array( 'The site refuses XML-RPC requests', 'security plugin' ),
	'refused-403'          => array( 'The site refuses XML-RPC requests', 'security plugin' ),
	'fault'                => array( 'The site answered with an error', '<b>own message</b>' ),
);
$pages    = array();
foreach ( $failures as $scenario => $expected ) {
	list( $html ) = run_scenario( $scenario );
	$text         = part( $html, 'xrv-failed' );
	$ok           = false !== strpos( $text, $expected[0] ) && false !== strpos( $text, $expected[1] ) && false === strpos( $html, 'credentialInfoform' );
	check( $ok, "$scenario: $expected[0]", $ok ? '' : substr( $text, 0, 300 ) );
	$pages[ $scenario ] = $html;
}
check( false !== strpos( $pages['text-before-html'], 'something in plugin.php' ) && false !== strpos( $pages['folder-text'], 'something in plugin.php' ), 'the log shows the text that came before the reply' );
$report = report( $pages['cloudflare-challenge'] );
check( false !== strpos( $report, "Site: $TGT\n" ) && false !== strpos( $report, 'Result: FAILED - Cloudflare is blocking the request' ) && false !== strpos( $report, 'cf-ray: 8f0123456789abcd-AMS' ) && preg_match( '#^1\. POST ' . preg_quote( $TGT, '#' ) . '/xmlrpc\.php -> 403 #m', $report ), 'the report has the site, the result and the requests', $report ? '' : 'no report' );
check( false !== strpos( $pages['blocked'], 'id="xrv_copy_report"' ) && false !== strpos( $pages['blocked'], 'Check another site' ), 'a failed check offers "Copy report" and "Check another site"' );
list( $html ) = run_scenario( 'blocked', array( 'site_url' => $TGT . '/?utm_source=x#top' ) );
check( false !== strpos( part( $html, 'xrv-failed' ), 'The site is blocking xmlrpc.php (403)' ), 'an address with a query string: xmlrpc.php is still found' );
list( $html ) = run_scenario( 'not-found', array( 'site_url' => preg_replace( '#^http://#', '', $TGT ) ) );
check( false !== strpos( part( $html, 'xrv-failed' ), 'No XML-RPC address was found' ), 'no scheme typed and no HTTPS: the result is about what the site said over HTTP', substr( part( $html, 'xrv-failed' ), 0, 200 ) );

// ---- 2. Connections that really fail -------------------------------------------
$connections = array(
	'closed without a reply'     => array( $RAW . '/hangup/', 'The site closed the connection', 'cURL error 52' ),
	'closed in the middle of it' => array( $RAW . '/cut/', 'The site closed the connection', 'cURL error 18' ),
	'to something that is not a web server' => array( $RAW . '/banner/', 'answer could not be read', 'HTTP/0.9' ),
	'no TLS on the other side'   => array( str_replace( 'http://', 'https://', $EVIL ), 'A secure connection could not be made', 'cURL error 35' ),
);
foreach ( $connections as $name => $expected ) {
	list( , $r ) = submit( array( 'site_url' => $expected[0] ) );
	$text        = part( $r['body'], 'xrv-failed' );
	check( false !== strpos( $text, $expected[1] ) && false !== strpos( $text, $expected[2] ), "connection $name: $expected[1]", substr( $text, 0, 300 ) );
}

// ---- 3. Results that are not failures ------------------------------------------
list( $html, $got ) = run_scenario( '' );
check( false !== strpos( part( $html, 'xrv-passed' ), 'does not sign in' ) && false === stripos( $html, 'Congratulations' ), 'a passed check says that sign-in was not tested' );
check( array( 'POST /xmlrpc.php' ) === $got, 'a passed check asks for the method list once', implode( ', ', $got ) );
check( '' === part( $html, 'xrv-warning' ) && false !== strpos( report( $html ), 'Result: PASSED' ) && false !== strpos( $html, 'Check another site' ), 'a passed check has no warning, a report and "Check another site"' );
list( $html ) = run_scenario( 'sign-in-off' );
check( false !== strpos( part( $html, 'xrv-passed' ), 'sign-in over XML-RPC may be turned off' ), 'sign-in turned off: not reported as fully working' );
list( $html ) = run_scenario( 'old-method-missing' );
check( '' !== part( $html, 'xrv-passed' ) && false !== strpos( part( $html, 'xrv-warning' ), 'mt.getTrackbackPings' ) && false !== strpos( report( $html ), 'Note: Some older' ), 'a missing old method is a warning, not a failure', part( $html, 'xrv-warning' ) );

list( $html ) = run_scenario( '', array( 'site_url' => preg_replace( '#^http://#', '', $TGT ) ) );
check( '' !== part( $html, 'xrv-passed' ) && false !== strpos( part( $html, 'xrv-warning' ), 'HTTPS did not work' ) && false !== strpos( report( $html ), 'Note: HTTPS did not work' ), 'a check that passes only over plain HTTP says what is wrong with HTTPS', part( $html, 'xrv-warning' ) );
list( $html ) = run_scenario( 'blank-line' );
check( '' !== part( $html, 'xrv-passed' ) && false !== strpos( part( $html, 'xrv-warning' ), 'blank line before the XML-RPC reply' ), 'a blank line before the reply is a warning', part( $html, 'xrv-warning' ) . part( $html, 'xrv-failed' ) );
foreach ( array( 'many-methods' => 'a reply with more than 30,000 elements is read', 'folder-get-refused' => 'an RSD document that is blocked does not matter when xmlrpc.php itself works' ) as $scenario => $what ) {
	list( $html ) = run_scenario( $scenario );
	check( '' !== part( $html, 'xrv-passed' ), $what, substr( part( $html, 'xrv-failed' ), 0, 200 ) );
}
foreach ( array( '/wp-admin/', '/wp-login.php?redirect_to=x', '/wp-admin/options-general.php' ) as $path ) {
	list( $html ) = run_scenario( '', array( 'site_url' => $TGT . $path ) );
	check( '' !== part( $html, 'xrv-passed' ), "the address of the dashboard or login page works: $path", substr( part( $html, 'xrv-failed' ), 0, 200 ) );
}

// ---- 4. Signing in -------------------------------------------------------------
$text = part( sign_in( '', 'nobody', 'made-up' ), 'xrv-failed' );
check( false !== strpos( $text, 'The site refused the sign-in' ) && false !== strpos( $text, 'Usually the username or password is wrong' ) && false !== strpos( $text, 'application password' ), 'a wrong password is explained as one', substr( $text, 0, 200 ) );
// WordPress sends this message with HTTP status 405, which must not read as "a firewall blocks it".
$text = part( sign_in( 'sign-in-off', $env['TARGET_ADMIN_USER'], $env['TARGET_ADMIN_PASS'] ), 'xrv-failed' );
check( false !== strpos( $text, 'XML-RPC sign-in is turned off on the site' ) && false !== strpos( $text, 'services are disabled' ), "sign-in turned off is explained by WordPress's own message", substr( $text, 0, 200 ) );
$text = part( sign_in( 'crash', $env['TARGET_ADMIN_USER'], $env['TARGET_ADMIN_PASS'] ), 'xrv-failed' );
check( false !== strpos( $text, 'The site has a server error' ) && false !== strpos( $text, 'PHP error log' ), 'a plugin that crashes during sign-in is a server error', substr( $text, 0, 200 ) );

// ---- 5. Remote text and passwords ----------------------------------------------
list( $html ) = run_scenario( 'hostile' );
check( false !== strpos( report( $html ), '<img src=x onerror=alert(1)>' ) && false === strpos( $html, '<img src=x' ) && false === strpos( $html, '<script>alert(1)' ), 'markup in response headers reaches the report as text only' );
check( '' !== part( $html, 'xrv-failed' ) && false === strpos( part( $html, 'xrv-failed' ), 'Ray ID' ), 'a Ray ID that is not one is not repeated' );
$secret = bin2hex( random_bytes( 12 ) ) . '/#';
$basic  = array( 'enable_401_auth' => 'yes', 'HTTP_auth_user_login' => 'someone', 'HTTP_auth_user_pass' => $secret );
list( $html ) = run_scenario( 'echo-basic', $basic );
$report = report( $html );
check( false !== strpos( $report, 'location: /?a=[REDACTED]' ) && ! leaks( $html, $secret ) && ! leaks( $html, rtrim( base64_encode( "someone:$secret" ), '=' ) ), 'no part of an HTTP password that the site sends back is on the page or in the report', $report ? '' : 'no report' );
$basic['HTTP_auth_user_pass'] = 'password';
list( $html ) = run_scenario( 'password', $basic );
$report = report( $html );
check( false !== strpos( $report, 'did not accept the HTTP username or password' ) && false === strpos( $report, '[REDACTED]' ), 'a refused HTTP password is explained, and gaps in the text do not give it away', substr( $report, 0, 300 ) );

$echoes = array( // scenario => HTTP password, what must be on the page
	'echo-ray'       => array( bin2hex( random_bytes( 8 ) ), 'Cloudflare is blocking the request' ),
	'echo-tabs'      => array( bin2hex( random_bytes( 2 ) ) . ' ' . bin2hex( random_bytes( 2 ) ) . ' ' . bin2hex( random_bytes( 2 ) ), 'location: /?a=[REDACTED]&b=[REDACTED]' ),
	'echo-type'      => array( bin2hex( random_bytes( 12 ) ), 'Content-Type: text/[REDACTED]' ),
	'echo-reference' => array( "Tr\u{FC}b" . bin2hex( random_bytes( 6 ) ), 'sent [REDACTED]' ),
);
foreach ( $echoes as $scenario => $echo ) {
	list( $html ) = run_scenario( $scenario, array( 'HTTP_auth_user_pass' => $echo[0] ) + $basic );
	$text         = html_entity_decode( $html, ENT_QUOTES, 'UTF-8' );
	$found        = array_filter( array( $echo[0], str_replace( ' ', '', $echo[0] ), substr( $echo[0], -8 ) ), static function ( $form ) use ( $text ) { return false !== strpos( $text, $form ); } );
	check( false !== strpos( report( $html ), $echo[1] ) && ! $found, "$scenario: an HTTP password in an unexpected place is removed", $found ? 'the password is on the page' : substr( report( $html ), 0, 300 ) );
}
list( $html ) = run_scenario( 'method-missing', array( 'HTTP_auth_user_pass' => 'WordPress' ) + $basic );
$report       = report( $html );
check( false !== strpos( $report, 'XML-RPC methods that the WordPress apps use are missing' ) && false === strpos( $report, '[REDACTED]' ), "the validator's own sentences have no gaps that give a password away", substr( $report, 0, 400 ) );

// A fault code can be the same as one of the validator's own codes. This page names an endpoint on the target.
list( $html ) = run_scenario( 'echo-own-code', array( 'site_url' => $EVIL . '/relative-rsd/', 'HTTP_auth_user_pass' => $secret ) + $basic );
check( false !== strpos( report( $html ), 'Error unsafe_url: got [REDACTED]' ) && ! leaks( $html, $secret ), "a site cannot pass its text off as the validator's own", substr( report( $html ), 0, 300 ) );

// Too long to look for in the replies: refused in all three places that take a password.
$long      = str_repeat( 'a', 257 );
$answers   = array();
list( $b, $r ) = submit( array( 'site_url' => $TGT, 'HTTP_auth_user_pass' => $long ) + $basic );
$answers[] = $r['body'];
$answers[] = sign_in( '', 'someone', $long );
list( $b, $r ) = submit( array( 'site_url' => $TGT ) );
$f         = (array) e2e_form_fields( $r['body'], 'credentialInfoform', 'wp-submit' );
$settings  = e2e_ajax_settings( $r['body'] );
$ajax      = array( 'action' => 'ajax_calls', '_ajax_nonce' => $settings['nonce'], 'method_name' => 'wp.getOptions', 'site_url' => $TGT, 'xmlrpc_url' => $f['xmlrpc_url'], 'endpoint_token' => $f['xmlrpc_token'], 'user_login' => 'someone' );
$r         = $b->ajax( $settings['ajax_url'], $ajax + array( 'user_pass' => $long ), $VAL );
$answers[] = $r['body'];
$refused   = array_map( static function ( $html ) { return false !== strpos( $html, 'longer than 256 bytes' ); }, $answers );
check( array( true, true, true ) === $refused, 'a password of more than 256 bytes is refused in step 1, step 2 and the deep test', json_encode( $refused ) );

// ---- 6. The page itself --------------------------------------------------------
// While a check runs, the browser must keep showing the form and its progress
// message: it does so until the first byte of the result arrives.
list( $b, , $f ) = submit( array( 'site_url' => $TGT ) );
scenario( 'slow' );
$ch = curl_init( $VAL );
curl_setopt_array( $ch, array( CURLOPT_POSTFIELDS => http_build_query( $f ), CURLOPT_RETURNTRANSFER => true, CURLOPT_COOKIEFILE => $b->jar, CURLOPT_TIMEOUT => 60 ) );
$body  = (string) curl_exec( $ch );
$first = round( curl_getinfo( $ch, CURLINFO_STARTTRANSFER_TIME ), 1 );
scenario( '' );
check( $first >= 2 && false !== strpos( $body, 'xrv-passed' ), 'nothing is sent until the check is done', "first byte after {$first}s" );

// ---- 7. Cases that need no site ------------------------------------------------
$json = wpcli( 'host', array( 'eval', <<<'PHP'
require_once WP_PLUGIN_DIR . '/xml-rpc-validator/commons.php';
$title = function ( $error ) {
	$found = XML_RPC_Validator_Diagnosis::explain( $error );
	return $found['title'];
};
$o     = array();
foreach ( array( 6, 7, 16, 28, 35, 52, 60, 61 ) as $n ) {
	$o[ $n ] = $title( new WP_Error( 'http_request_failed', "cURL error $n: some text" ) );
}
foreach ( array( 'system.listMethods', 'wp.getUsersBlogs', 'wp.getPostStatusList' ) as $method ) {
	$o[ $method ] = $title( new WP_Error( 403, 'x', array( 'xrv_context' => array( 'kind' => 'fault', 'method' => $method ) ) ) );
}
$fault       = array( 'xrv_context' => array( 'kind' => 'fault', 'method' => 'metaWeblog.newMediaObject' ) );
$o['save']  = $title( new WP_Error( 500, 'Datei xml-rpc-validator-test-123456.jpg konnte nicht geschrieben werden', $fault ) );
$o['crash'] = $title( new WP_Error( 500, 'There has been a critical error on this website.', $fault ) );
$moved      = function ( $location ) {
	return new WP_Error( 301, 'Moved', array( 'xrv_context' => array( 'kind' => 'http', 'status' => 301, 'url' => 'http://example.com/xmlrpc.php', 'location' => $location ) ) );
};
$o['https'] = array_map( array( 'XML_RPC_Validator_Diagnosis', 'is_https_redirect' ), array_map( $moved, array( 'https://Example.com/xmlrpc.php', 'https://www.example.com/xmlrpc.php', 'http://example.com/', '/xmlrpc.php', '' ) ) );
$https      = array( 'XML_RPC_Validator_Diagnosis', 'https_warning' );
$expired    = new WP_Error( 'http_request_failed', 'cURL error 60: expired' );
$o['warn']  = array( '' !== $https( $expired, 'http://example.com/xmlrpc.php' ), $https( $expired, 'https://www.example.com/xmlrpc.php' ), $https( new WP_Error( 'tls_unavailable', 'x' ), 'http://example.com/xmlrpc.php' ) );
// Passwords and texts that would keep a search for the password busy for minutes.
$redact = function ( $password, $text ) use ( $xml_rpc_validator_utils ) {
	$xml_rpc_validator_utils->sensitive_strings = array( $password );
	$clean = $xml_rpc_validator_utils->redact( $text );
	$xml_rpc_validator_utils->sensitive_strings = array();
	return $clean;
};
$start = microtime( true );
$redact( '+ + + + + + + x', str_repeat( str_repeat( '+', 26 ) . 'y', 70000 ) . 'x' );
$redact( '20 abcdefgh', str_repeat( '%20', 600000 ) . 'abcdefgh' );
$redact( str_repeat( 'a', 246 ) . "'<~\u{E9} a", str_repeat( 'a', 2000000 ) );
$o['busy'] = round( microtime( true ) - $start, 1 );
$o['gaps'] = $redact( 'abcd efgh ijkl', 'abcd' . str_repeat( ' ', 60000 ) . "abcd\u{A0}efgh\u{A0}ijkl" );
$o['gaps'] = '    [REDACTED]' === substr( $o['gaps'], -14 );
$o['urls'] = array( $redact( 'blue horse! 42', 'blue%20horse!%2042' ), $redact( 'blue horse* 42', 'blue+horse*+42' ), $redact( 'blue horse~ 42', 'blue+horse~+42' ) );
$o['part'] = 0; // long texts are cut, and no cut may leave a part of the password
for ( $i = 0; $i < 60; $i++ ) {
	$text       = $redact( 'correct horse battery staple 42', str_repeat( '.', $i ) . str_repeat( '<input value="correct horse battery staple 42">', 3000 ) );
	$o['part'] += (int) ( 1 === preg_match( '/value="[^\[\n]/', $text ) || strlen( $text ) < 30000 );
}
$o['line']  = XML_RPC_Validator_Diagnosis::line( "a\r\n1. forged\x00\x1b[31m\u{2028}b" );
$o['cut']   = XML_RPC_Validator_Diagnosis::line( str_repeat( "\u{E9}", 100 ), 101 );
$o['latin'] = XML_RPC_Validator_Diagnosis::line( "Acc\xE8s refus\xE9" );
$found      = XML_RPC_Validator_Diagnosis::explain( new WP_Error( 1000011, 'x', array( 'version' => '9.9/../evil' ) ) );
$o['link']  = $found['link'];
$client     = new Blog_Validator( 'http://127.0.0.1/' );
$o['wpver'] = $client->check_wp_version( new WP_Error( 406, 'Not Acceptable' ) )->get_error_code();
echo wp_json_encode( $o );
PHP
) );
$o    = json_decode( $json, true );
$o    = is_array( $o ) ? $o : array();
$t    = static function ( $key ) use ( $o ) { return isset( $o[ $key ] ) ? $o[ $key ] : ''; };
check( 7 === count( array_unique( array_map( $t, array( 6, 16, 28, 35, 52, 60, 61 ) ) ) ) && '' !== $t( 6 ) && $t( 6 ) === $t( 7 ) && false !== strpos( $t( 60 ), 'certificate' ) && false !== strpos( $t( 28 ), 'in time' ), 'connection errors are told apart', $json );
check( 'The site refused the sign-in' === $t( 'wp.getUsersBlogs' ) && 'The site refuses XML-RPC requests' === $t( 'system.listMethods' ) && 'The site refused this test' === $t( 'wp.getPostStatusList' ), 'a refusal only blames the password when signing in', $json );
check( 'The site could not save the test image' === $t( 'save' ) && 'The site has a server error' === $t( 'crash' ), 'deep test: a file that cannot be saved is not called a crash, in any language', $json );
check( array( true, '', '' ) === $t( 'warn' ), 'the HTTPS warning is left out when the endpoint uses HTTPS or this server has no TLS', $json );
check( is_numeric( $t( 'busy' ) ) && $t( 'busy' ) < 5, 'a hostile password and reply do not make the search for it slow', "{$t( 'busy' )}s" );
check( true === $t( 'gaps' ) && array_fill( 0, 3, '[REDACTED]' ) === $t( 'urls' ), 'a password is found with other spaces and in the usual URL encodings', $json );
check( 0 === $t( 'part' ), 'cutting a long text never leaves a part of the password', $json );
check( array( true, false, false, false, false ) === $t( 'https' ), "only a redirect to the site's own HTTPS address counts as one", $json );
check( 'a 1. forged [31m b' === $t( 'line' ) && array() === $t( 'link' ), 'remote text cannot add lines to the report or change a link', $json );
check( str_repeat( "\u{E9}", 50 ) . '...' === $t( 'cut' ) && 0 === strpos( $t( 'latin' ), 'Acc' ), 'text that is cut or not UTF-8 is kept', $json );
check( 406 === $t( 'wpver' ), 'deep test: a blocked version check shows why it was blocked', $json );

finish( 94 );

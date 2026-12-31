<?php
if ( 'cli' !== PHP_SAPI ) {
	exit; // Test code: never runs on a live site.
}
/**
 * What visitors are told. The target plays sites that block or break XML-RPC or the REST API in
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
function sign_in( $scenario, $login, $password, $other = array() ) {
	global $TGT;
	list( $b, $r ) = submit( array( 'site_url' => $TGT ) );
	$f             = (array) e2e_form_fields( $r['body'], 'credentialInfoform', 'wp-submit' );
	scenario( $scenario );
	$r = $b->post( e2e_form_action( $r['body'], 'credentialInfoform', $r['url'] ), array_merge( $f, array( 'xrv_user_login' => $login, 'xrv_user_pass' => $password ), $other ) );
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
check( false !== strpos( $report, "Site: $TGT\n" ) && false !== strpos( $report, 'XML-RPC: FAILED - Cloudflare is blocking the request' ) && false !== strpos( $report, 'cf-ray: 8f0123456789abcd-AMS' ) && preg_match( '#^1\. POST ' . preg_quote( $TGT, '#' ) . '/xmlrpc\.php -> 403 #m', $report ), 'the report has the site, the result and the requests', $report ? '' : 'no report' );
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
check( array( 'POST /xmlrpc.php', 'GET /', 'GET /wp-json/' ) === $got, 'a passed check asks for the method list, the page and the REST API, once each', implode( ', ', $got ) );
check( '' === part( $html, 'xrv-warning' ) && false !== strpos( report( $html ), 'XML-RPC: PASSED' ) && false !== strpos( $html, 'Check another site' ), 'a passed check has no warning, a report and "Check another site"' );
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
$long      = $TGT . '/' . str_repeat( '%0', 60000 ) . str_repeat( 'd', 60000 ); // WordPress needs a minute to clean this address
$start     = microtime( true );
$answers   = array();
list( , $r ) = submit( array( 'site_url' => $long ) );
$answers[] = $r['body'];
$answers[] = sign_in( '', 'someone', 'x', array( 'site_url' => $long ) );
$r         = $b->ajax( $settings['ajax_url'], array( 'site_url' => $long, 'user_pass' => 'x' ) + $ajax, $VAL );
$answers[] = $r['body'];
$refused   = array_map( static function ( $html ) { return false !== strpos( $html, 'This address is too long' ); }, $answers );
check( array( true, true, true ) === $refused && microtime( true ) - $start < 10, 'a very long address is refused in step 1, step 2 and the deep test', json_encode( $refused ) );

// ---- 6. App sign-in ------------------------------------------------------------
/** The text of the app sign-in result, and its kind: passed, failed or warning. */
function app( $html ) {
	$kinds = array_filter( array( 'passed', 'failed', 'warning' ), static function ( $kind ) use ( $html ) { return '' !== e2e_xpath_text( $html, '//*[@id="xrv_app" and contains(@class,"xrv-' . $kind . '")]', 9 ); } );
	return array( e2e_xpath_text( $html, '//*[@id="xrv_app"]', 6000 ), implode( ' ', $kinds ) );
}
$offers = 'offers the sign-in that the apps use';
$apps   = array(
	// scenario           => kind, title, other words, requests after the XML-RPC check
	''                 => array( 'passed', $offers, $TGT . '/wp-admin/authorize-application.php', 'GET / GET /wp-json/' ),
	'app-html-link'    => array( 'passed', $offers, 'does not sign in', 'GET / GET /wp-json/' ),
	'app-relative'     => array( 'passed', $offers, 'does not sign in', 'GET / GET /wp-json/' ),
	'app-old-link'     => array( 'passed', $offers, 'does not sign in', 'GET / GET /old/wp-json/ GET /wp-json' ),
	'app-private-link' => array( 'passed', $offers, 'does not sign in', 'GET / GET /wp-json' ),
	'app-other-rel'    => array( 'passed', $offers, 'does not sign in', 'GET / GET /wp-json' ),
	'app-no-link'      => array( 'passed', $offers, 'does not sign in', 'GET / GET /wp-json' ),
	'app-bom'          => array( 'passed', $offers, 'does not sign in', 'GET / GET /wp-json/' ),
	'app-large'        => array( 'passed', $offers, 'does not sign in', 'GET / GET /wp-json/ GET /wp-json/?_fields=name,description,url,home,namespaces,authentication' ),
	'app-wpcom'        => array( 'passed', 'sign in with a WordPress.com account', 'choose to continue with WordPress.com', '' ),
	'app-off'          => array( 'failed', 'Application passwords need HTTPS', 'XML-RPC is reachable, so other apps', 'GET / GET /wp-json/' ),
	'app-other-oauth'  => array( 'failed', 'Application passwords need HTTPS', 'Settings → General', '' ),
	'app-script'       => array( 'failed', 'Application passwords need HTTPS', 'Settings → General', '' ),
	'app-odd-types'    => array( 'failed', 'Application passwords need HTTPS', 'Settings → General', '' ),
	'app-private'      => array( 'failed', 'The site is private', 'privacy setting', 'GET / GET /wp-json/' ),
	'app-members'      => array( 'failed', 'refuses visitors who are not signed in (401)', 'Error rest_cannot_access: Only signed-in <b>members</b>.', '' ),
	'app-error'        => array( 'failed', 'The REST API answered with an error', 'Error rest_disabled: The REST API is off.', '' ),
	'app-own-code'     => array( 'failed', 'The REST API answered with an error', 'Error time_budget_exceeded: Our own text.', '' ),
	'app-blocked'      => array( 'failed', 'The site is blocking the REST API (403)', 'allow requests to /wp-json/', '' ),
	'app-cloudflare'   => array( 'failed', 'Cloudflare is blocking the request', 'skips the check for /wp-json/', '' ),
	'app-cf-proxy'     => array( 'failed', 'The site is blocking the REST API (403)', 'Ray ID 8f0123456789abcd-AMS', '' ),
	'app-limited'      => array( 'failed', 'The site is limiting requests', 'limit they set on /wp-json/', '' ),
	'app-crash'        => array( 'failed', 'The site has a server error (500)', 'PHP error log', '' ),
	'app-password'     => array( 'failed', 'The site asks for a server password', 'do not work together with that', '' ),
	'app-page'         => array( 'failed', 'something else instead of the REST API reply', 'caching plugin', '' ),
	'app-not-found'    => array( 'failed', 'The REST API was not found (404)', 'Settings → Permalinks', '' ),
	'app-loop'         => array( 'failed', 'The site redirects too many times', 'last to /wp-json/', '' ),
	'app-text'         => array( 'failed', 'Extra text comes before the REST API reply', 'Text before the reply: Warning: something in plugin.php', '' ),
	'app-hidden'       => array( 'failed', 'The REST API was not found', 'turns off or hides the REST API', 'GET / GET /wp-json' ),
	'app-no-link-403'  => array( 'failed', 'The site is blocking the REST API (403)', 'allow requests to /wp-json/', 'GET / GET /wp-json' ),
	'app-brackets'     => array( 'warning', 'The reply is too large to check', 'does not mean that something is wrong', '' ),
	'app-incomplete'   => array( 'failed', 'The REST API reply is not complete', 'Here that is: description, home, namespaces, routes.', 'GET / GET /wp-json/' ),
	'app-text-after'   => array( 'failed', 'Extra text comes after the REST API reply', 'Text after the reply: <!-- Cached by some plugin -->', '' ),
	'app-captcha'      => array( 'failed', 'A bot check is blocking the request', 'leave /wp-json/ out of the bot check', 'GET / GET /wp-json' ),
	'app-home-403'     => array( 'failed', 'The site is blocking this validator (403)', 'security plugin', 'GET / GET /wp-json' ),
	'app-plain-page'   => array( 'failed', 'The REST API was not found', 'usual address, ' . $TGT . '/wp-json.', 'GET / GET /wp-json' ),
);
foreach ( $apps as $scenario => $expected ) {
	list( $html, $got )  = run_scenario( $scenario );
	list( $text, $kind ) = app( $html );
	$sent                = implode( ' ', array_slice( $got, 1 ) );
	$name                = '' === $scenario ? 'a working site' : $scenario;
	$ok                  = $expected[0] === $kind && false !== strpos( $text, $expected[1] ) && false !== strpos( $text, $expected[2] ) && ( '' === $expected[3] || $expected[3] === $sent ) && 'POST /xmlrpc.php' === $got[0] && false !== strpos( $html, 'XML-RPC is reachable and answers correctly' ) && e2e_has_id( $html, 'credentialInfoform' );
	check( $ok, "app sign-in, $name: $expected[1]", $ok ? '' : "$kind | $sent | " . substr( $text, 0, 300 ) );
	$pages[ $scenario ] = $html;
}
$report = report( $pages['app-members'] );
check( preg_match( '/^XML-RPC: PASSED.*^App sign-in: FAILED - The REST API refuses visitors.*^What to do:$.*^- Look in your security plugin.*^Technical details:$.*^3\. GET \S+\/wp-json\/ -> 401 /ms', $report ), 'the report has the app sign-in result, its reason and its requests', substr( $report, 0, 600 ) );
$report = report( $pages[''] );
check( false !== strpos( $report, 'App sign-in: PASSED - The site offers application passwords' ) && false !== strpos( $report, "REST API address: $TGT/wp-json/" ), 'the report of a working site has the address of the REST API', substr( $report, 0, 600 ) );
check( false === strpos( report( $pages['app-other-rel'] ), '10.0.0.1' ) && false !== strpos( report( $pages['app-private-link'] ), 'http://10.0.0.1/' ), 'only the link with the exact name is followed' );
list( $html ) = run_scenario( 'app-no-link', array( 'site_url' => $TGT . '/hello-world/' ) );
check( false !== strpos( app( $html )[0], $TGT . '/hello-world/wp-json.' ) && false !== strpos( app( $html )[0], 'enter the address of the site itself' ) && false === strpos( app( $pages['app-hidden'] )[0], 'enter the address of the site itself' ), 'the address of a post: the page says where it looked, and to enter the address of the site', substr( app( $html )[0], 0, 300 ) );
list( , $r ) = submit( array( 'site_url' => 'http://127.0.0.1' ) );
check( false !== strpos( report( $r['body'] ), 'GET https://127.0.0.1 ' ), 'http:// entered: https:// is tried for app sign-in', substr( report( $r['body'] ), 0, 900 ) );
list( $html ) = run_scenario( 'app-markup' );
check( false === strpos( $html, '<img src=x' ) && false !== strpos( app( $html )[0], '<img src=x onerror=alert(1)>' ), 'markup in the sign-in address is shown as text' );

// Both checks can fail, and each says so.
list( $html ) = run_scenario( 'blocked' );
check( '' !== part( $html, 'xrv-failed' ) && 'passed' === app( $html )[1] && false !== strpos( app( $html )[0], 'Correct the XML-RPC problem as well' ), 'XML-RPC blocked: app sign-in is still checked', substr( app( $html )[0], 0, 200 ) );
list( $html ) = run_scenario( 'maintenance' );
check( 'failed' === app( $html )[1] && false !== strpos( app( $html )[0], 'The site has a server error (503)' ), 'maintenance: app sign-in fails for its own reason', substr( app( $html )[0], 0, 200 ) );
list( $html ) = run_scenario( 'imunify-all' );
check( 'failed' === app( $html )[1] && 2 === substr_count( $html, 'A bot check is blocking the request</strong>' ), 'a bot check on every address is named in both results', substr( app( $html )[0], 0, 200 ) );
list( $html, $got ) = run_scenario( 'not-wordpress' );
check( 'failed' === app( $html )[1] && false !== strpos( app( $html )[0], 'does not look like a WordPress site' ), 'not a WordPress site: app sign-in says so', substr( app( $html )[0], 0, 200 ) );
check( 1 === count( array_keys( $got, 'GET /', true ) ), 'the page is downloaded once for both checks', implode( ', ', $got ) );
list( , $r ) = submit( array( 'site_url' => $RAW . '/hangup/' ) );
check( 'warning' === app( $r['body'] )[1] && false !== strpos( app( $r['body'] )[0], 'for the same reason' ) && false !== strpos( report( $r['body'] ), 'App sign-in: NOT CHECKED' ), 'a site that cannot be reached: the reason is given once', substr( app( $r['body'] )[0], 0, 200 ) );
list( $html ) = run_scenario( '', array( 'site_url' => $TGT . '/xmlrpc.php' ) );
check( 'passed' === app( $html )[1], 'the address of xmlrpc.php works for app sign-in too', substr( app( $html )[0], 0, 200 ) );
list( $html ) = run_scenario( '', $basic );
check( 'passed' === app( $html )[1] && false !== strpos( app( $html )[0], 'You entered an HTTP username' ), 'an HTTP username: the page says that it does not go together with application passwords', substr( app( $html )[0], 0, 300 ) );
list( , $r ) = submit( array( 'site_url' => $EVIL . '/long-rsd/' ) );
check( false !== strpos( report( $r['body'] ), 'The RSD document is too long' ), 'an RSD document that no WordPress site sends is not parsed', substr( report( $r['body'] ), 0, 300 ) );
list( , $r ) = submit( array( 'site_url' => $RAW . '/sso/' ) );
check( false !== strpos( part( $r['body'], 'xrv-failed' ), 'The site redirects the XML-RPC address' ) && false !== strpos( app( $r['body'] )[0], 'The site redirects to a very long address' ) && false === strpos( $r['body'], 'Settings → General' ), 'a redirect to a long sign-in address is not called a wrong setting', substr( app( $r['body'] )[0], 0, 300 ) );
list( $b, $r ) = submit( array( 'site_url' => $RAW . '/blogs/xmlrpc.php' ) );
$f = (array) e2e_form_fields( $r['body'], 'credentialInfoform', 'wp-submit' );
$r = $b->post( e2e_form_action( $r['body'], 'credentialInfoform', $r['url'] ), array_merge( $f, array( 'xrv_user_login' => 'x', 'xrv_user_pass' => 'made-up' ) ) );
$r['body'] = (string) strstr( (string) strstr( $r['body'], '<form name="xml_rpc_single_site_form"' ), '</form>', true ); // without the log
check( 1000 === substr_count( $r['body'], 'name="single_site_xmlrpc_url"' ) && false !== strpos( $r['body'], 'Only the first 1000 blogs are listed' ) && false === strpos( $r['body'], 'longlong' ) && false !== strpos( $r['body'], ' ' . str_repeat( 'é', 200 ) . ' - http' ), 'an account with very many blogs: the list has an end and says so', strlen( $r['body'] ) . ' bytes, ' . substr_count( $r['body'], 'name="single_site_xmlrpc_url"' ) . ' blogs' );
list( $html ) = run_scenario( 'app-wp-password', $basic );
check( 'warning' === app( $html )[1] && false !== strpos( app( $html )[0], 'WordPress refused the HTTP username or password' ) && false !== strpos( report( $html ), 'App sign-in: NOT FINISHED' ), 'an HTTP username that WordPress refuses is not blamed on a plugin', substr( app( $html )[0], 0, 300 ) );
list( $html ) = run_scenario( 'app-wp-password' );
check( 'passed' === app( $html )[1], 'the same site without an HTTP username passes', substr( app( $html )[0], 0, 300 ) );
$plain = $secret;
foreach ( array( 'app-echo' => 'Error no [REDACTED]: Got [REDACTED] and [REDACTED]', 'app-echo-text' => '[REDACTED]', 'app-echo-json' => '{"pass":"[REDACTED]","slashed":"[REDACTED]","auth":"Basic [REDACTED]' ) as $scenario => $words ) {
	$secret       = 'app-echo-json' === $scenario ? bin2hex( random_bytes( 4 ) ) . "/\"é'<&\\>?~" . bin2hex( random_bytes( 4 ) ) : $plain;
	list( $html ) = run_scenario( $scenario, array( 'HTTP_auth_user_pass' => $secret ) + $basic );
	$html = preg_replace( '#<form name="credentialInfoform".*?</form>#s', '', $html ); // step 2 needs the password
	check( false !== strpos( app( $html )[0], $words ) && ! leaks( html_entity_decode( $html, ENT_QUOTES, 'UTF-8' ), $secret ) && ! leaks( $html, rtrim( base64_encode( "someone:$secret" ), '=' ) ), "$scenario: an HTTP password in the reply of the REST API is removed", substr( app( $html )[0], 0, 400 ) );
}

// ---- 7. The page itself --------------------------------------------------------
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

// ---- 8. Cases that need no site ------------------------------------------------
$json = wpcli( 'host', array( 'eval', <<<'PHP'
set_time_limit( 60 ); // some of these would never end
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
$redact = function ( $password, $text ) {
	$utils                    = new xml_rpc_validator_utils(); // each has its own time limit
	$utils->sensitive_strings = array( $password );
	return $utils->redact( $text );
};
$start = microtime( true );
$redact( '+ + + + + + + x', str_repeat( str_repeat( '+', 26 ) . 'y', 70000 ) . 'x' );
$redact( '20 abcdefgh', str_repeat( '%20', 600000 ) . 'abcdefgh' );
$redact( str_repeat( 'a', 246 ) . "'<~\u{E9} a", str_repeat( 'a', 2000000 ) );
$o['busy'] = round( microtime( true ) - $start, 1 );
$slow = new xml_rpc_validator_utils(); // a password and replies made to match for as long as possible
$slow->add_sensitive( str_repeat( 'a', 240 ) . " \"'<!~*a" );
$start = microtime( true );
for ( $i = 0; $i < 60; $i++ ) {
	$left = $slow->redact( str_repeat( 'a', 100000 ) );
}
$o['redact_total'] = array( $left, microtime( true ) - $start < 5 );
$o['gaps'] = $redact( 'abcd efgh ijkl', 'abcd' . str_repeat( ' ', 60000 ) . "abcd\u{A0}efgh\u{A0}ijkl" );
$o['gaps'] = '    [REDACTED]' === substr( $o['gaps'], -14 );
$o['urls'] = array( $redact( 'blue horse! 42', 'blue%20horse!%2042' ), $redact( 'blue horse* 42', 'blue+horse*+42' ), $redact( 'blue horse~ 42', 'blue+horse~+42' ) );
$o['part'] = 0; // long texts are cut, and no cut may leave a part of the password
for ( $i = 0; $i < 60; $i++ ) {
	$text       = $redact( 'correct horse battery staple 42', str_repeat( '.', $i ) . str_repeat( '<input value="correct horse battery staple 42">', 3000 ) );
	$o['part'] += (int) ( 1 === preg_match( '/value="[^\[\n]/', $text ) || strlen( $text ) < 30000 );
}
foreach ( array( 'Secret/"With" \'all\' <of> & \\ it', "T\u{EB}st-p\u{E4}ss/2026" ) as $password ) {
	foreach ( array( $password, addslashes( $password ) ) as $text ) {
		foreach ( array( 0, JSON_UNESCAPED_SLASHES, JSON_UNESCAPED_UNICODE, JSON_HEX_TAG | JSON_UNESCAPED_SLASHES, JSON_HEX_TAG | JSON_HEX_AMP, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT ) as $flags ) {
			$json        = json_encode( $text, $flags );
			$o['json'][] = $redact( $password, $json ) . $redact( $password, str_replace( array( '\u00eb', '\u00e4' ), array( '\u00EB', '\u00E4' ), $json ) ) . $redact( $password, htmlspecialchars( $json, ENT_QUOTES ) );
		}
	}
	$o['json'][] = '"' . $redact( $password, addslashes( $password ) ) . '""' . $redact( $password, trim( var_export( $password, true ), "'" ) ) . '"&quot;[REDACTED]&quot;';
}
$o['json']  = array_unique( $o['json'] );
foreach ( array( "Marie's-\"Shop\"-2026", 'back\\slash & more <x>', 'abcd EFGH ijkl MNOP qrst UVWX' ) as $password ) {
	$slashed = addslashes( $password ); // WordPress keeps what it receives like this, and plugins print that
	$printed = array( esc_html( $slashed ), esc_html( var_export( $password, true ) ), var_export( $slashed, true ), http_build_query( array( $slashed ) ), rawurlencode( $slashed ) );
	foreach ( array( '&#39;', '&#x27;', '&apos;' ) as $quote ) {
		$printed[] = str_replace( '&#039;', $quote, esc_html( $password ) );
	}
	foreach ( $printed as $text ) {
		$o['printed'][] = str_replace( array( "'", '&#039;', '0=' ), '', $redact( $password, $text ) );
	}
}
$o['printed'] = array_unique( $o['printed'] );
$crash = function ( $password ) {
	return ( new Exception( 'x' ) )->getTraceAsString();
};
ini_set( 'zend.exception_ignore_args', '0' ); // PHP's own defaults. Its php.ini for live sites shows nothing of the values.
ini_set( 'zend.exception_string_param_max_len', '15' );
foreach ( array( 'abcd EFGH ijkl MNOP', 'Kx7mPq2RtVw9Lz4N', "T\u{EB}st'\\p\u{E4}ss/2026-x" ) as $password ) {
	foreach ( array( $password, addslashes( $password ) ) as $text ) {
		$trace        = $crash( $text );
		$o['trace'][] = preg_match( "/'\[REDACTED\]'/", $redact( $password, $trace ) ) && strpos( $redact( $password, esc_html( $trace ) ), '&#039;[REDACTED]&#039;' );
	}
}
$o['trace'] = array_unique( $o['trace'] );
$o['line']  = XML_RPC_Validator_Diagnosis::line( "a\r\n1. forged\x00\x1b[31m\u{2028}b" );
$o['cut']   = XML_RPC_Validator_Diagnosis::line( str_repeat( "\u{E9}", 100 ), 101 );
$o['latin'] = XML_RPC_Validator_Diagnosis::line( "Acc\xE8s refus\xE9" );
$found      = XML_RPC_Validator_Diagnosis::explain( new WP_Error( 1000011, 'x', array( 'version' => '9.9/../evil' ) ) );
$o['link']  = $found['link'];
$client     = new Blog_Validator( 'http://127.0.0.1/' );
$o['wpver'] = $client->check_wp_version( new WP_Error( 406, 'Not Acceptable' ) )->get_error_code();
// App sign-in on sites that the rig cannot play, because they need HTTPS. Address => status, body.
class E2E_Client extends Blog_Validator {
	public $replies = array();
	public $asked   = array();
	public $headers = array();
	public $sent    = false;
	function fetch( $url, $args = array() ) {
		$this->asked[] = $url;
		$reply         = isset( $this->replies[ $url ] ) ? $this->replies[ $url ] : array( 404, '' );
		return is_wp_error( $reply ) ? $reply : array( 'headers' => isset( $this->headers[ $url ] ) ? $this->headers[ $url ] : array(), 'body' => $reply[1], 'response' => array( 'code' => $reply[0], 'message' => '' ), 'cookies' => array(), 'xrv_url' => $url, 'xrv_sent' => $this->sent );
	}
}
$site = function ( $url, $api, $page = '<link href="/wp-content/x.css">' ) {
	$client          = new E2E_Client( $url );
	$client->replies = array( $url . '/' => array( 200, $page ), $url . '/wp-json' => is_array( $api ) && ! isset( $api[0] ) ? array( 200, wp_json_encode( $api ) ) : $api );
	$client->site_URL = $url . '/';
	return $client;
};
$api  = function ( $url, $plugins = array(), $on = false ) {
	return array( 'name' => '', 'description' => '', 'url' => $url, 'home' => $url, 'routes' => array( '/' => array() ), 'namespaces' => array_merge( array( 'wp/v2' ), $plugins ), 'authentication' => $on ? array( 'application-passwords' => array( 'endpoints' => array( 'authorization' => $url . '/wp-admin/authorize-application.php' ) ) ) : array() );
};
$S    = 'https://example.com';
$H    = 'http://example.com';
$down = new WP_Error( 'http_request_failed', 'cURL error 7: refused' );
$says = function ( $found ) {
	if ( ! is_wp_error( $found ) ) {
		return $found['authorize'];
	}
	$text = XML_RPC_Validator_Diagnosis::explain( $found, 'app' );
	return $text['title'] . ' | ' . implode( ' ', $text['steps'] );
};
$check    = array( 'XML_RPC_Validator_App_Sign_In', 'check' );
$o['app'] = array(
	'off'       => $says( $check( $site( $S, $api( $S ) ) ) ),
	'wordfence' => $says( $check( $site( $S, $api( $S, array( 'wordfence/v1' ) ) ) ) ),
	'both'      => $says( $check( $site( $S, $api( $S, array( 'fluent-auth', 'wordfence/v1' ) ) ) ) ),
	'proxy'     => $says( $check( $site( $S, $api( $H, array( 'wordfence/v1' ) ) ) ) ),
	'https'     => $says( $check( $site( $H, $api( $H ) ), $site( $S, $api( $S, array(), true ) ) ) ),
	'https_off' => $says( $check( $site( $H, $api( $H ) ), $site( $S, $api( $S ) ) ) ),
	'https_404' => $says( $check( $site( $H, $api( $H ) ), $site( $S, array(), '' ) ) ),
);
$secure          = $site( $S, $api( $S, array(), true ) );
$check( $site( $H, $api( $H, array(), true ) ), $secure );
$o['app']['not_asked'] = $secure->asked;
$dead                  = $site( $S, array() );
$dead->replies         = array( $S . '/' => array( 200, '<link rel="https://api.w.org/" href="' . $S . '/api/">' ), $S . '/api/' => $down );
$check( $dead );
$o['app']['dead'] = $dead->asked;
$dead->asked      = array();
$dead->replies[ $S . '/' ] = $down;
$dead             = $site( $S, array() );
$dead->replies    = array( $S . '/' => $down );
$o['app']['down'] = array( $says( $check( $dead ) ), $dead->asked );
$dead             = $site( $S, $api( $S, array(), true ) );
$dead->replies[ $S . '/' ] = $down;
$o['app']['home'] = $says( $check( $dead, null, true ) );
// What stops at one page, and what stops at the whole site.
foreach ( array( '28: Operation timed out', '23: x', '52: x', '56: x', '61: x', '28: Connection timed out', '6: x', '7: x', '60: x' ) as $n ) {
	$broken                      = $site( $S, $api( $S, array(), true ) );
	$broken->replies[ $S . '/' ] = new WP_Error( 'http_request_failed', "cURL error $n" );
	$found                       = $check( $broken );
	$o['app']['broken'][]        = array( ! is_wp_error( $found ), count( $broken->asked ) );
}
$broken                      = $site( $S, $api( $S, array(), true ) );
$broken->replies[ $S . '/' ] = new WP_Error( 'insecure_redirect', 'x' );
$o['app']['broken'][]        = array( ! is_wp_error( $check( $broken ) ), 2 );
$broken                      = $site( $S, $down );
$found                       = $check( $broken );
$o['same'][]                 = XML_RPC_Validator_Diagnosis::is_same_failure( $down, $found );
$broken                      = $site( $S, $down );
$broken->replies[ $S . '/' ] = $down;
$found                       = $check( $broken );
$o['same'][]                 = XML_RPC_Validator_Diagnosis::is_same_failure( $down, $found );
// Replies that need a closer look. JSON => what is said.
$index = $api( $S, array(), true );
$some  = function ( $without ) use ( $index ) {
	return wp_json_encode( array_diff_key( $index, array_flip( $without ) ) );
};
foreach ( array(
	$some( array() ) . ' Fatal error: Uncaught Error in plugin.php: #0 {main} thrown',
	$some( array() ) . '<script>if(a){b("}")}</script>',
	"\n\n" . $some( array() ) . '<!-- Cached -->',
	"\n\n" . $some( array() ) . "\n",
	str_replace( '"name":""', '"name":"a \\"} b"', $some( array() ) ) . 'x',
	$some( array( 'namespaces', 'routes' ) ),
	$some( array( 'authentication' ) ),
	'{"name":"Our shop","url":"x"}',
	$some( array() ) . '{',
	"\xEF\xBB\xBF\xEF\xBB\xBF" . $some( array() ),
	"\r\n\xEF\xBB\xBF" . $some( array() ),
	$some( array() ) . "\xC2\xA0",
	'[28-Dec-2026] PHP Notice: x' . $some( array() ),
	'{"code":"rest_no","message":"x"}<!-- x -->',
	'{ "name" : ' . substr( $some( array() ), 8 ),
	'<script>var my_plugin = {"ajax_url":"/x"};</script>' . $some( array() ),
	'{"debug":true}{"code":"x","message":"y"}' . $some( array() ) . '<!-- {"x":1} -->',
	'<script>var a = {"x": 1, y: \'"\'}, b = {"z": [</script>' . $some( array() ),
	'Warning: Mailer reply: {"success":false,"error":{"code":401,"type"... in mailer.php' . str_replace( '"description":""', '"description":"' . str_repeat( 'd', 190000 ) . '"', $some( array() ) ),
	'Warning: x' . json_encode( json_decode( $some( array() ) ), JSON_PRETTY_PRINT ),
	'<html><script>window.Laravel = {"csrfToken":"x"}; const Ziggy = {"url":"x","routes":{"login":{"uri":"login"}}};</script></html>',
	'<html><script>const Ziggy = {"url":"x","routes":{"login":{"uri":"login"}}};</script></html>',
	'{"code":"rest_no","message":"x","data":{"name":"y"}}',
	'Warning: y' . str_replace( '"namespaces":["wp/v2"]', '"namespaces":{"1":"wp/v2"}', wp_json_encode( json_decode( $some( array() ), true ), JSON_UNESCAPED_SLASHES ) ),
	'Warning: z' . $some( array( 'namespaces' ) ),
) as $body ) {
	$found                = $check( $site( $S, array( 200, $body ) ) );
	$o['app']['bodies'][] = $says( $found ) . ( is_wp_error( $found ) ? ' | ' . implode( ' ', XML_RPC_Validator_Diagnosis::technical( $found ) ) : '' );
}
$client                                = $site( $S, array( 200, '[]' ) );
$client->headers[ $S . '/wp-json' ]    = array( 'link' => '<' . $S . '/wp-json/>; rel="https://api.w.org/"' );
$o['app']['bodies'][]                  = $says( $check( $client ) );
// Not many bytes, but more names than a site has. Only the needed part is asked for.
$client = $site( $S, array( 200, '{"namespaces":[],"x":"' . str_repeat( ':', 15000 ) . '"}' ) );
$client->replies[ $S . '/wp-json?_fields=name,description,url,home,namespaces,authentication' ] = $client->replies[ $S . '/wp-json' ];
$o['app']['names'] = array( $says( $check( $client ) ), count( $client->asked ) );
// The page names a damaged reply, but the usual address works.
$client                            = $site( $S, $api( $S, array(), true ), '<link rel="https://api.w.org/" href="/api/">' );
$client->replies[ $S . '/api/' ]   = array( 200, 'x' . $some( array() ) );
$o['app']['second']                = $says( $check( $client ) );
// The page shows no sign of WordPress, and XML-RPC did not work either.
$members = array( 401, '{"code":"rest_login_required","message":"x"}' );
$warning = array( 200, 'Warning: x ' . wp_json_encode( $api( $S, array(), true ) ) );
foreach ( array( array( 404, '' ), array( 403, '' ), $warning, new WP_Error( 'http_request_failed', 'cURL error 28: Operation timed out' ), array( 500, '' ) ) as $reply ) {
	$o['app']['bare'][] = $says( $check( $site( $S, $reply, 'A shop.' ) ) );
}
$shut                      = $site( $S, array( 403, '' ) );
$shut->replies[ $S . '/' ] = array( 403, '' );
$o['app']['bare'][]        = $says( $check( $shut ) );
// The page names an address on another server that does not answer, and the usual one is not there.
$moved                                      = $site( $S, array( 404, '' ), '<link rel="https://api.w.org/" href="https://old.example.com/api/">' );
$moved->replies['https://old.example.com/api/'] = $down;
$o['app']['moved']                          = array( $says( $check( $moved ) ), $moved->asked );
// http:// and https:// both fail: the one that got further counts.
foreach ( array( $members, $warning, array( 404, '' ) ) as $reply ) {
	$dead                = $site( $H, array() );
	$dead->replies       = array( $H . '/' => $down );
	$o['app']['later'][] = $says( $check( $dead, $site( $S, $reply ) ) );
	$o['app']['later'][] = $says( $check( $site( $H, array( 404, '' ), 'A shop.' ), $site( $S, $reply ) ) );
}
// An HTTP username that WordPress refuses: over http:// it does not look at it.
foreach ( array( true, false ) as $sent ) {
	$secure              = $site( $S, array( 401, '{"code":"invalid_username","message":"x"}' ) );
	$secure->sent        = $sent;
	$o['app']['later'][] = $says( $check( $site( $H, $api( $H ) ), $secure ) );
	$o['app']['later'][] = $says( $check( $secure ) );
}
// Pages that are not there or never end.
foreach ( array( array( 404, false, '' ), array( 302, false, '/' ), array( 302, true, '/' ), array( 404, true, '' ), array( 302, false, '' ), array( 302, false, '/' . str_repeat( 'x', 2100 ) ) ) as $page ) {
	$client                      = $site( $S, array( 404, '' ) );
	$client->headers[ $S . '/' ] = array( 'location' => $page[2] );
	$client->replies[ $S . '/' ] = array( $page[0], '' );
	$o['app']['pages'][]         = $says( $check( $client, null, $page[1] ) );
}
$o['app']['address'] = array_map( array( 'XML_RPC_Validator_App_Sign_In', 'https_address' ), array( 'http://example.com', 'HTTP://example.com/blog?x=http://a:1', 'http://example.com:80/', 'https://example.com', 'http://user:x@example.com/' ) );
// The link to the REST API in pages of all kinds.
$l = '<link rel="https://api.w.org/" href="/x/">';
foreach ( array(
	"<title>a</title>$l",
	"<LINK HREF='/x/' REL='https://api.w.org/' />",
	'<link rel=https://api.w.org/ href=/x/>',
	'<link rel="https://api.w.org/" href="/&#120;/">',
	'<link title="a > b" rel="next" href="/n">' . $l,
	"<link title=Don't href=/n>$l<p title='>",
	'<link rel="icon" href="data:image/png;base64,' . str_repeat( 'A', 90000 ) . '">' . $l,
	'<script>var a = "<link>";</script><style>a{}</style><!-- <link> -->' . $l,
	str_repeat( '<p class="a">text</p>', 60000 ) . $l,
	'<link rel="https://api.w.org/" href="a../b">',
	"<!-- $l -->",
	"<script>var a = '$l';</script>",
	'<link rel="https://api.w.org/evil" href="/x/">',
) as $html ) {
	$client = $site( $S, array(), $html );
	$check( $client );
	$o['app']['links'][] = $client->asked[1];
}
// Sites that try to keep the validator busy: 2 MB each.
$many  = function ( $start ) {
	$text = $start;
	for ( $i = 0; strlen( $text ) < 2000000; $i++ ) {
		$text .= ' a' . $i . '=""';
	}
	return $text . '>';
};
$names = '{"namespaces":0';
for ( $i = 1; strlen( $names ) < 2000000; $i++ ) {
	$names .= ',"' . ( $i * 131072 ) . '":0';
}
$start = microtime( true );
foreach ( array( $many( '<p' ), $many( '<link' ), str_repeat( '<link ', 330000 ), str_repeat( '<script src=wp-content></script>', 30000 ) . str_repeat( '<link href=wp-content>', 45000 ) ) as $html ) {
	$check( $site( $S, array( 200, $names . '}' ), $html ) );
}
$o['tags'] = strlen( xml_rpc_validator_page_tags( str_repeat( '<link href="/x">', 100000 ) ) );
$structs   = function ( $sizes ) {
	$xml = '';
	foreach ( $sizes as $size ) {
		$xml .= '<value><struct>';
		for ( $i = 1; $i <= $size; $i++ ) {
			$xml .= '<member><name>' . ( $i * 131072 ) . '</name><value>1</value></member>';
		}
		$xml .= '</struct></value>';
	}
	$message = new XML_RPC_Validator_Message( '<methodResponse><params><param><value><array><data>' . $xml . '</data></array></value></param></params></methodResponse>' );
	try {
		return $message->parse() ? array_map( 'count', $message->params[0] ) : false;
	} catch ( Exception $e ) {
		return false;
	}
};
$o['structs'] = array( $structs( array( 5000, 1, 2000 ) ), $structs( array( 1, 5001 ) ), $structs( array( 9000 ) ) );
foreach ( array( 'a../b', 'x//../y', 'a//b/../../x', '../../../x', '/a/./b/../c', 'b/..', '.', 'x?a=../b#c', '?a=1', '#c', '//cdn.example.com/x', 'http://example.org/a', 'mailto:x', '', str_repeat( 'a../', 100000 ) ) as $to ) {
	$o['urls_made'][] = substr( xml_rpc_validator_make_absolute_url( $to, 'https://example.com:8080/blog/post?x=1' ), 0, 60 );
}
$o['long_url'] = xml_rpc_validator_resolve_url( $S . '/' . str_repeat( 'a/./', 100000 ) )->get_error_message();
$o['plain']    = array();
foreach ( array( str_repeat( ' a="1"', 20 ) . '>', str_repeat( " a='>'", 21 ) . '>', '>' . str_repeat( ' a="1"', 21 ), substr( $many( '' ), 0, -1 ) . '>' ) as $rest ) {
	$o['plain'][] = xml_rpc_validator_xml_is_plain( '<?xml version="1.0"?><a><b' . $rest . '</b></a>', false );
}
$o['busy_site'] = round( microtime( true ) - $start, 1 );
$o['base']        = array();
foreach ( array( '/blog/', '/blog/wp-admin/post.php?x=1', '/blog/wp-login.php', '/blog/xmlrpc.php?rsd', '/?p=1#a', '' ) as $path ) {
	$client      = new Blog_Validator( $S . $path );
	$o['base'][] = $client->base_url();
}
$start = microtime( true );
foreach ( array( str_repeat( '<', 60000 ), str_repeat( '<a>; rel ', 9000 ), '<a>;' . str_repeat( ' ', 60000 ), '<a>' . str_repeat( ';rel="', 12000 ) ) as $header ) {
	$busy                      = $site( $S, array() );
	$busy->replies[ $S . '/' ] = $down;
	$link                      = new ReflectionMethod( 'XML_RPC_Validator_App_Sign_In', 'link_in_header' );
	if ( PHP_VERSION_ID < 80100 ) {
		$link->setAccessible( true );
	}
	$link->invoke( null, array( 'headers' => array( 'link' => $header ), 'xrv_url' => $S . '/' ) );
}
$o['link_time'] = round( microtime( true ) - $start, 1 );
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

$app = $t( 'app' ) + array_fill_keys( array( 'off', 'wordfence', 'both', 'proxy', 'https', 'https_off', 'https_404', 'home' ), '' ) + array_fill_keys( array( 'not_asked', 'dead', 'down' ), null );
check( 0 === strpos( $app['off'], 'Application passwords are turned off |' ) && false !== strpos( $app['off'], 'older than 5.6' ), 'app sign-in over HTTPS, turned off: no plugin is blamed', $app['off'] );
check( 0 === strpos( $app['wordfence'], 'Application passwords are turned off, probably by Wordfence |' ) && false !== strpos( $app['wordfence'], 'Wordfence → All Options' ), 'app sign-in: Wordfence is named', $app['wordfence'] );
check( 0 === strpos( $app['both'], 'Application passwords are turned off, probably by Wordfence, FluentAuth |' ) && false !== strpos( $app['both'], 'settings of FluentAuth' ), 'app sign-in: two plugins are both named', $app['both'] );
check( 0 === strpos( $app['proxy'], 'Application passwords need HTTPS |' ) && false !== strpos( $app['proxy'], 'Wordfence → All Options' ), 'app sign-in: WordPress does not know that the site uses HTTPS', $app['proxy'] );
check( 'https://example.com/wp-admin/authorize-application.php' === $app['https'] && array() === $app['not_asked'], 'http:// entered: https:// is tried when http:// is not enough, and only then', $app['https'] );
check( 0 === strpos( $app['https_off'], 'Application passwords are turned off |' ) && 0 === strpos( $app['https_404'], 'Application passwords need HTTPS |' ), 'http:// entered: the reason comes from the address that got further', $app['https_off'] . $app['https_404'] );
check( array( 'https://example.com/', 'https://example.com/api/' ) === $app['dead'], 'a server that does not answer is not asked again at another address', json_encode( $app['dead'] ) );
check( is_array( $app['down'] ) && 0 === strpos( $app['down'][0], 'The site could not be reached |' ) && array( 'https://example.com/' ) === $app['down'][1] && 0 === strpos( $app['home'], 'https://' ), 'only a site that is known to work is asked after the page failed', json_encode( $app['down'] ) . $app['home'] );
$app  += array_fill_keys( array( 'broken', 'bare', 'moved', 'later', 'address', 'links', 'pages', 'bodies' ), array() ) + array( 'second' => '', 'names' => array( '', 0 ) );
$title = static function ( $text ) { return strstr( $text . ' |', ' |', true ); };
check( array_merge( array_fill( 0, 5, array( true, 2 ) ), array_fill( 0, 4, array( false, 1 ) ), array( array( true, 2 ) ) ) === $app['broken'], 'a page that cannot be read does not end the check, a site that cannot be reached does', json_encode( $app['broken'] ) );
check( array( 'This does not look like a WordPress site', 'The site is blocking the REST API (403)', 'Extra text comes before the REST API reply', 'The site did not answer in time', 'The site has a server error (500)', 'The site is blocking this validator (403)' ) === array_map( $title, $app['bare'] ) && false !== strpos( $app['bare'][1], 'shows no sign of WordPress' ), 'a page without a sign of WordPress: what the REST API said comes first', json_encode( $app['bare'] ) );
$later = array_map( $title, $app['later'] );
check( array( 'WordPress refused the HTTP username or password', 'WordPress refused the HTTP username or password', 'Application passwords need HTTPS', 'The REST API refuses visitors who are not signed in (401)' ) === array_slice( $later, 6 ), 'an HTTP username that WordPress refuses is named, also when http:// was entered', json_encode( $later ) );
check( array( 'The page was not found (404)', 'The site redirects too many times', 'The site redirects too many times', 'The REST API was not found', 'The site’s redirect leads nowhere (302)', 'The site redirects to a very long address' ) === array_map( $title, $app['pages'] ), 'a page that is not there or never ends is named', json_encode( $app['pages'] ) );
check( array( false, true ) === $t( 'same' ), '"for the same reason" is only said when the page itself could not be reached', json_encode( $t( 'same' ) ) );
$b = $app['bodies'] + array_fill( 0, 26, '' );
check( 0 === strpos( $b[0], 'Extra text comes after' ) && false !== strpos( $b[0], 'Text after the reply: Fatal error: Uncaught Error in plugin.php' ) && 0 === strpos( $b[1], 'Extra text comes after' ) && 0 === strpos( $b[4], 'Extra text comes after' ) && 0 === strpos( $b[8], 'Extra text comes after' ), 'text after the reply is found, also with braces in it', json_encode( array( $b[0], $b[1], $b[4], $b[8] ) ) );
check( 0 === strpos( $b[2], 'Extra text comes after' ) && false !== strpos( $b[2], 'Text after the reply: <!-- Cached -->' ) && 0 === strpos( $b[3], 'https://' ), 'blank lines before the reply are not a problem', $b[2] . $b[3] );
check( array( 'The REST API reply is not complete', 'The REST API reply is not complete', 'The REST API was not found', 'The REST API reply is not complete' ) === array_map( $title, array( $b[5], $b[6], $b[7], $b[25] ) ), 'a reply without its main parts, or empty, is not called a web page', json_encode( array( $b[5], $b[6], $b[7], $b[25] ) ) );
check( 3 === count( preg_grep( '/^Extra text comes (before|after) the REST API reply \| Turn plugins off.*UTF-8 without BOM.*\(invisible characters\)/u', array_slice( $b, 9, 3 ) ) ), 'text that cannot be seen is not called a PHP warning', json_encode( array_slice( $b, 9, 3 ) ) );
check( 0 === strpos( $b[12], 'Extra text comes before' ) && false !== strpos( $b[12], '[28-Dec-2026] PHP Notice: x' ) && 0 === strpos( $b[13], 'The REST API was not found' ) && 0 === strpos( $b[14], 'https://' ), 'replies of all kinds are told apart', json_encode( array_slice( $b, 12, 3 ) ) );
check( 3 === count( preg_grep( '/^Extra text comes before the REST API reply .*Text before the reply: (<script>var my_plugin = \{"ajax_url":"\/x"\};<\/script>|\{"debug":true\}\{"code":"x","message":"y"\}|<script>var a = \{"x": 1, y: \'"\'\}, b = \{"z": \[<\/script>) Address/', array_slice( $b, 15, 3 ) ) ), 'text before the reply is found, also with JSON in it', json_encode( array_slice( $b, 15, 3 ) ) );
check( 2 === count( preg_grep( '/^Extra text comes before the REST API reply .*Text before the reply: Warning: (Mailer reply: \{"success":false,"error":\{"code":401,"type"\.\.\. in mailer\.php|x) Address/', array_slice( $b, 18, 2 ) ) ), 'the reply is found after a PHP warning with a part of an object, and in more than one line', json_encode( array_slice( $b, 18, 2 ) ) );
check( 2 === count( preg_grep( '/^Extra text comes before the REST API reply .*Text before the reply: Warning: [yz] /', array_slice( $b, 23, 2 ) ) ), 'the reply is also found when a part of it was removed', json_encode( array_slice( $b, 23, 2 ) ) );
check( array( 'The REST API was not found', 'The REST API was not found', 'The REST API answered with an error' ) === array_map( $title, array_slice( $b, 20, 3 ) ) && false !== strpos( $b[22], 'rest_no' ), 'a web page with a list of routes is not taken for the REST API', json_encode( array_slice( $b, 20, 3 ) ) );
check( array( 'The reply is too large to check | ', 3 ) === $app['names'], 'a REST API reply with very many names is not decoded', json_encode( $app['names'] ) );
check( 0 === strpos( (string) $app['second'], 'https://' ), 'a damaged reply does not end the check when the usual address works', (string) $app['second'] );
check( array( 'The REST API refuses visitors who are not signed in (401)', 'The REST API refuses visitors who are not signed in (401)', 'Extra text comes before the REST API reply', 'Extra text comes before the REST API reply', 'The REST API was not found', 'This does not look like a WordPress site' ) === array_slice( $later, 0, 6 ), 'http:// entered and both fail: the reason comes from the one that got further', json_encode( $app['later'] ) );
check( isset( $app['moved'][1] ) && 'The site could not be reached' === $title( $app['moved'][0] ) && 3 === count( $app['moved'][1] ), 'the address that the site names is reported, not only that the usual one is missing', json_encode( $app['moved'] ) );
check( array( 'https://example.com', 'https://example.com/blog?x=http://a:1', '', '', '' ) === $app['address'], 'https:// is only tried for http:// without a port', json_encode( $app['address'] ) );
check( array_merge( array_fill( 0, 9, 'https://example.com/x/' ), array( 'https://example.com/a../b' ), array_fill( 0, 3, 'https://example.com/wp-json' ) ) === $app['links'], 'the link to the REST API is found in pages of all kinds, but not in comments and scripts', json_encode( $app['links'] ) );
check( array( '"[REDACTED]""[REDACTED]"&quot;[REDACTED]&quot;' ) === $t( 'json' ), 'a password is also recognised in JSON, and with backslashes before its quotes', json_encode( $t( 'json' ) ) );
check( array( '[REDACTED]' ) === $t( 'printed' ), 'a password is also recognised as WordPress plugins print it', json_encode( $t( 'printed' ) ) );
check( array( true ) === $t( 'trace' ), 'the start of a password is removed from the list of calls after a crash', json_encode( $t( 'trace' ) ) );
check( array( '[...left out]', true ) === $t( 'redact_total' ), 'removing passwords cannot keep the server busy: the text is left out instead', json_encode( $t( 'redact_total' ) ) );
check( is_numeric( $t( 'busy_site' ) ) && $t( 'busy_site' ) < 5, 'a hostile site does not keep the validator busy', "{$t( 'busy_site' )}s" );
check( is_int( $t( 'tags' ) ) && $t( 'tags' ) > 60000 && $t( 'tags' ) <= 66000, 'only a limited part of a page reaches the HTML parser', $t( 'tags' ) . ' bytes' );
check( array( array( 5000, 1, 2000 ), false, false ) === $t( 'structs' ), 'an XML-RPC struct with more names than any site sends is refused', json_encode( $t( 'structs' ) ) );
$S = 'https://example.com:8080/';
check( array( $S . 'blog/a../b', $S . 'blog/x//../y', $S . 'blog/a//b/../../x', $S . 'blog/../../../x', $S . 'a/./b/../c', $S . 'blog/b/..', $S . 'blog/.', $S . 'blog/x?a=../b#c', $S . 'blog/post?a=1', $S . 'blog/post#c', 'https://cdn.example.com/x', 'http://example.org/a', 'mailto:x', $S . 'blog/post?x=1' ) === array_slice( (array) $t( 'urls_made' ), 0, 14 ) && 15 === count( $t( 'urls_made' ) ), 'relative addresses are resolved, also those that WordPress never finishes', json_encode( $t( 'urls_made' ) ) );
check( 'The address is too long.' === $t( 'long_url' ), 'a very long address is not requested', (string) $t( 'long_url' ) );
check( array( true, false, true, false ) === $t( 'plain' ), 'XML with very many attributes on one element is refused', json_encode( $t( 'plain' ) ) );
check( array_merge( array_fill( 0, 4, 'https://example.com/blog' ), array( 'https://example.com', 'https://example.com' ) ) === $t( 'base' ), 'the address of the site is found in what people paste', json_encode( $t( 'base' ) ) );
check( is_numeric( $t( 'link_time' ) ) && $t( 'link_time' ) < 1, 'a hostile Link header does not make the search slow', "{$t( 'link_time' )}s" );

finish( 193 );

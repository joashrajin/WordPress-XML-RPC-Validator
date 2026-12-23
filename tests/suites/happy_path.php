<?php
if ( 'cli' !== PHP_SAPI && 'cli-server' !== PHP_SAPI ) {
	exit; // Test code: never runs on a live site.
}
/**
 * Happy path: drive the validator on the host site exactly like a browser would, against the target with
 * the target admin credentials. One PASS/FAIL line per step; exit 1 on any FAIL.
 *
 * Nothing about the deep-test AJAX calls is hard-coded: the endpoint, the call list and the
 * POST fields are read from the page (XML_RPC_Setting) and from the xml-rpc-validator.js the
 * page loads (xml_rpc_test_calls + the jq.ajax({url, data}) block), then evaluated against the
 * step-2 HTML the way jQuery would. Redacted copies of the pages: <build>/out/happy-*.
 */
require dirname( __DIR__ ) . '/lib.php';

$env = e2e_env();
foreach ( array( 'VALIDATOR_URL', 'TARGET_URL', 'TARGET_ADMIN_USER', 'TARGET_ADMIN_PASS' ) as $k ) {
	if ( empty( $env[ $k ] ) ) {
		fwrite( STDERR, "missing $k in rig.env/credentials.env\n" );
		exit( 2 );
	}
}
function not_reached( $names, $why ) {
	foreach ( $names as $n ) {
		check( false, $n, "not reached ($why)" );
	}
	finish( 12 );
}
function page_error( $html ) {
	$cross = e2e_xpath_text( $html, '//*[contains(concat(" ",normalize-space(@class)," ")," cross ")]', 120 );
	$table = e2e_xpath_text( $html, '//*[@id="xmlrpc_validator_main"]//table', 160 );
	$main  = e2e_xpath_text( $html, '//*[@id="xmlrpc_validator_main"]', 160 );
	$msg   = trim( $cross . ' ' . $table );
	return '' !== $msg ? $msg : ( '' !== $main ? $main : 'no #xmlrpc_validator_main in reply: ' . e2e_text( $html, 100 ) );
}
function http_bad( $r ) {
	if ( $r['error'] ) {
		return 'transport error: ' . $r['error'];
	}
	return 200 !== $r['code'] ? 'HTTP ' . $r['code'] . ' from ' . $r['url'] : '';
}
function origin_of( $url ) {
	return preg_replace( '#^(https?://[^/]+).*$#', '$1', $url );
}

$b      = new E2EBrowser();
$target = rtrim( $env['TARGET_URL'], '/' );
$default_calls = array( 'check_wp_version', 'wp.getOptions', 'wp.getPostFormats', 'wp.getCategories', 'wp.getTags', 'wp.getPostStatusList', 'wp.getComments', 'wp.getPageList', 'metaWeblog.newMediaObject' );
$ajax_names    = array_map( static function ( $c ) { return "AJAX $c"; }, $default_calls );
printf( "happy_path: validator %s -> target %s (user %s)\n", $env['VALIDATOR_URL'], $target, $env['TARGET_ADMIN_USER'] );

// ---- 1. GET the validator page ----------------------------------------------------
$r        = $b->get( $env['VALIDATOR_URL'] );
$home     = $r['body'];
$home_url = $r['url'];
e2e_save( 'happy-01-home.html', $home );
if ( $bad = http_bad( $r ) ) {
	check( false, 'GET validator page', $bad . ( '' !== trim( $home ) ? ' -- ' . e2e_text( $home, 100 ) : '' ) );
	not_reached( array_merge( array( 'Step 1 (site URL)', 'Step 2 (credentials)' ), $ajax_names ), 'validator page did not load' );
}
$fields1  = e2e_form_fields( $home, 'loginform', 'wp-submit' );
$url_name = e2e_form_input_name( $home, 'loginform', 'text', '/site_?url/i' );
if ( null === $fields1 || ! $url_name || ! e2e_nonce_step1( $home ) ) {
	$why = null === $fields1 ? 'no form#loginform' : ( ! $url_name ? 'no site URL input in form#loginform' : 'no name_of_nonce_field_checkstep1' );
	check( false, 'GET validator page', "200 but $why" );
	not_reached( array_merge( array( 'Step 1 (site URL)', 'Step 2 (credentials)' ), $ajax_names ), 'no usable form' );
}
check( true, 'GET validator page', sprintf( '200 in %ss, form#loginform + checkstep1 nonce', $r['time'] ) );

// ---- 2. Step 1: type the target URL, press Check --------------------------------------
$fields1[ $url_name ] = $target;
$r       = $b->post( e2e_form_action( $home, 'loginform', $home_url ), $fields1, array( 'Referer: ' . $home_url, 'Origin: ' . origin_of( $home_url ) ) );
$step1   = $r['body'];
e2e_save( 'happy-02-step1.html', $step1 );
if ( $bad = http_bad( $r ) ) {
	check( false, 'Step 1 (site URL)', $bad . ( '' !== trim( $step1 ) ? ' -- ' . page_error( $step1 ) : '' ) );
	not_reached( array_merge( array( 'Step 2 (credentials)' ), $ajax_names ), 'step 1 failed' );
}
$fields2   = e2e_form_fields( $step1, 'credentialInfoform', 'wp-submit' );
$user_name = e2e_form_input_name( $step1, 'credentialInfoform', 'text', '/login|user/i' );
$pass_name = e2e_form_input_name( $step1, 'credentialInfoform', 'password' );
if ( null === $fields2 || ! $user_name || ! $pass_name ) {
	check( false, 'Step 1 (site URL)', sprintf( '%ss, no credentials form: %s', $r['time'], page_error( $step1 ) ) );
	not_reached( array_merge( array( 'Step 2 (credentials)' ), $ajax_names ), 'step 1 failed' );
}
$found = $fields2['xmlrpc_url'] ?? '';
$ok    = '' === $found || rtrim( $found, '/' ) === $target . '/xmlrpc.php';
$nonce = e2e_nonce_step2( $step1 ) ? '' : ' [no checkstep2 nonce in form]';
check( $ok, 'Step 1 (site URL)', sprintf( '%ss, credentials form shown%s%s', $r['time'], '' !== $found ? ", endpoint $found" : '', $ok ? $nonce : " (expected $target/xmlrpc.php)$nonce" ) );

// ---- 3. Step 2: type the target admin credentials, press Check -------------------------
$fields2[ $user_name ] = $env['TARGET_ADMIN_USER'];
$fields2[ $pass_name ] = $env['TARGET_ADMIN_PASS'];
$r         = $b->post( e2e_form_action( $step1, 'credentialInfoform', $r['url'] ), $fields2, array( 'Referer: ' . $r['url'], 'Origin: ' . origin_of( $r['url'] ) ) );
$step2     = $r['body'];
$step2_url = $r['url'];
e2e_save( 'happy-03-step2.html', $step2 ); // e2e_save redacts the password the page echoes back
if ( $bad = http_bad( $r ) ) {
	check( false, 'Step 2 (credentials)', $bad . ( '' !== trim( $step2 ) ? ' -- ' . page_error( $step2 ) : '' ) );
	not_reached( $ajax_names, 'step 2 failed' );
}

// What the page's JavaScript will do: read the script it loads.
$settings = e2e_ajax_settings( $step2 );
$js_src   = e2e_script_src( $step2, 'xml-rpc-validator-script-js', $step2_url );
if ( ! $js_src ) {
	$n      = e2e_xpath( $step2 )->query( '//script[contains(@src,"xml-rpc-validator") and contains(@src,".js")]' );
	$js_src = $n->length ? e2e_resolve_url( $n->item( 0 )->getAttribute( 'src' ), $step2_url ) : null;
}
$js = '';
if ( $js_src ) {
	$jr = $b->get( $js_src, array( 'Referer: ' . $step2_url ) );
	$js = 200 === $jr['code'] ? $jr['body'] : '';
}
$calls = $js ? e2e_ajax_calls_from_js( $js ) : array();
$spec  = $js ? e2e_js_ajax_spec( $js ) : null;
$radio_name = 'single_site_xmlrpc_url';
foreach ( ( $spec['vars'] ?? array() ) + ( $spec['data'] ?? array() ) as $expr ) {
	if ( preg_match( '/input:radio\[name=[\'"]?([\w-]+)[\'"]?\]:checked/', $expr, $m ) ) {
		$radio_name = $m[1];
	}
}
$radios = e2e_radios( $step2, $radio_name );
if ( ! e2e_has_id( $step2, 'xml_rpc_single_site_form' ) || ! $radios ) {
	check( false, 'Step 2 (credentials)', sprintf( '%ss, no blog list: %s', $r['time'], page_error( $step2 ) ) );
	not_reached( $ajax_names, 'step 2 failed' );
}
// The user ticks the radio for the target blog (first one if none matches).
$picked = $radios[0];
foreach ( $radios as $attrs ) {
	if ( rtrim( $attrs['value'] ?? '', '/' ) === $target . '/xmlrpc.php' ) {
		$picked = $attrs;
		break;
	}
}
$problems = array();
if ( ! $settings ) {
	$problems[] = 'no XML_RPC_Setting object in page';
}
if ( ! $js ) {
	$problems[] = 'validator JS not loadable' . ( $js_src ? " ($js_src)" : ' (no script tag)' );
} elseif ( ! $spec ) {
	$problems[] = 'cannot find the jq.ajax({url, data}) block in the validator JS';
}
$ctx = array( 'html' => $step2, 'settings' => (array) $settings, 'call' => array(), 'radio' => $picked, 'vars' => $spec['vars'] ?? array(), 'warnings' => array() );
$ajax_url = $spec ? e2e_js_eval( $spec['url'], $ctx ) : null;
if ( $spec && ( ! is_string( $ajax_url ) || '' === $ajax_url ) ) {
	$problems[] = "AJAX url expression '{$spec['url']}' is empty (XML_RPC_Setting keys: " . implode( ',', array_keys( (array) $settings ) ) . ')';
}
if ( $problems ) {
	check( false, 'Step 2 (credentials)', sprintf( '%ss, blog list shown but %s', $r['time'], implode( '; ', $problems ) ) );
	not_reached( $ajax_names, 'page JS cannot run' );
}
$ajax_url = e2e_resolve_url( $ajax_url, $step2_url );
check( true, 'Step 2 (credentials)', sprintf( '%ss, %d blog(s), picked %s; JS POSTs to %s', $r['time'], count( $radios ), $picked['value'] ?? '?', $ajax_url ) );

// ---- 4..12. the deep tests, one jq.ajax POST each, as xml-rpc-validator.js sends them ---
$note = '';
if ( ! $calls ) {
	$note  = ' [xml_rpc_test_calls not found in JS; used built-in list]';
	$calls = array_map( static function ( $c ) { return array( '', $c ); }, $default_calls );
}
foreach ( $calls as $i => $call ) {
	list( $div_id, $method ) = $call;
	$ctx['call']     = array( 'div_id' => $div_id, 'xmlrpc_call' => $method );
	$ctx['warnings'] = array();
	$data            = array();
	foreach ( $spec['data'] as $key => $expr ) {
		$v = e2e_js_eval( $expr, $ctx );
		$data[ $key ] = is_array( $v ) ? '[object Object]' : ( null === $v ? '' : $v ); // jQuery.param: undefined -> ""
	}
	$r = $b->ajax( $ajax_url, $data, $step2_url );
	e2e_save( sprintf( 'happy-%02d-ajax-%s.txt', 4 + $i, preg_replace( '/[^A-Za-z0-9_.-]/', '_', $method ) ), $r['body'] );
	$name = "AJAX $method" . ( 0 === $i ? $note : '' );
	$warn = $ctx['warnings'] ? ' [JS: ' . implode( '; ', array_unique( $ctx['warnings'] ) ) . ']' : '';
	if ( $r['error'] ) {
		check( false, $name, 'transport error: ' . $r['error'] . $warn );
		continue;
	}
	$d = e2e_ajax_decode( $r['body'] );
	if ( 'ok' === $d['status'] && 200 === $r['code'] ) {
		check( true, $name, sprintf( 'HTTP 200, ok in %ss (%d log rows)%s', $r['time'], $d['log_rows'], $warn ) );
	} elseif ( 'invalid' !== $d['status'] ) {
		check( false, $name, sprintf( 'HTTP %d, %s%s', $r['code'], 'ok' === $d['status'] ? 'ok but non-200' : 'validator error: ' . $d['message'], $warn ) );
	} else {
		$title = e2e_xpath_text( $r['body'], '//title', 60 );
		check( false, $name, sprintf( 'HTTP %d %s from %s is not the JSON reply%s%s', $r['code'], $r['ctype'], $ajax_url, '' !== $title ? " (page title: \"$title\")" : ': ' . e2e_text( $r['body'], 100 ), $warn ) );
	}
}
for ( $k = count( $calls ); $k < 9; $k++ ) { // keep the line count honest if the JS list shrinks
	check( false, 'AJAX (missing)', 'xml_rpc_test_calls has only ' . count( $calls ) . ' entries; expected 9' );
}
finish( 12 );

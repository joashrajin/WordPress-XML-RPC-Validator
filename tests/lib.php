<?php
if ( 'cli' !== PHP_SAPI && 'cli-server' !== PHP_SAPI ) {
	exit; // Test code: never runs on a live site.
}
/**
 * Helpers for the test suites: check()/finish() to report results, a small browser,
 * and parsers for the validator's pages.
 *
 * PHP:  require dirname( __DIR__ ) . '/lib.php';
 * CLI:  php lib.php <command> [...]   (HTML/JSON is read from stdin where noted)
 *   get URL                         body -> stdout, "HTTP <code> <final url>" -> stderr
 *   post URL name=value ...         urlencoded POST, same output as get
 *   nonce FIELD_NAME   < html       value of <input name=FIELD_NAME> (e.g. name_of_nonce_field_checkstep1)
 *   ajax-settings      < html       the XML_RPC_Setting JSON object
 *   ajax-nonce         < html       XML_RPC_Setting.nonce
 *   ajax-url           < html       XML_RPC_Setting.ajax_url (legacy: plugin_url) = where the page JS POSTs
 *   form-fields FORM_ID [SUBMIT] < html   browser-style successful controls as JSON
 *   ajax-decode        < body       {"status":"ok|error|invalid",...}; exit 0 only for ok
 *   text               < html       visible text (tags stripped, whitespace collapsed, secrets redacted)
 * Nothing here ever prints a credential: every output goes through e2e_redact().
 */

require_once __DIR__ . '/tools/bootstrap.php';

/** Report one check as a PASS or FAIL line. $why gives the measured value or the reason. */
function check( $ok, $name, $why = '' ) {
	$GLOBALS['e2e_checks'][] = (bool) $ok;
	printf( "%s  %-62s %s\n", $ok ? 'PASS' : 'FAIL', $name, preg_replace( '/\s+/', ' ', e2e_redact( $why ) ) );
}

/**
 * End a suite: print the summary run.sh looks for and exit, 1 if anything failed.
 * $expected is the number of checks the suite has, so skipped ones count as a failure.
 */
function finish( $expected ) {
	$done = count( $GLOBALS['e2e_checks'] ?? array() );
	if ( $done !== $expected ) {
		check( false, "the suite ran all its $expected checks", "it ran $done" );
	}
	$failed = count( array_keys( $GLOBALS['e2e_checks'], false, true ) );
	printf( "-- %d passed, %d failed\n", count( $GLOBALS['e2e_checks'] ) - $failed, $failed );
	exit( $failed ? 1 : 0 );
}

/** Run tools/wp.php against a rig site and return its output (JSON scalars as plain strings). */
function wpcli( $site, $args ) {
	$cmd = escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( __DIR__ . '/tools/wp.php' ) . ' ' . $site;
	foreach ( $args as $a ) { $cmd .= ' ' . escapeshellarg( $a ); }
	$out = trim( (string) shell_exec( $cmd . ' 2>&1' ) );
	$dec = json_decode( $out, true );
	return ( is_scalar( $dec ) && 'null' !== $out ) ? (string) $dec : $out;
}

/** rig.env + credentials.env merged (credentials only in memory). */
function e2e_env() {
	static $env = null;
	if ( null === $env ) {
		$env = array_merge( e2e_rig(), e2e_read_env( E2E_BUILD . '/credentials.env' ) );
	}
	return $env;
}

/** Replace every password / basic-auth blob from credentials.env with [REDACTED]. */
function e2e_redact( $s ) {
	static $needles = null;
	if ( null === $needles ) {
		$needles = array();
		$env     = e2e_read_env( E2E_BUILD . '/credentials.env' );
		foreach ( $env as $k => $v ) {
			if ( '' !== $v && preg_match( '/_PASS$/', $k ) ) {
				$needles[] = $v;
				$needles[] = rawurlencode( $v );
				$user_key  = preg_replace( '/_PASS$/', '_USER', $k );
				if ( isset( $env[ $user_key ] ) ) {
					$needles[] = base64_encode( $env[ $user_key ] . ':' . $v );
				}
			}
		}
		$needles = array_values( array_unique( $needles ) );
	}
	return $needles ? str_replace( $needles, '[REDACTED]', (string) $s ) : (string) $s;
}

/** Save a (redacted) artifact under out/. Returns the path. */
function e2e_save( $name, $content ) {
	if ( ! is_dir( E2E_BUILD . '/out' ) ) {
		mkdir( E2E_BUILD . '/out', 0700, true );
	}
	$p = E2E_BUILD . '/out/' . $name;
	file_put_contents( $p, e2e_redact( $content ) );
	return $p;
}

/** A tiny cookie-keeping browser on top of ext/curl. */
class E2EBrowser {
	public $jar;
	public $ua = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36 e2e-rig';
	public $timeout = 90;

	function __construct() {
		$dir = E2E_BUILD . '/tmp'; // temp files stay in the build folder
		if ( ! is_dir( $dir ) ) {
			mkdir( $dir, 0700, true );
		}
		$this->jar = tempnam( $dir, 'e2ejar' );
	}
	function __destruct() {
		if ( $this->jar && is_file( $this->jar ) ) {
			@unlink( $this->jar );
		}
	}
	function get( $url, $headers = array() ) {
		return $this->request( 'GET', $url, null, $headers );
	}
	function post( $url, array $fields, $headers = array() ) {
		return $this->request( 'POST', $url, http_build_query( $fields, '', '&', PHP_QUERY_RFC1738 ), array_merge( array( 'Content-Type: application/x-www-form-urlencoded' ), $headers ) );
	}
	/** jQuery.ajax-style POST (what the validator page's JS sends). */
	function ajax( $url, array $fields, $referer ) {
		return $this->request( 'POST', $url, http_build_query( $fields, '', '&', PHP_QUERY_RFC1738 ), array(
			'Content-Type: application/x-www-form-urlencoded; charset=UTF-8',
			'X-Requested-With: XMLHttpRequest',
			'Accept: */*',
			'Referer: ' . $referer,
		) );
	}
	function request( $method, $url, $body = null, $headers = array() ) {
		$resp_headers = array();
		$ch = curl_init( $url );
		curl_setopt_array( $ch, array(
			CURLOPT_CUSTOMREQUEST  => $method,
			CURLOPT_RETURNTRANSFER => true,
			CURLOPT_FOLLOWLOCATION => true,
			CURLOPT_MAXREDIRS      => 5,
			CURLOPT_TIMEOUT        => $this->timeout,
			CURLOPT_CONNECTTIMEOUT => 5,
			CURLOPT_COOKIEJAR      => $this->jar,
			CURLOPT_COOKIEFILE     => $this->jar,
			CURLOPT_USERAGENT      => $this->ua,
			CURLOPT_HTTPHEADER     => array_merge( array( 'Accept-Language: en-US,en;q=0.9' ), $headers ),
			CURLOPT_HEADERFUNCTION => static function ( $ch, $line ) use ( &$resp_headers ) {
				if ( preg_match( '/^HTTP\//', $line ) ) {
					$resp_headers = array(); // keep only the final response's headers
				} elseif ( false !== strpos( $line, ':' ) ) {
					list( $k, $v ) = explode( ':', $line, 2 );
					$resp_headers[ strtolower( trim( $k ) ) ][] = trim( $v );
				}
				return strlen( $line );
			},
		) );
		if ( null !== $body ) {
			curl_setopt( $ch, CURLOPT_POSTFIELDS, $body );
		}
		$t0  = microtime( true );
		$out = curl_exec( $ch );
		$res = array(
			'code'    => (int) curl_getinfo( $ch, CURLINFO_RESPONSE_CODE ),
			'url'     => (string) curl_getinfo( $ch, CURLINFO_EFFECTIVE_URL ),
			'ctype'   => (string) curl_getinfo( $ch, CURLINFO_CONTENT_TYPE ),
			'headers' => $resp_headers,
			'body'    => false === $out ? '' : $out,
			'time'    => round( microtime( true ) - $t0, 2 ),
			'error'   => false === $out ? curl_error( $ch ) : '',
		);
		return $res;
	}
}

function e2e_xpath( $html ) {
	$dom = new DOMDocument();
	libxml_use_internal_errors( true );
	$dom->loadHTML( '<?xml encoding="UTF-8">' . $html, LIBXML_NONET );
	libxml_clear_errors();
	return new DOMXPath( $dom );
}
function e2e_xq( $s ) { // XPath string literal
	if ( false === strpos( $s, "'" ) ) {
		return "'" . $s . "'";
	}
	return 'concat(' . implode( ',"\'",', array_map( static function ( $p ) { return "'" . $p . "'"; }, explode( "'", $s ) ) ) . ')';
}

/** Value of the first <input name=$name> (nonce fields etc.), or null. */
function e2e_input_value( $html, $name ) {
	$n = e2e_xpath( $html )->query( '//input[@name=' . e2e_xq( $name ) . ']' );
	return $n->length ? $n->item( 0 )->getAttribute( 'value' ) : null;
}
function e2e_nonce_step1( $html ) { return e2e_input_value( $html, 'name_of_nonce_field_checkstep1' ); }
function e2e_nonce_step2( $html ) { return e2e_input_value( $html, 'name_of_nonce_field_checkstep2' ); }

/** Parse `var NAME = {...};` emitted by wp_localize_script(). */
function e2e_js_object( $html, $var = 'XML_RPC_Setting' ) {
	if ( ! preg_match( '/var\s+' . preg_quote( $var, '/' ) . '\s*=\s*(\{.*?\})\s*;/s', $html, $m ) ) {
		return null;
	}
	$o = json_decode( $m[1], true );
	return is_array( $o ) ? $o : null;
}
function e2e_ajax_settings( $html ) { return e2e_js_object( $html, 'XML_RPC_Setting' ); }
/** The AJAX endpoint from XML_RPC_Setting, whatever the key is called (ajax_url, legacy plugin_url, ...). */
function e2e_ajax_url_from_settings( $settings ) {
	foreach ( array( 'ajax_url', 'plugin_url', 'url' ) as $k ) {
		if ( ! empty( $settings[ $k ] ) ) {
			return (string) $settings[ $k ];
		}
	}
	foreach ( (array) $settings as $k => $v ) {
		if ( is_string( $v ) && preg_match( '/url$/i', $k ) ) {
			return $v;
		}
	}
	return null;
}

function e2e_has_id( $html, $id ) {
	return e2e_xpath( $html )->query( '//*[@id=' . e2e_xq( $id ) . ']' )->length > 0;
}

/** jQuery('#id').val() -- null when the element does not exist (jQuery then sends ""). */
function e2e_element_value( $html, $id ) {
	$xp = e2e_xpath( $html );
	$n  = $xp->query( '//*[@id=' . e2e_xq( $id ) . ']' );
	if ( ! $n->length ) {
		return null;
	}
	$el = $n->item( 0 );
	switch ( strtolower( $el->nodeName ) ) {
		case 'select':
			$o = $xp->query( './/option[@selected]', $el );
			$o = $o->length ? $o : $xp->query( './/option', $el );
			return $o->length ? ( $o->item( 0 )->hasAttribute( 'value' ) ? $o->item( 0 )->getAttribute( 'value' ) : $o->item( 0 )->textContent ) : null;
		case 'textarea':
			return $el->textContent;
		default:
			return $el->getAttribute( 'value' );
	}
}

/** Values of all radios named $name, in document order. */
function e2e_radio_values( $html, $name ) {
	$vals = array();
	foreach ( e2e_xpath( $html )->query( '//input[@type="radio"][@name=' . e2e_xq( $name ) . ']' ) as $r ) {
		$vals[] = $r->getAttribute( 'value' );
	}
	return $vals;
}

/**
 * The "successful controls" a browser would submit for form#$form_id when $submit_name is clicked.
 * Returns null when the form does not exist.
 */
function e2e_form_fields( $html, $form_id, $submit_name = null ) {
	$xp   = e2e_xpath( $html );
	$form = $xp->query( '//form[@id=' . e2e_xq( $form_id ) . ']' );
	if ( ! $form->length ) {
		return null;
	}
	$fields = array();
	foreach ( $xp->query( './/input|.//select|.//textarea', $form->item( 0 ) ) as $el ) {
		$name = $el->getAttribute( 'name' );
		if ( '' === $name || $el->hasAttribute( 'disabled' ) ) {
			continue;
		}
		$tag  = strtolower( $el->nodeName );
		$type = strtolower( $el->getAttribute( 'type' ) ?: 'text' );
		if ( 'input' === $tag ) {
			if ( in_array( $type, array( 'submit', 'image', 'button' ), true ) ) {
				if ( null !== $submit_name && $name === $submit_name && ! isset( $fields[ $name ] ) ) {
					$fields[ $name ] = $el->getAttribute( 'value' );
				}
				continue;
			}
			if ( in_array( $type, array( 'reset', 'file' ), true ) ) {
				continue;
			}
			if ( in_array( $type, array( 'checkbox', 'radio' ), true ) && ! $el->hasAttribute( 'checked' ) ) {
				continue;
			}
			$fields[ $name ] = $el->hasAttribute( 'value' ) ? $el->getAttribute( 'value' ) : ( 'checkbox' === $type || 'radio' === $type ? 'on' : '' );
		} elseif ( 'select' === $tag ) {
			$o = $xp->query( './/option[@selected]', $el );
			$o = $o->length ? $o : $xp->query( './/option', $el );
			if ( $o->length ) {
				$fields[ $name ] = $o->item( 0 )->hasAttribute( 'value' ) ? $o->item( 0 )->getAttribute( 'value' ) : $o->item( 0 )->textContent;
			}
		} else {
			$fields[ $name ] = $el->textContent;
		}
	}
	return $fields;
}

/** Where the browser would submit form#$form_id (action resolved against the page URL, fragment dropped). */
function e2e_form_action( $html, $form_id, $page_url ) {
	$n      = e2e_xpath( $html )->query( '//form[@id=' . e2e_xq( $form_id ) . ']' );
	$action = $n->length ? trim( $n->item( 0 )->getAttribute( 'action' ) ) : '';
	return e2e_resolve_url( $action, $page_url );
}

function e2e_resolve_url( $rel, $base ) {
	$base = preg_replace( '/#.*$/', '', $base );
	$rel  = preg_replace( '/#.*$/', '', (string) $rel );
	if ( '' === $rel ) {
		return $base;
	}
	if ( preg_match( '#^[a-z][a-z0-9+.-]*://#i', $rel ) ) {
		return $rel;
	}
	$b    = parse_url( $base );
	$auth = $b['scheme'] . '://' . $b['host'] . ( isset( $b['port'] ) ? ':' . $b['port'] : '' );
	if ( 0 === strpos( $rel, '//' ) ) {
		return $b['scheme'] . ':' . $rel;
	}
	if ( '?' === $rel[0] ) {
		return $auth . ( $b['path'] ?? '/' ) . $rel;
	}
	if ( '/' === $rel[0] ) {
		return $auth . $rel;
	}
	$path = $b['path'] ?? '/';
	return $auth . substr( $path, 0, strrpos( $path, '/' ) + 1 ) . $rel;
}

/** src of <script id=$id>, resolved. */
function e2e_script_src( $html, $id, $page_url ) {
	$n = e2e_xpath( $html )->query( '//script[@id=' . e2e_xq( $id ) . ']' );
	return $n->length && $n->item( 0 )->getAttribute( 'src' ) ? e2e_resolve_url( $n->item( 0 )->getAttribute( 'src' ), $page_url ) : null;
}

/** xml_rpc_test_calls from xml-rpc-validator.js -> list of array(div_id, xmlrpc_call). */
function e2e_ajax_calls_from_js( $js ) {
	if ( ! preg_match( '/xml_rpc_test_calls\s*:\s*\[(.*?)\]/s', $js, $m ) ) {
		return array();
	}
	preg_match_all( '/[\'"]div_id[\'"]\s*:\s*[\'"]([^\'"]+)[\'"]\s*,\s*[\'"]xmlrpc_call[\'"]\s*:\s*[\'"]([^\'"]+)[\'"]/', $m[1], $mm, PREG_SET_ORDER );
	return array_map( static function ( $x ) { return array( $x[1], $x[2] ); }, $mm );
}

/** Attributes of every radio named $name, in document order (list of attr => value maps). */
function e2e_radios( $html, $name ) {
	$out = array();
	foreach ( e2e_xpath( $html )->query( '//input[@type="radio"][@name=' . e2e_xq( $name ) . ']' ) as $r ) {
		$attrs = array();
		foreach ( $r->attributes as $a ) {
			$attrs[ $a->name ] = $a->value;
		}
		$out[] = $attrs;
	}
	return $out;
}

/**
 * Name of the input a human would type into, inside form#$form_id.
 * $kind: 'password' -> the password field; 'text' -> first visible text-like field
 * (optionally preferring a name/id matching $prefer regex).
 */
function e2e_form_input_name( $html, $form_id, $kind, $prefer = null ) {
	$xp = e2e_xpath( $html );
	$q  = '//form[@id=' . e2e_xq( $form_id ) . ']//input';
	$first = null;
	foreach ( $xp->query( $q ) as $el ) {
		$type = strtolower( $el->getAttribute( 'type' ) ?: 'text' );
		$name = $el->getAttribute( 'name' );
		if ( '' === $name ) {
			continue;
		}
		if ( 'password' === $kind ) {
			if ( 'password' === $type ) {
				return $name;
			}
			continue;
		}
		if ( in_array( $type, array( 'text', 'url', 'email', 'search' ), true ) ) {
			if ( $prefer && ( preg_match( $prefer, $name ) || preg_match( $prefer, $el->getAttribute( 'id' ) ) ) ) {
				return $name;
			}
			$first = $first ?? $name;
		}
	}
	return $first;
}

/** Split "a: x, b: f(1,2)" on top-level commas (outside quotes / brackets). */
function e2e_js_split_top( $s ) {
	$parts = array();
	$depth = 0;
	$q     = '';
	$cur   = '';
	$len   = strlen( $s );
	for ( $i = 0; $i < $len; $i++ ) {
		$c = $s[ $i ];
		if ( '' !== $q ) {
			$cur .= $c;
			if ( '\\' === $c && $i + 1 < $len ) {
				$cur .= $s[ ++$i ];
			} elseif ( $c === $q ) {
				$q = '';
			}
			continue;
		}
		if ( "'" === $c || '"' === $c ) {
			$q = $c;
		} elseif ( false !== strpos( '([{', $c ) ) {
			$depth++;
		} elseif ( false !== strpos( ')]}', $c ) ) {
			$depth--;
		} elseif ( ',' === $c && 0 === $depth ) {
			$parts[] = $cur;
			$cur     = '';
			continue;
		}
		$cur .= $c;
	}
	if ( '' !== trim( $cur ) ) {
		$parts[] = $cur;
	}
	return $parts;
}

/**
 * Read, from xml-rpc-validator.js, how one deep-test AJAX call is built:
 * the local `var x = ...;` definitions in make_ajax_call, the jq.ajax url expression
 * and the data object. Returns null when the JS no longer has that shape.
 */
function e2e_js_ajax_spec( $js ) {
	$p = strpos( $js, 'make_ajax_call' );
	if ( false === $p ) {
		return null;
	}
	$body = substr( $js, $p );
	$a    = strpos( $body, '.ajax(' );
	if ( false === $a ) {
		return null;
	}
	$vars = array();
	if ( preg_match_all( '/\bvar\s+([A-Za-z_$][\w$]*)\s*=\s*([^;]+);/', substr( $body, 0, $a ), $vm, PREG_SET_ORDER ) ) {
		foreach ( $vm as $v ) {
			$vars[ $v[1] ] = trim( $v[2] );
		}
	}
	$ajax = substr( $body, $a );
	if ( ! preg_match( '/\burl\s*:\s*([^,\n]+)/', $ajax, $um ) || ! preg_match( '/\bdata\s*:\s*\{(.*?)\}\s*,/s', $ajax, $dm ) ) {
		return null;
	}
	$data = array();
	foreach ( e2e_js_split_top( preg_replace( '#//[^\n]*#', '', $dm[1] ) ) as $pair ) {
		if ( preg_match( '/^\s*[\'"]?([\w$-]+)[\'"]?\s*:\s*(.+?)\s*$/s', $pair, $pm ) ) {
			$data[ $pm[1] ] = $pm[2];
		}
	}
	return array( 'vars' => $vars, 'url' => trim( $um[1] ), 'data' => $data );
}

/**
 * Evaluate the small set of JS expressions the validator's AJAX code uses, against the
 * step-2 page as a browser would see it. $ctx: html, settings, call (div_id/xmlrpc_call),
 * radio (attrs of the radio the user ticked), vars, warnings (by ref).
 * Returns a string, null (JS undefined -> jQuery sends ""), or array('__sel' => attrs).
 */
function e2e_js_eval( $expr, array &$ctx, $depth = 0 ) {
	$e = trim( $expr );
	if ( $depth > 8 ) {
		$ctx['warnings'][] = "too deep: $e";
		return null;
	}
	if ( preg_match( '/^(.*?)\s*\|\|\s*(\'\'|"")$/s', $e, $m ) ) { // x || ''
		$v = e2e_js_eval( $m[1], $ctx, $depth + 1 );
		return ( null === $v || '' === $v ) ? '' : $v;
	}
	if ( preg_match( '/^([\'"])(.*)\1$/s', $e, $m ) ) {
		return stripcslashes( $m[2] );
	}
	if ( preg_match( '/^-?\d+(\.\d+)?$/', $e ) || in_array( $e, array( 'true', 'false' ), true ) ) {
		return $e;
	}
	if ( preg_match( '/^XML_RPC_Setting(?:\.(\w+)|\[[\'"](\w+)[\'"]\])$/', $e, $m ) ) {
		$k = '' !== $m[1] ? $m[1] : $m[2];
		return isset( $ctx['settings'][ $k ] ) ? (string) $ctx['settings'][ $k ] : null;
	}
	if ( preg_match( '/^call_obj(?:\[[\'"](\w+)[\'"]\]|\.(\w+))$/', $e, $m ) ) {
		$k = '' !== $m[1] ? $m[1] : $m[2];
		return isset( $ctx['call'][ $k ] ) ? (string) $ctx['call'][ $k ] : null;
	}
	if ( preg_match( '/^(?:jq|jQuery|\$)\(\s*([\'"])#([\w-]+)\1\s*\)\s*\.val\(\s*\)$/', $e, $m ) ) {
		return e2e_element_value( $ctx['html'], $m[2] );
	}
	if ( preg_match( '/^(?:jq|jQuery|\$)\(\s*([\'"])input:radio\[name=[\'"]?([\w-]+)[\'"]?\]:checked\1\s*\)$/', $e, $m ) ) {
		return array( '__sel' => $ctx['radio'] ); // the radio the user ticked
	}
	if ( preg_match( '/^(.+)\.val\(\s*\)$/s', $e, $m ) ) {
		$sel = e2e_js_eval( $m[1], $ctx, $depth + 1 );
		return is_array( $sel ) ? ( $sel['__sel']['value'] ?? null ) : null;
	}
	if ( preg_match( '/^(.+)\.attr\(\s*([\'"])([\w-]+)\2\s*\)$/s', $e, $m ) ) {
		$sel = e2e_js_eval( $m[1], $ctx, $depth + 1 );
		return is_array( $sel ) ? ( $sel['__sel'][ $m[3] ] ?? null ) : null;
	}
	if ( preg_match( '/^[A-Za-z_$][\w$]*$/', $e ) && isset( $ctx['vars'][ $e ] ) ) {
		return e2e_js_eval( $ctx['vars'][ $e ], $ctx, $depth + 1 );
	}
	$ctx['warnings'][] = "cannot evaluate JS expression: $e";
	return null;
}

/**
 * Decode the AJAX JSON reply like the page JS does.
 * ok:    ["ok", logRowsHtml]           error: ["error", messageHtml, logRowsHtml]
 */
function e2e_ajax_decode( $body ) {
	$o = json_decode( trim( (string) $body ), true );
	if ( ! is_array( $o ) || ! isset( $o[0] ) ) {
		return array( 'status' => 'invalid', 'message' => 'non-JSON reply: ' . e2e_text( $body, 120 ), 'log_rows' => 0 );
	}
	$log = 'ok' === $o[0] ? ( $o[1] ?? '' ) : ( $o[2] ?? '' );
	return array(
		'status'   => 'ok' === $o[0] ? 'ok' : 'error',
		'message'  => 'ok' === $o[0] ? '' : e2e_text( $o[1] ?? '', 200 ),
		'log_rows' => substr_count( (string) $log, '<tr' ),
	);
}

/** Visible text of an HTML fragment, collapsed + truncated + redacted. */
function e2e_text( $html, $max = 160 ) {
	$html = preg_replace( '#<(script|style)\b.*?</\1>#is', ' ', (string) $html );
	$t    = html_entity_decode( strip_tags( str_replace( '<', ' <', $html ) ), ENT_QUOTES | ENT_HTML5, 'UTF-8' );
	$t    = trim( preg_replace( '/\s+/u', ' ', $t ) );
	if ( function_exists( 'mb_strlen' ) ? mb_strlen( $t ) > $max : strlen( $t ) > $max ) {
		$t = ( function_exists( 'mb_substr' ) ? mb_substr( $t, 0, $max - 3 ) : substr( $t, 0, $max - 3 ) ) . '...';
	}
	return e2e_redact( $t );
}

/** Visible text of the first element matching an XPath expression (or ''). */
function e2e_xpath_text( $html, $expr, $max = 160 ) {
	$xp = e2e_xpath( $html );
	$n  = $xp->query( $expr );
	if ( ! $n || ! $n->length ) {
		return '';
	}
	$parts = array();
	foreach ( $n as $node ) {
		$parts[] = $node->ownerDocument->saveHTML( $node );
	}
	return e2e_text( implode( ' ', $parts ), $max );
}

// ---------------------------------------------------------------------------- CLI
if ( PHP_SAPI === 'cli' && isset( $argv[0] ) && realpath( $argv[0] ) === __FILE__ ) {
	$cmd   = $argv[1] ?? '';
	$stdin = static function () { return stream_get_contents( STDIN ); };
	switch ( $cmd ) {
		case 'get':
		case 'post':
			$b = new E2EBrowser();
			if ( 'get' === $cmd ) {
				$r = $b->get( $argv[2] );
			} else {
				$fields = array();
				foreach ( array_slice( $argv, 3 ) as $kv ) {
					list( $k, $v ) = array_pad( explode( '=', $kv, 2 ), 2, '' );
					$fields[ $k ] = $v;
				}
				$r = $b->post( $argv[2], $fields );
			}
			fwrite( STDERR, 'HTTP ' . $r['code'] . ' ' . $r['url'] . ( $r['error'] ? ' (' . $r['error'] . ')' : '' ) . "\n" );
			echo $r['body'];
			exit( $r['code'] >= 200 && $r['code'] < 400 ? 0 : 1 );
		case 'nonce':
			$v = e2e_input_value( $stdin(), $argv[2] ?? '' );
			echo (string) $v, "\n";
			exit( null === $v ? 1 : 0 );
		case 'ajax-settings':
			$o = e2e_ajax_settings( $stdin() );
			echo json_encode( $o, JSON_UNESCAPED_SLASHES ), "\n";
			exit( $o ? 0 : 1 );
		case 'ajax-nonce':
			$o = e2e_ajax_settings( $stdin() );
			echo (string) ( $o['nonce'] ?? '' ), "\n";
			exit( isset( $o['nonce'] ) ? 0 : 1 );
		case 'ajax-url':
			$u = e2e_ajax_url_from_settings( e2e_ajax_settings( $stdin() ) );
			echo (string) $u, "\n";
			exit( null === $u ? 1 : 0 );
		case 'form-fields':
			$f = e2e_form_fields( $stdin(), $argv[2] ?? '', $argv[3] ?? null );
			echo e2e_redact( json_encode( $f, JSON_UNESCAPED_SLASHES ) ), "\n";
			exit( null === $f ? 1 : 0 );
		case 'ajax-decode':
			$d = e2e_ajax_decode( $stdin() );
			echo json_encode( $d, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ), "\n";
			exit( 'ok' === $d['status'] ? 0 : 1 );
		case 'text':
			echo e2e_text( $stdin(), (int) ( $argv[2] ?? 500 ) ), "\n";
			exit( 0 );
		default:
			fwrite( STDERR, "usage: php lib.php get|post|nonce|ajax-settings|ajax-nonce|ajax-url|form-fields|ajax-decode|text ...\n" );
			exit( 2 );
	}
}

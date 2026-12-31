<?php
/**
 * Shared code for the XML-RPC Validator.
 *
 * Loaded only while the validator page or its AJAX endpoint is being served
 * (see xml-rpc-validator.php), so nothing here runs on the rest of the site.
 *
 * Because the validator is a public, anonymous tool, every outbound request goes
 * through XML_RPC_Validator_HTTP (address checks, DNS pinning, size and time
 * limits, loop marker) and every entry point is rate limited by
 * XML_RPC_Validator_Limits.
 */

defined( 'ABSPATH' ) || exit;

require_once ABSPATH . WPINC . '/class-IXR.php';
require_once __DIR__ . '/diagnosis.php';
require_once __DIR__ . '/app-sign-in.php';

/** The longest address that is requested, entered or named by a site. */
define( 'XMLRPC_VALIDATOR_MAX_URL_BYTES', 2048 );

if ( ! defined( 'XMLRPC_VALIDATOR_USER_AGENT' ) ) {
	define( 'XMLRPC_VALIDATOR_USER_AGENT', 'WordPress XML-RPC Client' );
}
if ( ! defined( 'XMLRPC_VALIDATOR_HTTP_TIMEOUT' ) ) {
	define( 'XMLRPC_VALIDATOR_HTTP_TIMEOUT', 10 ); // seconds per outbound request
}
if ( ! defined( 'XMLRPC_VALIDATOR_TIME_BUDGET' ) ) {
	define( 'XMLRPC_VALIDATOR_TIME_BUDGET', 45 ); // seconds of outbound work per incoming request
}
if ( ! defined( 'XMLRPC_VALIDATOR_MAX_RESPONSE_BYTES' ) ) {
	define( 'XMLRPC_VALIDATOR_MAX_RESPONSE_BYTES', 2 * 1024 * 1024 );
}
if ( ! defined( 'XMLRPC_VALIDATOR_LOOP_HEADER' ) ) {
	define( 'XMLRPC_VALIDATOR_LOOP_HEADER', 'X-XML-RPC-Validator' );
}

/* ------------------------------------------------------------------------- *
 * Small helpers
 * ------------------------------------------------------------------------- */

/**
 * Escape any string for HTML output. Unlike esc_html() it never blanks a string
 * that contains invalid UTF-8 (it substitutes U+FFFD), so the log shows exactly
 * what a misbehaving server sent.
 */
function xml_rpc_validator_esc( $text ) {
	return htmlspecialchars( (string) $text, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8', true );
}

/** A POST parameter as an unslashed string ('' when missing or not a string). */
function xml_rpc_validator_post( $key ) {
	return ( isset( $_POST[ $key ] ) && is_string( $_POST[ $key ] ) ) ? wp_unslash( $_POST[ $key ] ) : '';
}

/**
 * Why the submitted form is refused because something in it is too long, or ''.
 * Passwords: the longer they are, the longer a hostile reply can keep redact()
 * busy. Addresses: WordPress needs minutes to clean some very long ones.
 */
function xml_rpc_validator_too_long() {
	foreach ( array( 'user_login', 'user_pass', 'xrv_user_login', 'xrv_user_pass', 'HTTP_auth_user_login', 'HTTP_auth_user_pass' ) as $field ) {
		if ( strlen( xml_rpc_validator_post( $field ) ) > 256 ) {
			return __( 'Usernames and passwords longer than 256 bytes cannot be checked.' );
		}
	}
	return strlen( xml_rpc_validator_post( 'site_url' ) ) > XMLRPC_VALIDATOR_MAX_URL_BYTES ? __( 'This address is too long to be checked.' ) : '';
}

/** A GET parameter as an unslashed string ('' when missing or not a string). */
function xml_rpc_validator_get( $key ) {
	return ( isset( $_GET[ $key ] ) && is_string( $_GET[ $key ] ) ) ? wp_unslash( $_GET[ $key ] ) : '';
}

/** True when the current request was made by a validator (ours or another one). */
function xml_rpc_validator_loop_detected() {
	return ! empty( $_SERVER['HTTP_X_XML_RPC_VALIDATOR'] );
}

/** The only XML-RPC calls the deep test may make. */
function xml_rpc_validator_deep_test_methods() {
	return array(
		'check_wp_version',
		'wp.getOptions',
		'wp.getPostFormats',
		'wp.getCategories',
		'wp.getTags',
		'wp.getPostStatusList',
		'wp.getComments',
		'wp.getPageList',
		'metaWeblog.newMediaObject',
	);
}

/**
 * Read one response header as a string. Repeated headers come back from
 * WordPress as arrays; the last value wins.
 */
function xml_rpc_validator_header_value( $response, $name ) {
	if ( ! is_array( $response ) || ! isset( $response['headers'] ) ) {
		return '';
	}
	$headers = $response['headers'];
	$value   = '';
	if ( $headers instanceof ArrayAccess ) {
		$value = isset( $headers[ $name ] ) ? $headers[ $name ] : '';
	} elseif ( is_array( $headers ) ) {
		$lower = array_change_key_case( $headers, CASE_LOWER );
		$key   = strtolower( $name );
		$value = isset( $lower[ $key ] ) ? $lower[ $key ] : '';
	}
	if ( is_array( $value ) ) {
		$value = end( $value );
	}
	return is_scalar( $value ) ? (string) $value : '';
}

/** All values of a response header in one string, separated by commas. */
function xml_rpc_validator_header_values( $response, $name ) {
	$all = is_array( $response ) ? wp_remote_retrieve_header( $response, $name ) : '';
	return implode( ', ', array_filter( (array) $all, 'is_scalar' ) );
}

/**
 * The tags of a web page that say something about WordPress: link, meta, and
 * script files from the WordPress folders. The HTML parser gets only these, at
 * most 64 KB: a tag with very many attributes would keep it busy for minutes.
 */
function xml_rpc_validator_page_tags( $html ) {
	$html  = (string) $html;
	$lower = strtolower( $html );
	$tags  = '';
	$at    = 0;
	for ( $i = 0; $i < 20000 && preg_match( '#<(?:!--|(?:link|meta|script|style)(?=[\s/>]))#', $lower, $m, PREG_OFFSET_CAPTURE, $at ); $i++ ) {
		list( $open, $at ) = $m[0];
		$end               = '<!--' === $open ? '-->' : '';
		$tag               = '';
		if ( '' === $end ) {
			$tag = preg_match( '#^<[a-z]++(?:[\s/]++|=\s*+(?:"[^"]*+"|\'[^\']*+\'|[^\s>]*+)|[^\s/>=]++)*+>#i', substr( $html, $at, 4096 ), $t ) ? $t[0] : '';
			if ( '<script' === $open || '<style' === $open ) {
				$end = '</' . substr( $open, 1 );
			}
		}
		if ( '<link' === $open || '<meta' === $open || ( '<script' === $open && preg_match( '/wp-(content|includes)/', $tag ) ) ) {
			if ( strlen( $tags ) + strlen( $tag ) > 65000 ) {
				break;
			}
			$tags .= $tag . ( '<script' === $open ? '</script>' : '' ) . "\n";
		}
		$at += max( strlen( $open ), strlen( $tag ) );
		if ( '' !== $end ) { // the text of a comment, script or style is not part of the page
			$at = strpos( $lower, $end, $at );
			if ( false === $at ) {
				break;
			}
			$at += strlen( $end );
		}
	}
	return $tags;
}

/** Search the tags of a web page (see above) with XPath. Null when there are none. */
function xml_rpc_validator_html_xpath( $html ) {
	$tags = xml_rpc_validator_page_tags( $html );
	if ( '' === trim( $tags ) ) {
		return null;
	}
	$previous = libxml_use_internal_errors( true );
	try {
		$dom = new DOMDocument();
		return $dom->loadHTML( '<html><head>' . $tags . '</head></html>', LIBXML_NONET ) ? new DOMXPath( $dom ) : null;
	} catch ( Throwable $e ) {
		return null;
	} finally {
		libxml_clear_errors();
		libxml_use_internal_errors( $previous );
	}
}

/** Format request or response headers for the log, never showing credentials. */
function xml_rpc_validator_format_headers( $headers ) {
	$lines = array();
	if ( is_array( $headers ) || $headers instanceof Traversable ) {
		foreach ( $headers as $name => $value ) {
			if ( is_array( $value ) ) {
				$value = implode( ', ', array_map( 'strval', array_filter( $value, 'is_scalar' ) ) );
			}
			if ( 'authorization' === strtolower( (string) $name ) ) {
				$value = '[REDACTED]';
			}
			$lines[] = $name . ': ' . ( is_scalar( $value ) ? $value : '' );
		}
	}
	return implode( "\n", $lines );
}

/* ------------------------------------------------------------------------- *
 * Outbound address checks
 * ------------------------------------------------------------------------- */

/**
 * Host names an administrator explicitly allows to resolve to private or
 * reserved addresses (for example an intranet site). Empty by default.
 */
function xml_rpc_validator_allowed_internal_hosts() {
	$hosts = apply_filters( 'xml_rpc_validator_allowed_internal_hosts', array() );
	$out   = array();
	foreach ( (array) $hosts as $host ) {
		if ( is_string( $host ) && '' !== $host ) {
			$out[] = strtolower( rtrim( trim( $host, '[]' ), '.' ) );
		}
	}
	return $out;
}

/** True when $ip is a public unicast address (IPv4 or IPv6). */
function xml_rpc_validator_ip_is_public( $ip ) {
	if ( ! filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE ) ) {
		return false;
	}
	if ( filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) ) {
		$extra_blocked = array(
			'100.64.0.0/10', // carrier-grade NAT (RFC 6598)
			'198.18.0.0/15', // benchmarking (RFC 2544)
			'192.0.0.0/24',  // IETF protocol assignments (RFC 6890)
		);
		$long = ip2long( $ip );
		foreach ( $extra_blocked as $cidr ) {
			list( $subnet, $bits ) = explode( '/', $cidr );
			$mask = -1 << ( 32 - (int) $bits );
			if ( ( $long & $mask ) === ( ip2long( $subnet ) & $mask ) ) {
				return false;
			}
		}
		return true;
	}
	// IPv6 forms that carry an IPv4 address or tunnel elsewhere.
	$bin = inet_pton( $ip );
	if ( false === $bin || 16 !== strlen( $bin ) ) {
		return false;
	}
	$hex = bin2hex( $bin );
	if ( 0 === strpos( $hex, '00000000000000000000ffff' ) ) { // IPv4-mapped ::ffff:a.b.c.d
		return xml_rpc_validator_ip_is_public( inet_ntop( substr( $bin, 12 ) ) );
	}
	if ( 0 === strpos( $hex, '000000000000000000000000' ) ) { // IPv4-compatible ::a.b.c.d (deprecated)
		return false;
	}
	if ( 0 === strpos( $hex, '0064ff9b' ) ) { // NAT64 64:ff9b::/96
		return xml_rpc_validator_ip_is_public( inet_ntop( substr( $bin, 12 ) ) );
	}
	if ( 0 === strpos( $hex, '2002' ) ) { // 6to4 2002:aabb:ccdd::/48
		return xml_rpc_validator_ip_is_public( inet_ntop( substr( $bin, 2, 4 ) ) );
	}
	if ( 0 === strpos( $hex, '20010000' ) ) { // Teredo 2001::/32
		return false;
	}
	return true;
}

/** True when a host is clearly not on the internet, told without looking it up. */
function xml_rpc_validator_is_local_host( $host ) {
	if ( filter_var( $host, FILTER_VALIDATE_IP ) ) {
		return ! xml_rpc_validator_ip_is_public( $host );
	}
	return false === strpos( $host, '.' ) || 1 === preg_match( '/\.(localhost|local|localdomain|test|internal|lan|home)$/', $host );
}

/**
 * Parse $url, resolve its host and check every address it resolves to.
 *
 * @return array|WP_Error array( scheme, host, port, ip, ips ) or an error. The
 *                        returned ip is the address the request is pinned to.
 */
function xml_rpc_validator_resolve_url( $url ) {
	$url = trim( (string) $url );
	if ( strlen( $url ) > XMLRPC_VALIDATOR_MAX_URL_BYTES ) {
		return new WP_Error( 'unsafe_url', __( 'The address is too long.' ) );
	}
	$parts = wp_parse_url( $url );

	if ( empty( $parts['scheme'] ) || empty( $parts['host'] ) ) {
		return new WP_Error( 'unsafe_url', __( 'The URL is not a valid absolute http(s) URL.' ) );
	}
	$scheme = strtolower( $parts['scheme'] );
	if ( 'http' !== $scheme && 'https' !== $scheme ) {
		return new WP_Error( 'unsafe_url', __( 'Only http:// and https:// URLs are allowed.' ) );
	}
	if ( isset( $parts['user'] ) || isset( $parts['pass'] ) ) {
		return new WP_Error( 'unsafe_url', __( 'URLs that contain a username or password are not allowed.' ) );
	}

	$raw_host = trim( $parts['host'], '[]' );
	// What is checked must be exactly what curl connects to. Requests and curl
	// rewrite percent-escapes and non-ASCII host names before connecting, so
	// refuse the former and convert the latter to punycode up front.
	if ( false !== strpos( $raw_host, '%' ) ) {
		return new WP_Error( 'unsafe_url', __( 'The host name contains characters that are not allowed.' ) );
	}
	$host = strtolower( $raw_host );
	if ( preg_match( '/[^\x21-\x7e]/', $host ) ) {
		$ascii = xml_rpc_validator_idn_to_ascii( $host );
		if ( ! is_string( $ascii ) || '' === $ascii ) {
			return new WP_Error( 'unsafe_url', __( 'Please enter an international domain name in its xn-- (punycode) form.' ) );
		}
		$url  = preg_replace( '#^(https?://)' . preg_quote( $parts['host'], '#' ) . '#i', '${1}' . $ascii, $url, 1 );
		$host = strtolower( $ascii );
	}
	$host_plain = rtrim( $host, '.' );
	$is_ip      = (bool) filter_var( $host_plain, FILTER_VALIDATE_IP );
	if ( ! $is_ip ) {
		if ( ! preg_match( '/^[a-z0-9_-]+(\.[a-z0-9_-]+)*$/', $host_plain ) ) {
			return new WP_Error( 'unsafe_url', __( 'The host name contains characters that are not allowed.' ) );
		}
		// Hex, octal, decimal and short forms that resolvers read as IP addresses.
		if ( preg_match( '/^(0x[0-9a-f]*|[0-9]+)(\.(0x[0-9a-f]*|[0-9]+)){0,3}$/', $host_plain ) ) {
			return new WP_Error( 'unsafe_url', __( 'Please write IP addresses in the usual dotted form, for example 203.0.113.10.' ) );
		}
	}
	$port = isset( $parts['port'] ) ? (int) $parts['port'] : ( 'https' === $scheme ? 443 : 80 );
	if ( isset( $parts['port'] ) ) {
		$allowed_ports = apply_filters( 'http_allowed_safe_ports', array( 80, 443, 8080 ), $host_plain, $url );
		if ( is_array( $allowed_ports ) && ! in_array( $port, array_map( 'intval', $allowed_ports ), true ) ) {
			/* translators: %s: comma-separated port numbers. */
			return new WP_Error( 'unsafe_url', sprintf( __( 'Only these ports can be checked: %s.' ), implode( ', ', array_map( 'intval', $allowed_ports ) ) ), array( 'port_only' => ! xml_rpc_validator_is_local_host( $host_plain ) ) );
		}
	}
	// One message for every refusal, so error text cannot be used to map which
	// internal names resolve on this server.
	$refused = new WP_Error( 'unsafe_url', __( 'This address cannot be checked: it could not be resolved, or it points to a private or reserved network address.' ) );

	$ips = array();
	if ( $is_ip ) {
		$ips[] = $host_plain;
	} else {
		// PHP's resolver functions cannot be given a timeout: each lookup can block
		// for as long as the system resolver allows (resolv.conf "timeout" x
		// "attempts" x name servers). So look up only while the run has time left,
		// and do a second lookup (hosts file, other resolvers) only when DNS gave
		// nothing. The connection is pinned to the address checked here, so
		// addresses from other sources cannot be used behind our back.
		if ( XML_RPC_Validator_HTTP::remaining() < 1 ) {
			return new WP_Error( 'time_budget_exceeded', __( 'The check took too long and was stopped. The site may be slow or unreachable.' ) );
		}
		$records = @dns_get_record( $host_plain, DNS_A | DNS_AAAA ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
		if ( is_array( $records ) ) {
			foreach ( $records as $record ) {
				if ( ! empty( $record['ip'] ) ) {
					$ips[] = $record['ip'];
				}
				if ( ! empty( $record['ipv6'] ) ) {
					$ips[] = $record['ipv6'];
				}
			}
		}
		if ( empty( $ips ) && XML_RPC_Validator_HTTP::remaining() >= 1 ) {
			$v4 = @gethostbynamel( $host_plain ); // phpcs:ignore WordPress.PHP.NoSilencedErrors
			if ( is_array( $v4 ) ) {
				$ips = $v4;
			}
		}
	}
	$ips = array_values( array_unique( $ips ) );
	if ( empty( $ips ) ) {
		return $refused;
	}

	if ( ! in_array( $host_plain, xml_rpc_validator_allowed_internal_hosts(), true ) ) {
		foreach ( $ips as $ip ) {
			if ( ! xml_rpc_validator_ip_is_public( $ip ) ) {
				return $refused;
			}
		}
	}

	// Prefer an IPv4 address for pinning; it is the most widely routable.
	$pin = $ips[0];
	foreach ( $ips as $ip ) {
		if ( filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) ) {
			$pin = $ip;
			break;
		}
	}

	return array(
		'url'    => $url, // same URL, with an IDN host converted to punycode
		'scheme' => $scheme,
		'host'   => $host,
		'port'   => $port,
		'ip'     => $pin,
		'ips'    => $ips,
	);
}

/**
 * Backwards-compatible check: true when the URL may be fetched, else WP_Error.
 */
function xml_rpc_validator_is_safe_url( $url ) {
	$target = xml_rpc_validator_resolve_url( $url );
	return is_wp_error( $target ) ? $target : true;
}

/**
 * Resolve a (possibly relative) URL found in a response against the URL it came from.
 *
 * WP_Http::make_absolute_url() is not used: it never returns for "a../b". The
 * text of $maybe_relative stays as it is, "../" and "#" included: a password in it
 * would not be recognised after a change. The request library resolves "../".
 */
function xml_rpc_validator_make_absolute_url( $maybe_relative, $base_url ) {
	$url  = trim( (string) $maybe_relative );
	$base = wp_parse_url( $base_url );
	if ( '' === $url ) {
		return $base_url;
	}
	if ( preg_match( '#^[a-z][a-z0-9+.\-]*:#i', $url ) || empty( $base['scheme'] ) || empty( $base['host'] ) ) {
		return $url;
	}
	if ( 0 === strpos( $url, '//' ) ) {
		return $base['scheme'] . ':' . $url;
	}
	$path = isset( $base['path'] ) ? $base['path'] : '/';
	if ( '/' === $url[0] ) {
		$path = '';
	} elseif ( '?' !== $url[0] && '#' !== $url[0] ) {
		$path = substr( $path, 0, (int) strrpos( $path, '/' ) + 1 );
	}
	return $base['scheme'] . '://' . $base['host'] . ( isset( $base['port'] ) ? ':' . $base['port'] : '' ) . $path . $url;
}

/**
 * True when $url belongs to the same site as $origin: the same host (ignoring a
 * leading "www."), or one is a subdomain of the other, and the connection is not
 * downgraded from https to http. Used to decide where HTTP Basic credentials go.
 */
function xml_rpc_validator_same_site( $origin, $url ) {
	$a = wp_parse_url( (string) $origin );
	$b = wp_parse_url( (string) $url );
	if ( empty( $a['host'] ) || empty( $b['host'] ) ) {
		return false;
	}
	$scheme_a = isset( $a['scheme'] ) ? strtolower( $a['scheme'] ) : '';
	$scheme_b = isset( $b['scheme'] ) ? strtolower( $b['scheme'] ) : '';
	if ( 'https' === $scheme_a && 'https' !== $scheme_b ) {
		return false;
	}
	$host_a = strtolower( rtrim( trim( $a['host'], '[]' ), '.' ) );
	$host_b = strtolower( rtrim( trim( $b['host'], '[]' ), '.' ) );
	if ( $host_a === $host_b ) {
		return true;
	}
	// "www.example.com" and "example.com" are one site. The apex of a www host
	// is the party that controls it (for "www.github.io" that is github.io's
	// operator), never an unrelated tenant, and "www.com" does not trust "com".
	if ( 'www.' . $host_b === $host_a && false !== strpos( $host_b, '.' ) ) {
		return true;
	}
	// Otherwise only subdomains of the host exactly as entered. "www." is not
	// removed first: "www.github.io" must not trust "attacker.github.io".
	if ( filter_var( $host_a, FILTER_VALIDATE_IP ) ) {
		return false;
	}
	$suffix = '.' . $host_a;
	return strlen( $host_b ) > strlen( $suffix ) && substr( $host_b, -strlen( $suffix ) ) === $suffix;
}

/**
 * Convert an international host name to punycode the way browsers and
 * registries do (UTS #46 non-transitional: "faß.de" stays xn--fa-hia.de and is
 * not turned into the different domain "fass.de"). False when that is not
 * possible here (no intl extension) or the name is invalid.
 */
function xml_rpc_validator_idn_to_ascii( $host ) {
	if ( ! function_exists( 'idn_to_ascii' ) || ! defined( 'INTL_IDNA_VARIANT_UTS46' ) || ! defined( 'IDNA_NONTRANSITIONAL_TO_ASCII' ) ) {
		return false;
	}
	$flags = IDNA_NONTRANSITIONAL_TO_ASCII | IDNA_USE_STD3_RULES | IDNA_CHECK_BIDI | IDNA_CHECK_CONTEXTJ;
	$ascii = idn_to_ascii( (string) $host, $flags, INTL_IDNA_VARIANT_UTS46 );
	return is_string( $ascii ) && '' !== $ascii ? strtolower( $ascii ) : false;
}

/**
 * True for character encodings in which every ASCII byte means that ASCII
 * character and no state changes its meaning, so a byte search for
 * "<!DOCTYPE" sees what the XML parser will see. Stateful (ISO-2022-*, HZ,
 * UTF-7), 16/32-bit and EBCDIC encodings are refused.
 */
function xml_rpc_validator_encoding_is_ascii_compatible( $name ) {
	$name = strtolower( trim( (string) $name ) );
	return (bool) preg_match(
		'/^(utf-?8|(us-)?ascii|iso[-_]?8859-(1[0-6]?|[2-9])|latin-?([1-9]|10)|(windows|cp)-?125[0-8]|windows-874|tis-?620|koi8-[ru]|shift[-_]jis|sjis|cp932|windows-31j|euc-(jp|kr|cn)|gb2312|gbk|gb18030|big5)$/',
		$name
	);
}

/**
 * True when an XML body can be parsed without a DTD sneaking past the checks.
 * Refuses: anything before the first "<" (other than one UTF-8 byte-order
 * mark), control characters XML does not allow (this includes NUL, so UTF-16
 * and UTF-32, and the escape and shift bytes of stateful encodings), any DTD,
 * and an element with more than 20 attributes: replies have a few at most, and
 * thousands keep the parser busy for minutes. With $check_encoding, also refuses
 * a declared encoding that is not ASCII-compatible (see above).
 */
function xml_rpc_validator_xml_is_plain( $body, $check_encoding = true ) {
	$body = (string) $body;
	if ( 0 === strpos( $body, "\xEF\xBB\xBF" ) ) {
		$body = (string) substr( $body, 3 );
	}
	if ( '' === $body || '<' !== $body[0] || preg_match( '/[\x00-\x08\x0B\x0C\x0E-\x1F]/', $body ) ) {
		return false;
	}
	if ( $check_encoding && preg_match( '/^<\?xml[^>]*\bencoding\s*=\s*["\']([^"\']*)["\']/i', $body, $m ) && ! xml_rpc_validator_encoding_is_ascii_compatible( $m[1] ) ) {
		return false;
	}
	// "<" cannot be in an attribute, so each search ends at the next one.
	if ( 0 !== preg_match( '/<[^<>"\'!?\/][^<>"\']*+(?:(?:"[^<"]*+"|\'[^<\']*+\')[^<>"\']*+){21}/', $body ) ) {
		return false;
	}
	return ! preg_match( '/<!\s*(DOCTYPE|ENTITY)/i', $body );
}

/* ------------------------------------------------------------------------- *
 * Endpoint tokens: the AJAX deep test and step 2 only accept XML-RPC URLs that
 * this server produced earlier in the same flow.
 * ------------------------------------------------------------------------- */

function xml_rpc_validator_endpoint_token( $url, $bucket = null ) {
	if ( null === $bucket ) {
		$bucket = (int) floor( time() / HOUR_IN_SECONDS );
	}
	return hash_hmac( 'sha256', 'xml-rpc-validator-endpoint|' . $bucket . '|' . (string) $url, wp_salt( 'nonce' ) );
}

function xml_rpc_validator_endpoint_token_valid( $url, $token ) {
	if ( ! is_string( $token ) || '' === $token || '' === (string) $url ) {
		return false;
	}
	$now = (int) floor( time() / HOUR_IN_SECONDS );
	foreach ( array( $now, $now - 1 ) as $bucket ) {
		if ( hash_equals( xml_rpc_validator_endpoint_token( $url, $bucket ), $token ) ) {
			return true;
		}
	}
	return false;
}

/* ------------------------------------------------------------------------- *
 * Outbound HTTP
 * ------------------------------------------------------------------------- */

final class XML_RPC_Validator_HTTP {

	private static $started    = null;
	private static $pin        = null;
	private static $allow_host = null;
	private static $curl_used  = false;
	private static $direct     = true;
	private static $handle     = null;
	private static $enforced   = array();
	private static $trace      = array();

	/** Most bytes and lines of headers that are read for one request. */
	const MAX_HEAD_BYTES = 65536;
	const MAX_HEAD_LINES = 500;

	/**
	 * For all requests of one check together: most reports of progress by curl, which
	 * reads at most a few KB between two of them, and most parts of bodies.
	 */
	const MAX_ROUNDS = 20000;
	const MAX_PARTS  = 60000;

	/** Seconds of processor time for one check. A normal one needs a tenth of a second. */
	const MAX_CPU_SECONDS = 3;

	private static $cpu_start = 0;

	private static $head       = '';    // the headers of the reply, as they arrive
	private static $head_done  = false; // the empty line after them was seen
	private static $head_bytes = 0;     // all of them, with interim replies and trailers
	private static $head_lines = 0;
	private static $layers     = 0;     // layers of compression that the headers have named so far
	private static $in_layers  = false; // whether the last header names them, so that a folded line can add more
	private static $body       = '';
	private static $rounds     = 0;
	private static $parts      = 0;
	private static $stopped    = '';    // why the transfer was stopped: body, size, packed or cpu

	/** Start the time budget for this incoming request (idempotent). */
	public static function start_run() {
		if ( null === self::$started ) {
			self::$started   = microtime( true );
			self::$cpu_start = self::cpu_seconds();
		}
	}

	/** Processor time of this process so far, or 0 when it cannot be told or is shared with other requests. */
	private static function cpu_seconds() {
		$used = ! PHP_ZTS && function_exists( 'getrusage' ) ? getrusage() : false;
		return $used ? $used['ru_utime.tv_sec'] + $used['ru_stime.tv_sec'] + ( $used['ru_utime.tv_usec'] + $used['ru_stime.tv_usec'] ) / 1000000 : 0;
	}

	private static function is_cpu_used_up() {
		return self::cpu_seconds() - self::$cpu_start > self::MAX_CPU_SECONDS;
	}

	/** Whether the replies of this check came in more pieces than any normal site sends. */
	private static function is_too_much() {
		return self::$rounds > self::MAX_ROUNDS || self::$parts > self::MAX_PARTS;
	}

	/** Seconds of outbound work allowed per incoming request. */
	public static function budget() {
		return max( 1.0, (float) apply_filters( 'xml_rpc_validator_time_budget', XMLRPC_VALIDATOR_TIME_BUDGET ) );
	}

	public static function remaining() {
		self::start_run();
		return self::budget() - ( microtime( true ) - self::$started );
	}

	/** One line of text for each request made so far, for the report. */
	public static function trace() {
		return self::$trace;
	}

	private static function remember( $url, $args, $response, $seconds ) {
		if ( count( self::$trace ) >= 20 ) {
			return;
		}
		$line = ( isset( $args['method'] ) ? $args['method'] : 'GET' ) . ' ' . XML_RPC_Validator_Diagnosis::line( $url, 300 ) . ' -> ';
		if ( is_wp_error( $response ) ) {
			$line .= XML_RPC_Validator_Diagnosis::message( $response, 300 );
		} else {
			$line .= (int) wp_remote_retrieve_response_code( $response ) . ' ' . XML_RPC_Validator_Diagnosis::line( wp_remote_retrieve_response_message( $response ), 100 );
		}
		$line .= ' (' . number_format( $seconds, 2, '.', '' ) . ' s)';
		foreach ( array( 'server', 'content-type', 'cf-ray', 'cf-mitigated', 'location' ) as $name ) {
			$value = is_wp_error( $response ) ? '' : XML_RPC_Validator_Diagnosis::line( xml_rpc_validator_header_value( $response, $name ), 200 );
			if ( '' !== $value ) {
				$line .= "\n   " . $name . ': ' . $value;
			}
		}
		self::$trace[] = $line;
	}

	/**
	 * Make one outbound request and remember it for the report.
	 *
	 * @return array|WP_Error WP_Http response or error.
	 */
	public static function request( $url, $args = array() ) {
		$start    = microtime( true );
		$response = self::send( $url, $args );
		self::remember( $url, $args, $response, microtime( true ) - $start );
		return $response;
	}

	/**
	 * Make one outbound request. Never follows redirects itself (callers that
	 * want redirects re-check every hop), connects only to the address that was
	 * checked, caps size and time, and marks the request so another validator
	 * receiving it refuses to run.
	 *
	 * @return array|WP_Error WP_Http response or error.
	 */
	private static function send( $url, $args ) {
		$too_long = new WP_Error( 'time_budget_exceeded', __( 'The check took too long and was stopped. The site may be slow or unreachable.' ) );
		if ( self::remaining() < 1 || self::is_cpu_used_up() || self::is_too_much() ) {
			return $too_long;
		}
		// Without curl the connection cannot be pinned to the checked address.
		if ( ! function_exists( 'curl_init' ) || ! function_exists( 'curl_exec' ) || ! function_exists( 'curl_version' ) || ! defined( 'CURLOPT_RESOLVE' ) || ! self::curl_transport_class() ) {
			return new WP_Error( 'transport_unavailable', __( 'This server cannot run the validator safely: the PHP curl extension is required.' ) );
		}

		$target = xml_rpc_validator_resolve_url( $url );
		if ( is_wp_error( $target ) ) {
			return $target;
		}
		$url = $target['url'];

		// Requests would quietly switch to another transport (no pinning) when curl
		// cannot do TLS; the transport is forced to curl below, so refuse up front.
		$curl_info = curl_version();
		if ( 'https' === $target['scheme'] && ! ( is_array( $curl_info ) && defined( 'CURL_VERSION_SSL' ) && ( $curl_info['features'] & CURL_VERSION_SSL ) ) ) {
			return new WP_Error( 'tls_unavailable', __( 'This server cannot check HTTPS sites: its PHP curl extension has no TLS support.' ) );
		}

		// Through a proxy the proxy resolves the name, so the check would not hold.
		$use_proxy = false;
		if ( class_exists( 'WP_HTTP_Proxy' ) ) {
			$proxy     = new WP_HTTP_Proxy();
			$use_proxy = $proxy->is_enabled() && $proxy->send_through_proxy( $url );
		}
		if ( $use_proxy && ! apply_filters( 'xml_rpc_validator_allow_proxy', false ) ) {
			return new WP_Error( 'proxy_in_use', __( 'This server sends outbound requests through a proxy, so the validator cannot check sites safely.' ) );
		}

		$remaining = self::remaining(); // DNS time above counts against the budget
		if ( $remaining < 1 ) {
			return $too_long;
		}
		$timeout   = max( 1.0, min( (float) apply_filters( 'xml_rpc_validator_request_timeout', XMLRPC_VALIDATOR_HTTP_TIMEOUT ), $remaining ) );

		$args            = is_array( $args ) ? $args : array();
		$args['headers'] = isset( $args['headers'] ) && is_array( $args['headers'] ) ? $args['headers'] : array();
		$args['headers'][ XMLRPC_VALIDATOR_LOOP_HEADER ] = '1';
		self::$enforced = array(
			'timeout'             => $timeout,
			'redirection'         => 0,
			'reject_unsafe_urls'  => true,
			'limit_response_size' => XMLRPC_VALIDATOR_MAX_RESPONSE_BYTES,
			'stream'              => false,
			'filename'            => null,
		);
		$args = array_merge( $args, self::$enforced );

		$host_plain       = rtrim( $target['host'], '.' );
		self::$direct     = ! $use_proxy;
		self::$pin        = ( $use_proxy || filter_var( $host_plain, FILTER_VALIDATE_IP ) ) ? null : $target;
		self::$allow_host = in_array( $host_plain, xml_rpc_validator_allowed_internal_hosts(), true ) ? $host_plain : null;
		self::$curl_used  = false;
		self::$handle     = null;
		self::$head       = '';
		self::$head_done  = false;
		self::$head_bytes = 0;
		self::$head_lines = 0;
		self::$layers     = 0;
		self::$in_layers  = false;
		self::$body       = '';
		self::$stopped    = '';

		add_filter( 'http_request_args', array( __CLASS__, 'enforce_args' ), PHP_INT_MAX, 1 );
		add_action( 'requests-requests.before_request', array( __CLASS__, 'on_before_request' ), PHP_INT_MAX, 5 );
		add_action( 'http_api_curl', array( __CLASS__, 'on_curl' ), PHP_INT_MAX, 1 );
		add_action( 'requests-curl.after_send', array( __CLASS__, 'on_after_send' ), 10, 0 );
		add_action( 'requests-requests.before_parse', array( __CLASS__, 'on_before_parse' ), 10, 1 );
		add_filter( 'http_request_host_is_external', array( __CLASS__, 'on_host_is_external' ), 10, 2 );
		try {
			$http     = new WP_Http();
			$response = $http->request( $url, $args );
		} catch ( Throwable $e ) {
			$response = new WP_Error( 'http_request_failed', $e->getMessage() );
		} finally {
			remove_filter( 'http_request_args', array( __CLASS__, 'enforce_args' ), PHP_INT_MAX );
			remove_action( 'requests-requests.before_request', array( __CLASS__, 'on_before_request' ), PHP_INT_MAX );
			remove_action( 'http_api_curl', array( __CLASS__, 'on_curl' ), PHP_INT_MAX );
			remove_action( 'requests-curl.after_send', array( __CLASS__, 'on_after_send' ), 10 );
			remove_action( 'requests-requests.before_parse', array( __CLASS__, 'on_before_parse' ), 10 );
			remove_filter( 'http_request_host_is_external', array( __CLASS__, 'on_host_is_external' ), 10 );
			self::$pin        = null;
			self::$direct     = true;
			self::$allow_host = null;
			self::$handle     = null;
			self::$head       = '';
			self::$body       = '';
		}

		if ( 'size' === self::$stopped ) {
			return new WP_Error( 'reply_too_large', __( 'The site sent more than the validator reads.' ) );
		}
		if ( 'cpu' === self::$stopped ) {
			return $too_long;
		}
		if ( ! is_wp_error( $response ) && ! self::$curl_used ) {
			return new WP_Error( 'transport_unavailable', __( 'This server cannot run the validator safely: the request did not go through curl.' ) );
		}
		return $response;
	}

	/** The Requests curl transport class for this WordPress version, or '' if none. */
	private static function curl_transport_class() {
		foreach ( array( 'WpOrg\\Requests\\Transport\\Curl', 'Requests_Transport_cURL' ) as $class ) {
			if ( class_exists( $class ) ) {
				return $class;
			}
		}
		return '';
	}

	/**
	 * Use the curl transport, whatever Requests would pick: other transports
	 * resolve the host themselves, so the connection could not be pinned.
	 */
	public static function on_before_request( $url, $headers, $data, $type, &$options ) {
		if ( ! is_array( $options ) ) {
			return;
		}
		// Match the running library: another plugin may load the other Requests major version.
		$v2    = isset( $options['hooks'] ) && $options['hooks'] instanceof \WpOrg\Requests\HookManager;
		$class = $v2 ? 'WpOrg\\Requests\\Transport\\Curl' : 'Requests_Transport_cURL';
		if ( class_exists( $class ) ) {
			$options['transport'] = $class;
		}
	}

	/** Re-apply the safety arguments after every other http_request_args filter. */
	public static function enforce_args( $args ) {
		$args = is_array( $args ) ? array_merge( $args, self::$enforced ) : self::$enforced;
		if ( ! isset( $args['headers'] ) || ! is_array( $args['headers'] ) ) {
			$args['headers'] = array();
		}
		$args['headers'][ XMLRPC_VALIDATOR_LOOP_HEADER ] = '1';
		return $args;
	}

	/** Connect only to the checked address, only over HTTP(S), never via an environment proxy. */
	public static function on_curl( $handle ) {
		self::$curl_used = true;
		self::$handle    = $handle;
		// Requests has no limit for headers, and goes on downloading and unpacking
		// after its limit for the body. on_before_parse() hands it what these collect.
		curl_setopt( $handle, CURLOPT_HEADERFUNCTION, array( __CLASS__, 'on_head' ) );
		curl_setopt( $handle, CURLOPT_WRITEFUNCTION, array( __CLASS__, 'on_body' ) );
		curl_setopt( $handle, CURLOPT_PROGRESSFUNCTION, array( __CLASS__, 'on_progress' ) );
		curl_setopt( $handle, CURLOPT_NOPROGRESS, false );
		if ( defined( 'CURLOPT_PROTOCOLS' ) && defined( 'CURLPROTO_HTTP' ) && defined( 'CURLPROTO_HTTPS' ) ) {
			curl_setopt( $handle, CURLOPT_PROTOCOLS, CURLPROTO_HTTP | CURLPROTO_HTTPS );
		}
		if ( self::$direct ) {
			curl_setopt( $handle, CURLOPT_PROXY, '' ); // ignore http_proxy, ALL_PROXY & co. from the environment
		}
		if ( self::$pin ) {
			$ip = self::$pin['ip'];
			if ( false !== strpos( $ip, ':' ) ) {
				$ip = '[' . $ip . ']';
			}
			curl_setopt( $handle, CURLOPT_RESOLVE, array( self::$pin['host'] . ':' . self::$pin['port'] . ':' . $ip ) );
			if ( defined( 'CURLOPT_CONNECT_TO' ) ) {
				// Whatever host string curl ends up with, connect to the checked address.
				curl_setopt( $handle, CURLOPT_CONNECT_TO, array( '::' . $ip . ':' . self::$pin['port'] ) );
			}
		}
	}

	/** One header line. Any other result than its length makes curl stop. */
	public static function on_head( $handle, $line ) {
		self::$head_bytes += strlen( $line );
		self::$head_lines++;
		if ( self::$head_bytes > self::MAX_HEAD_BYTES || self::$head_lines > self::MAX_HEAD_LINES ) {
			self::$stopped = 'size';
			return 0;
		}
		if ( self::is_packed_twice( $line ) ) {
			self::$stopped = 'packed'; // 1 KB can keep curl busy for minutes, and nobody needs this
			return 0;
		}
		if ( self::$head_done ) {
			if ( '' !== self::$body || 0 !== strncasecmp( $line, 'HTTP/', 5 ) ) {
				return strlen( $line ); // a trailer: nothing here needs it
			}
			self::$head      = ''; // what came before was an interim reply, such as "100 Continue"
			self::$head_done = false;
		}
		self::$head .= $line;
		// For curl, the headers end at any line that starts with a line break character.
		self::$head_done = 0 !== strspn( $line, "\r\n", 0, 1 );
		return strlen( $line );
	}

	/**
	 * Whether the headers so far name more than one layer of compression. This looks at
	 * every line, wherever it is: when the headers end, curl starts to unpack at once.
	 */
	private static function is_packed_twice( $line ) {
		if ( 0 === strspn( $line, " \t", 0, 1 ) ) {
			self::$in_layers = 1 === preg_match( '/^(?:content|transfer)-encoding[ \t]*:/i', $line );
			$line            = self::$in_layers ? (string) substr( strstr( $line, ':' ), 1 ) : '';
		}
		if ( self::$in_layers ) {
			$names         = array_map( 'trim', explode( ',', strtolower( $line ) ) );
			self::$layers += count( array_diff( $names, array( '', 'chunked', 'identity', 'none' ) ) );
		}
		return self::$layers > 1;
	}

	/**
	 * Called by curl again and again during the transfer. The limits in on_head()
	 * and on_body() do not see everything: a compressed file can unpack to nothing,
	 * and between the chunks of a body a site can send as much as it likes.
	 */
	public static function on_progress( $handle, $size, $received ) {
		self::$rounds++;
		if ( '' === self::$stopped && ( self::is_too_much() || $received > 2 * self::$enforced['limit_response_size'] ) ) {
			self::$stopped = 'size';
		} elseif ( '' === self::$stopped && self::is_cpu_used_up() ) {
			self::$stopped = 'cpu';
		}
		return '' === self::$stopped ? 0 : 1; // 1 makes curl stop
	}

	/** A part of the body, already unpacked by curl. */
	public static function on_body( $handle, $data ) {
		self::$parts++;
		$room = self::$enforced['limit_response_size'] - strlen( self::$body );
		if ( strlen( $data ) <= $room ) {
			self::$body .= $data;
			return strlen( $data );
		}
		self::$body   .= substr( $data, 0, $room );
		self::$stopped = 'body';
		return 0; // without this, a small file could unpack to many gigabytes
	}

	/**
	 * Report a failed transfer with curl's own error. Stopping here also keeps
	 * Requests from sending the request a second time after some errors, which
	 * could double the time limit. (Do not call curl_setopt() on the handle
	 * before reading the error: PHP then clears it.)
	 */
	public static function on_after_send() {
		if ( self::$handle && 'body' === self::$stopped ) {
			curl_setopt( self::$handle, CURLOPT_TIMEOUT, 1 ); // on_body() caused the error: clear it, and use what has arrived
		}
		if ( 'packed' === self::$stopped ) {
			throw new Exception( 'cURL error 61: The reply is compressed more than once.' );
		}
		$number = self::$handle ? curl_errno( self::$handle ) : 0;
		if ( $number ) {
			throw new Exception( 'cURL error ' . $number . ': ' . curl_error( self::$handle ) );
		}
	}

	/**
	 * Hand the collected reply to Requests, without the headers that would make it
	 * do slow or unlimited work: curl has already removed the chunks and one layer
	 * of compression, so Requests must not do that again, and nothing here uses
	 * cookies. The lines are split exactly as Requests::parse_response() does it
	 * (bare LF line breaks and folded lines included).
	 */
	public static function on_before_parse( &$raw ) {
		if ( ! self::$curl_used ) {
			return;
		}
		$head = rtrim( str_replace( "\r\n", "\n", self::$head ), "\n" );
		if ( '' === $head ) {
			throw new Exception( 'Missing header/body separator' ); // not HTTP, or only its oldest version
		}
		if ( ! self::$head_done ) {
			throw new Exception( 'cURL error 52: The connection was closed before the end of the headers.' ); // curl does not see this as an error
		}
		$kept = array();
		foreach ( explode( "\n", preg_replace( '/\n[ \t]/', ' ', $head ) ) as $line ) {
			$name = strtolower( trim( strstr( $line, ':', true ) ) );
			if ( $kept && '' === $name ) {
				continue; // not a header: Requests would log a PHP warning for each
			}
			if ( ! in_array( $name, array( 'content-encoding', 'transfer-encoding', 'set-cookie' ), true ) ) {
				$kept[] = $line;
			}
		}
		$raw = implode( "\r\n", $kept ) . "\r\n\r\n" . self::$body;
	}

	/** Let WordPress's own unsafe-URL check accept an admin-allowed internal host. */
	public static function on_host_is_external( $external, $host ) {
		if ( self::$allow_host && strtolower( rtrim( (string) $host, '.' ) ) === self::$allow_host ) {
			return true;
		}
		return $external;
	}
}

/* ------------------------------------------------------------------------- *
 * Rate limits and concurrency (public-mode abuse controls)
 * ------------------------------------------------------------------------- */

final class XML_RPC_Validator_Limits {

	private static $held = array();
	private static $shutdown_registered = false;

	/**
	 * The visitor's IP. Behind a reverse proxy or CDN every visitor shares the
	 * proxy's address; use the xml_rpc_validator_client_ip filter to return the
	 * real client IP from a header your proxy sets and that clients cannot spoof.
	 */
	public static function client_ip() {
		$ip = isset( $_SERVER['REMOTE_ADDR'] ) ? (string) $_SERVER['REMOTE_ADDR'] : '';
		return (string) apply_filters( 'xml_rpc_validator_client_ip', $ip );
	}

	/**
	 * Rate-limit identity for the visitor: the IPv4 address, or the /64 prefix
	 * for IPv6 (one end user normally controls a whole /64).
	 */
	public static function client_key() {
		$ip  = self::client_ip();
		$bin = filter_var( $ip, FILTER_VALIDATE_IP ) ? inet_pton( $ip ) : false;
		if ( false === $bin || 16 !== strlen( $bin ) ) {
			return $ip;
		}
		if ( 0 === strpos( bin2hex( $bin ), '00000000000000000000ffff' ) ) {
			return inet_ntop( substr( $bin, 12 ) ); // IPv4-mapped: count the IPv4 address
		}
		return inet_ntop( substr( $bin, 0, 8 ) . str_repeat( "\0", 8 ) ) . '/64';
	}

	/** Rate-limit identity for a target site: its host, lower-case, without "www." or a trailing dot. */
	public static function target_key( $url ) {
		$host = strtolower( trim( (string) wp_parse_url( (string) $url, PHP_URL_HOST ), '[]' ) );
		// Spell the host the way it is connected to: punycode for international
		// names ("ｅｘａｍｐｌｅ。com" is example.com), one form per IP address.
		if ( preg_match( '/[^\x21-\x7e]/', $host ) ) {
			$ascii = xml_rpc_validator_idn_to_ascii( $host );
			if ( false !== $ascii ) {
				$host = $ascii;
			}
		}
		$host = rtrim( $host, '.' );
		$bin  = filter_var( $host, FILTER_VALIDATE_IP ) ? inet_pton( $host ) : false;
		if ( false !== $bin ) {
			$host = ( 16 === strlen( $bin ) && 0 === strpos( bin2hex( $bin ), '00000000000000000000ffff' ) ) ? inet_ntop( substr( $bin, 12 ) ) : inet_ntop( $bin );
		}
		return preg_replace( '/^www\./', '', $host );
	}

	public static function settings() {
		$defaults = array(
			'check_max'     => 10,   // step-1 checks per visitor IP ...
			'check_window'  => 600,  // ... per 10 minutes
			'login_max'     => 60,   // credentialed calls (step 2 + each deep-test call) per visitor IP ...
			'login_window'  => 600,  // ... per 10 minutes
			'target_max'    => 120,  // credentialed calls to one target host, from all visitors ...
			'target_window' => 3600, // ... per hour
			'global_max'    => 1200, // all checks and credentialed calls site-wide ...
			'global_window' => 600,  // ... per 10 minutes (bounds total relay volume and counter rows)
			'concurrency'   => 4,    // validations running at the same time, site-wide (0 = no limit)
			'slot_ttl'      => (int) ceil( XML_RPC_Validator_HTTP::budget() ) + 120, // + a DNS lookup stalled at the system resolver's limit
		);
		$settings = apply_filters( 'xml_rpc_validator_rate_limits', $defaults );
		return wp_parse_args( is_array( $settings ) ? $settings : array(), $defaults );
	}

	/**
	 * Count one use of $bucket ('check', 'login' or 'target') for $key.
	 * A max of 0 or less disables that limit.
	 *
	 * @return true|WP_Error
	 */
	/** Limit, window and the current window's counter name for a bucket and key (null when the limit is off). */
	private static function counter( $bucket, $key ) {
		$s      = self::settings();
		$max    = isset( $s[ $bucket . '_max' ] ) ? (int) $s[ $bucket . '_max' ] : 0;
		$window = max( 1, isset( $s[ $bucket . '_window' ] ) ? (int) $s[ $bucket . '_window' ] : 600 );
		if ( $max <= 0 ) {
			return null;
		}
		$hash = md5( $bucket . '|' . strtolower( (string) $key ) );
		// Fixed windows; each key gets its own offset so boundaries are spread out.
		$offset = hexdec( substr( $hash, 0, 6 ) ) % $window;
		$end    = ( (int) floor( ( time() + $offset ) / $window ) + 1 ) * $window - $offset;
		// Window end first, fixed width: expired counters form one range of the
		// option_name index and can be deleted in a single statement.
		return array(
			'max'  => $max,
			'name' => 'xrv_rl_' . sprintf( '%010d', $end ) . '_' . substr( $hash, 0, 24 ),
		);
	}

	private static function limited( $bucket ) {
		$messages = array(
			'check'  => __( 'Too many checks from your network. Please wait a few minutes and try again.' ),
			'login'  => __( 'Too many sign-in tests from your network. Please wait a few minutes and try again.' ),
			'target' => __( 'This site has been tested too many times recently. Please try again later.' ),
			'global' => __( 'The validator is very busy right now. Please try again in a few minutes.' ),
		);
		return new WP_Error( 'rate_limited', isset( $messages[ $bucket ] ) ? $messages[ $bucket ] : $messages['check'] );
	}

	/** True when this bucket's counter is used up for the current window (read only). */
	public static function exhausted( $bucket, $key ) {
		global $wpdb;
		$c = self::counter( $bucket, $key );
		if ( null === $c ) {
			return false;
		}
		$value = $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s", $c['name'] ) );
		return null !== $value && (int) $value >= $c['max'];
	}

	/**
	 * Count one request against each bucket. First a read-only check of every
	 * bucket: a request that would be refused creates no counter rows (so a used
	 * up site-wide or per-target allowance cannot be used to fill the options
	 * table with one row per visitor). Then the per-visitor and per-target
	 * counters, and the site-wide one last, so requests turned away by their own
	 * limit do not use up everyone's allowance.
	 *
	 * @param array $limits bucket => key.
	 * @return true|WP_Error
	 */
	public static function admit( $limits ) {
		$global = null;
		if ( isset( $limits['global'] ) ) {
			$global = $limits['global'];
			unset( $limits['global'] );
		}
		$all = null === $global ? $limits : array( 'global' => $global ) + $limits;
		foreach ( $all as $bucket => $key ) {
			if ( self::exhausted( $bucket, $key ) ) {
				return self::limited( $bucket );
			}
		}
		foreach ( $limits as $bucket => $key ) {
			$hit = self::hit( $bucket, $key );
			if ( is_wp_error( $hit ) ) {
				return $hit;
			}
		}
		return null === $global ? true : self::hit( 'global', $global );
	}

	public static function hit( $bucket, $key ) {
		global $wpdb;
		$c = self::counter( $bucket, $key );
		if ( null === $c ) {
			return true;
		}
		// Two single statements, each atomic in the database: create the counter,
		// then add one only while it is below the limit. Concurrent requests cannot
		// both take the last unit, and no increment is lost.
		$wpdb->query( $wpdb->prepare( "INSERT IGNORE INTO {$wpdb->options} (option_name, option_value, autoload) VALUES (%s, '0', 'no')", $c['name'] ) );
		$updated = $wpdb->query( $wpdb->prepare( "UPDATE {$wpdb->options} SET option_value = option_value + 1 WHERE option_name = %s AND option_value + 0 < %d", $c['name'], $c['max'] ) );

		if ( 1 === wp_rand( 1, 50 ) && function_exists( 'xml_rpc_validator_delete_expired_counters' ) ) {
			xml_rpc_validator_delete_expired_counters();
		}
		if ( false === $updated ) {
			return new WP_Error( 'busy', __( 'The validator is busy right now. Please try again in a minute.' ) );
		}
		return 1 === (int) $updated ? true : self::limited( $bucket );
	}

	/**
	 * Take one of the site-wide validation slots. Each slot is an options row
	 * created with INSERT IGNORE, so two requests can never hold the same slot.
	 * Slots are released at shutdown and expire after slot_ttl seconds.
	 *
	 * @return true|WP_Error
	 */
	public static function acquire_slot() {
		global $wpdb;
		$s = self::settings();
		if ( (int) $s['concurrency'] <= 0 ) {
			return true; // limit disabled
		}
		$max = (int) $s['concurrency'];
		$ttl = max( 30, (int) $s['slot_ttl'] );
		$now = time();

		for ( $i = 0; $i < $max; $i++ ) {
			$name  = 'xrv_slot_' . $i;
			$value = ( $now + $ttl ) . ':' . wp_generate_password( 12, false );
			if ( self::insert_slot( $name, $value ) ) {
				return self::hold( $name, $value );
			}
			$current = $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s", $name ) );
			if ( is_string( $current ) && (int) $current < $now ) {
				$wpdb->delete( $wpdb->options, array( 'option_name' => $name, 'option_value' => $current ) );
				if ( self::insert_slot( $name, $value ) ) {
					return self::hold( $name, $value );
				}
			}
		}
		return new WP_Error( 'busy', __( 'The validator is busy right now. Please try again in a minute.' ) );
	}

	private static function insert_slot( $name, $value ) {
		global $wpdb;
		$rows = $wpdb->query( $wpdb->prepare( "INSERT IGNORE INTO {$wpdb->options} (option_name, option_value, autoload) VALUES (%s, %s, 'no')", $name, $value ) );
		return 1 === (int) $rows;
	}

	private static function hold( $name, $value ) {
		self::$held[ $name ] = $value;
		if ( ! self::$shutdown_registered ) {
			self::$shutdown_registered = true;
			// Before WordPress sends the page that is still in the output buffer
			// (wp_ob_end_flush_all): when the visitor has gone, PHP stops there and
			// skips every later shutdown function.
			add_action( 'shutdown', array( __CLASS__, 'release_slots' ), PHP_INT_MIN );
			register_shutdown_function( array( __CLASS__, 'release_slots' ) );
		}
		return true;
	}

	public static function release_slots() {
		global $wpdb;
		foreach ( self::$held as $name => $value ) {
			$wpdb->delete( $wpdb->options, array( 'option_name' => $name, 'option_value' => $value ) );
		}
		self::$held = array();
	}
}

/* ------------------------------------------------------------------------- *
 * Logging and error rendering
 * ------------------------------------------------------------------------- */

class xml_rpc_validator_utils {

	const MAX_BUFFER = 524288; // total log size sent to the browser
	const MAX_ENTRY  = 32768;  // largest single log entry
	const MAX_REDACT = 65536;  // most text that redact() searches; the page never shows more of one text

	const MAX_REDACT_SECONDS = 1; // for all searches of one request

	var $validator_logging = 1;
	var $logging_buffer = '';
	var $sensitive_strings = array();
	var $xml_rpc_validator_errors = null;
	private $truncated = false;
	private $redact_seconds = 0;
	private $needles = array();     // what redact() looks for
	private $needles_of = array();  // the passwords that these belong to

	function __construct() {
		$this->xml_rpc_validator_errors = array(
			'NO_RSD_FOUND'                                => array(
				'code'    => 1000000,
				'message' => __( 'Sorry, we cannot find the RSD Endpoint link in the src code of the page. The RSD document contains the URL to the XML-RPC endpoint.' ),
			),
			'EMPTY_RSD'                                   => array(
				'code'    => 1000001,
				'message' => __( 'The RSD document is empty.' ),
			),
			'MALFORMED_RSD'                               => array(
				'code'    => 1000002,
				'message' => __( 'The RSD document is not well formed. There are characters before the xml preamble.' ),
			),
			'NO_XMLRPC_IN_RSD_FOUND'                      => array(
				'code'    => 1000004,
				'message' => __( 'We cannot find the XML-RPC Endpoint within the RSD document.' ),
			),
			'MISSING_XMLRPC_METHODS'                      => array(
				'code'    => 1000005,
				'message' => __( 'XML-RPC methods that the WordPress apps use are missing.' ),
			),
			'XMLRPC_RESPONSE_EMPTY'                       => array(
				'code'    => 1000006,
				'message' => __( 'The XML-RPC response document is empty.' ),
			),
			'XMLRPC_RESPONSE_MALFORMED_1'                 => array(
				'code'    => 1000007,
				'message' => __( 'The XML-RPC response document is not well formed. There are characters before the xml preamble' ),
			),
			'XMLRPC_RESPONSE_MALFORMED_2'                 => array(
				'code'    => 1000008,
				'message' => __( 'Parse error. The XML-RPC response document is not well formed' ),
			),
			'XMLRPC_RESPONSE_CONTAINS_INVALID_CHARACTERS' => array(
				'code'    => 1000009,
				'message' => __( 'The XML-RPC response document contains characters outside the XML range' ),
			),
			'CANNOT_CHECK_WP_VERSION'                     => array(
				'code'    => 1000010,
				'message' => __( 'Can\'t check your WordPress version' ),
			),
			'NEW_WP_VERSION_AVAILABLE'                    => array(
				'code'    => 1000011,
				'message' => __( 'WordPress %s is available.' ),
			),
		);
	}

	/**
	 * Register a secret (password or Basic-auth blob) that must never appear in
	 * the log. Request bodies are logged with credentials replaced before they
	 * are built; this is the second line of defence for any other text.
	 */
	function add_sensitive( $value ) {
		// Passwords in request bodies and Authorization headers are replaced before
		// logging, whatever their length. This substring pass is a second line of
		// defence and skips short values: replacing "xml" or "admin" everywhere
		// would both mangle the log and reveal the password.
		if ( is_string( $value ) && strlen( $value ) >= 8 && ! in_array( $value, $this->sensitive_strings, true ) ) {
			$this->sensitive_strings[] = $value;
		}
	}

	private static function lower_match( $match ) {
		return strtolower( $match[0] );
	}

	private static function upper_json_match( $match ) {
		return '\\u' . strtoupper( $match[1] );
	}

	/** A text as it can look inside of a JSON string: "/" or "\/", and letters or \u00eb. */
	private static function json_forms( $text ) {
		$forms = array();
		foreach ( array( 0, JSON_HEX_TAG, JSON_HEX_TAG | JSON_HEX_AMP, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT ) as $hex ) {
			foreach ( array( 0, JSON_UNESCAPED_SLASHES, JSON_UNESCAPED_UNICODE, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE ) as $unescaped ) {
				$json = json_encode( $text, $hex | $unescaped );
				if ( is_string( $json ) ) {
					$json    = substr( $json, 1, -1 );
					$forms[] = $json;
					$forms[] = preg_replace_callback( '/\\\\u[0-9A-F]{4}/i', array( __CLASS__, 'lower_match' ), $json );
					$forms[] = preg_replace_callback( '/\\\\u([0-9A-F]{4})/i', array( __CLASS__, 'upper_json_match' ), $json );
				}
			}
		}
		return array_unique( $forms );
	}

	/** A text as it can look in HTML. PHP writes &#039;, other languages do not. */
	private static function html_forms( $text ) {
		$forms = array(
			htmlspecialchars( $text, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8' ),
			htmlspecialchars( $text, ENT_COMPAT | ENT_HTML401, 'UTF-8' ),
			htmlspecialchars( $text, ENT_NOQUOTES, 'UTF-8' ),
		);
		foreach ( array( '&#39;', '&#x27;', '&apos;' ) as $quote ) {
			$forms[] = str_replace( '&#039;', $quote, $forms[0] );
		}
		$forms[] = str_replace( array( '&#039;', '&quot;' ), array( '&#39;', '&#34;' ), $forms[0] );
		return array_unique( $forms );
	}

	/** The start of a long text, as PHP shows it in the list of calls after a crash: 'abcd EFGH ijkl ...' */
	private static function trace_forms( $text ) {
		if ( strlen( $text ) <= 15 ) {
			return array();
		}
		$start   = substr( $text, 0, 15 );
		$escaped = ''; // since PHP 8
		foreach ( str_split( $start ) as $byte ) {
			$escaped .= '\\' === $byte ? '\\\\' : ( $byte < ' ' || $byte > '~' ? sprintf( '\\x%02X', ord( $byte ) ) : $byte );
		}
		return array( $start . '...', $escaped . '...' );
	}

	/** All the ways in which a site may write these passwords, the longest first. */
	private static function forms_of( $passwords ) {
		// WordPress shows application passwords in groups and accepts them with any or
		// no space between the groups, so a site may send one back like that. Plain
		// text forms only: a pattern would let a hostile site keep PHP busy for minutes.
		$secrets = $passwords;
		foreach ( $passwords as $secret ) {
			$words = preg_split( '/\s+/', trim( $secret ) );
			if ( count( $words ) > 1 && strlen( implode( '', $words ) ) >= 8 ) {
				foreach ( array( '', ' ', "\t", "\xC2\xA0", '&nbsp;' ) as $space ) {
					$secrets[] = implode( $space, $words );
				}
			}
		}
		$needles = array();
		foreach ( $secrets as $secret ) {
			$slashed = addslashes( $secret ); // as WordPress keeps what it receives
			$base64  = base64_encode( $secret );
			$texts   = array( $secret, $slashed, addcslashes( $secret, "'\\" ), addcslashes( $slashed, "'\\" ) ); // the last two: var_export()
			$forms   = array_merge( array( $base64 ), self::json_forms( $base64 ) );
			foreach ( array_unique( array_merge( $texts, self::trace_forms( $secret ), self::trace_forms( $slashed ) ) ) as $text ) {
				$forms = array_merge( $forms, array( $text ), self::html_forms( $text ) );
			}
			foreach ( array_unique( $texts ) as $text ) {
				$forms[] = rawurlencode( $text );
				$forms[] = urlencode( $text );
				// The same as JavaScript, and as browsers, Java and Python write them.
				$forms[] = strtr( rawurlencode( $text ), array( '%21' => '!', '%27' => "'", '%28' => '(', '%29' => ')', '%2A' => '*' ) );
				$forms[] = strtr( urlencode( $text ), array( '%2A' => '*', '%7E' => '~' ) );
			}
			foreach ( array_unique( array( $secret, $slashed ) ) as $text ) {
				foreach ( self::json_forms( $text ) as $json ) {
					$forms[] = $json;
					$forms[] = htmlspecialchars( $json, ENT_QUOTES, 'UTF-8' ); // in an HTML attribute
				}
			}
			foreach ( $forms as $form ) {
				if ( '' !== $form ) {
					$needles[ $form ] = true;
					// Some servers write percent-escapes in lower case.
					$needles[ preg_replace_callback( '/%[0-9A-F]{2}/', array( __CLASS__, 'lower_match' ), $form ) ] = true;
				}
			}
		}
		$needles = array_map( 'strval', array_keys( $needles ) );
		usort(
			$needles,
			function ( $a, $b ) {
				return strlen( $b ) - strlen( $a );
			}
		);
		return $needles;
	}

	/**
	 * $msg without the passwords. Text beyond MAX_REDACT bytes is left out, and all
	 * of it once the searches took MAX_REDACT_SECONDS in total: a visitor who also
	 * owns the site can choose a password and replies that make every search slow.
	 */
	function redact( $msg ) {
		if ( empty( $this->sensitive_strings ) || '' === (string) $msg ) {
			return $msg;
		}
		if ( $this->redact_seconds > self::MAX_REDACT_SECONDS ) {
			return '[...left out]';
		}
		$start = microtime( true );
		if ( $this->needles_of !== $this->sensitive_strings ) {
			$this->needles_of = $this->sensitive_strings;
			$this->needles    = self::forms_of( $this->sensitive_strings );
		}
		$needles = $this->needles;
		// Searching takes time for every byte, and a site chooses how much it sends.
		// The cut can leave the start of a password at the end, which the search
		// does not find: drop as much as the longest form of a password.
		$longest = strlen( $needles[0] );
		$cut     = strlen( $msg ) > self::MAX_REDACT + $longest;
		$msg     = $cut ? substr( $msg, 0, self::MAX_REDACT + $longest ) : (string) $msg;
		$before  = $this->redact_seconds;
		foreach ( $needles as $needle ) {
			$msg                  = str_replace( $needle, '[REDACTED]', $msg );
			$this->redact_seconds = $before + microtime( true ) - $start;
			if ( $this->redact_seconds > self::MAX_REDACT_SECONDS ) {
				return '[...left out]';
			}
		}
		return $cut ? substr( $msg, 0, -$longest ) . "\n[...truncated]" : $msg;
	}

	private function append_row( $html_cell ) {
		if ( $this->truncated ) {
			return;
		}
		$row = '<tr><td>' . gmdate( 'Y-m-d H:i:s' ) . '</td><td>' . $html_cell . '</td></tr>';
		if ( strlen( $this->logging_buffer ) + strlen( $row ) > self::MAX_BUFFER ) {
			$this->truncated       = true;
			$this->logging_buffer .= '<tr><td></td><td>[log truncated]</td></tr>';
			return;
		}
		$this->logging_buffer .= $row;
	}

	function logIO( $io, $msg ) {
		if ( $this->validator_logging ) {
			$msg = $this->redact( (string) $msg );
			if ( strlen( $msg ) > self::MAX_ENTRY ) {
				$msg = substr( $msg, 0, self::MAX_ENTRY ) . "\n[...truncated]";
			}
			$this->append_row( xml_rpc_validator_esc( $msg ) );
		}
		return true;
	}

	function logXML( $io, $msg ) {
		if ( $this->validator_logging ) {
			// Again after xmlpp(), which turns character references (&#84;) into text.
			$msg = $this->redact( $this->xmlpp( $this->redact( (string) $msg ) ) );
			$this->append_row( '<pre>' . xml_rpc_validator_esc( $msg ) . '</pre>' );
		}
		return true;
	}

	/**
	 * Indent an XML document for the log. Only small, DTD-free documents are
	 * pretty-printed; anything else is shown as-is (and cut at MAX_ENTRY bytes),
	 * so a hostile response cannot blow up memory here.
	 */
	function xmlpp( $xml, $html_output = false ) {
		$xml       = (string) $xml;
		$truncated = false;
		if ( strlen( $xml ) > self::MAX_ENTRY ) {
			$xml       = substr( $xml, 0, self::MAX_ENTRY );
			$truncated = true;
		}
		$pretty = $xml;
		if ( ! $truncated && '' !== trim( $xml ) && xml_rpc_validator_xml_is_plain( $xml ) && class_exists( 'DOMDocument' ) ) {
			$previous = libxml_use_internal_errors( true );
			try {
				$dom                     = new DOMDocument();
				$dom->preserveWhiteSpace = false;
				$dom->formatOutput       = true;
				if ( $dom->loadXML( $xml, LIBXML_NONET | LIBXML_NOBLANKS ) && null === $dom->doctype ) {
					// As UTF-8, so that letters outside ASCII are not written as references.
					// The log shows the declaration that the site sent.
					$dom->encoding = 'UTF-8';
					$out           = preg_replace( '/^<\?xml[^>]*\?>\s*/', '', (string) $dom->saveXML() );
					$out           = ( preg_match( '/^(?:\xEF\xBB\xBF)?(<\?xml[^>]*\?>)/', $xml, $m ) ? $m[1] . "\n" : '' ) . $out;
					if ( is_string( $out ) && strlen( $out ) <= 4 * strlen( $xml ) + 4096 ) {
						$pretty = $out;
					}
				}
			} catch ( Throwable $e ) {
				$pretty = $xml;
			} finally {
				libxml_clear_errors();
				libxml_use_internal_errors( $previous );
			}
		}
		if ( $truncated ) {
			$pretty .= "\n[...truncated]";
		}
		return $html_output ? xml_rpc_validator_esc( $pretty ) : $pretty;
	}

	/** Explain an error as HTML (everything in it is escaped). */
	function printErrors( $wp_error = '' ) {
		if ( ! ( $wp_error instanceof WP_Error ) || ! $wp_error->get_error_code() ) {
			return '';
		}
		return XML_RPC_Validator_Diagnosis::html( $wp_error );
	}

	function show_log_on_video() {
		return '<table><tr><th>Date</th><th>Message</th></tr>' . $this->logging_buffer . '</table>';
	}
}

function xml_rpc_validator_logIO( $io, $msg ) {
	global $xml_rpc_validator_utils;
	$xml_rpc_validator_utils->logIO( $io, $msg );
}

function xml_rpc_validator_logXML( $io, $msg ) {
	global $xml_rpc_validator_utils;
	$xml_rpc_validator_utils->logXML( $io, $msg );
}

/* ------------------------------------------------------------------------- *
 * Validation of a site
 * ------------------------------------------------------------------------- */

class Blog_Validator {

	/** Most blogs that step 2 lists. */
	const MAX_BLOGS = 1000;

	var $site_URL;
	var $xmlrpc_endpoint_URL;

	var $userBlogs;
	var $more_blogs = false; // the account has more than MAX_BLOGS
	var $userBlogsErrors = array();

	/** Findings that do not stop the apps from working. */
	var $warnings = array();

	var $user_login = '';
	var $user_pass  = '';

	var $HTTP_auth_user_login = '';
	var $HTTP_auth_user_pass  = '';

	var $user_agent = XMLRPC_VALIDATOR_USER_AGENT;

	/** The address of the site, without a slash at the end. See find_addresses(). */
	private $base_url = '';

	/** The page that is searched for the links to the RSD document and the REST API. */
	private $home_url = '';

	/** That page, or the error, once it was requested. */
	private $home_page = null;

	/** Whether the last list of methods came with a blank line before the XML. */
	private $blank_line = false;

	function __construct( $URL ) {
		$this->site_URL = (string) $URL;
	}

	function setWPCredential( $user, $pass ) {
		global $xml_rpc_validator_utils;
		$this->user_login = (string) $user;
		$this->user_pass  = (string) $pass;
		$xml_rpc_validator_utils->add_sensitive( $this->user_pass );
	}

	function setHTTPCredential( $user, $pass ) {
		global $xml_rpc_validator_utils;
		$this->HTTP_auth_user_login = (string) $user;
		$this->HTTP_auth_user_pass  = (string) $pass;
		$xml_rpc_validator_utils->add_sensitive( $this->HTTP_auth_user_pass );
		// Without the padding, so that it also matches when a server drops or escapes it.
		$xml_rpc_validator_utils->add_sensitive( rtrim( base64_encode( $this->HTTP_auth_user_login . ':' . $this->HTTP_auth_user_pass ), '=' ) );
	}

	function setUserAgent( $ua ) {
		// Strip control characters (incl. CR/LF) so a crafted value cannot inject headers.
		$ua               = preg_replace( '/[\x00-\x1F\x7F]/', '', (string) $ua );
		$this->user_agent = ( '' === trim( $ua ) ) ? XMLRPC_VALIDATOR_USER_AGENT : substr( $ua, 0, 512 );
	}

	/** Work out the address of the site and of its home page from what was entered. */
	private function find_addresses() {
		if ( '' !== $this->home_url ) {
			return;
		}
		$this->home_url = $this->site_URL;
		$this->base_url = rtrim( preg_replace( '/[?#].*$/s', '', $this->site_URL ), ' /' );
		// People also paste the address of the dashboard, the login page or the endpoint.
		if ( preg_match( '#^([a-z]+://[^/]+(?:/.*?)?)/(?:wp-admin(?:/.*)?|wp-login\.php|xmlrpc\.php(?:/.*)?)$#i', $this->base_url, $m ) ) {
			$this->base_url = $m[1];
			$this->home_url = $m[1] . '/';
		}
	}

	/** The address of the site, without a slash at the end. */
	function base_url() {
		$this->find_addresses();
		return $this->base_url;
	}

	/**
	 * The site's home page, downloaded once per check.
	 *
	 * @return array|WP_Error Response with any HTTP status, see fetch().
	 */
	function home_page() {
		if ( null === $this->home_page ) {
			$this->find_addresses();
			xml_rpc_validator_logIO( 'O', 'The validator is downloading the HTML page from ' . $this->home_url );
			$this->home_page = $this->fetch( $this->home_url, array( 'Accept' => 'text/html' ) );
		}
		return $this->home_page;
	}

	/** Whether an HTTP username was entered. */
	function has_http_credentials() {
		return '' !== $this->HTTP_auth_user_login;
	}

	/** Basic-auth header for $url, or null when credentials must not go there. */
	private function basic_auth_header_for( $url ) {
		if ( '' === $this->HTTP_auth_user_login ) {
			return null;
		}
		$origin = '' !== $this->site_URL ? $this->site_URL : $this->xmlrpc_endpoint_URL;
		if ( ! xml_rpc_validator_same_site( $origin, $url ) ) {
			$host = wp_parse_url( (string) $url, PHP_URL_HOST );
			xml_rpc_validator_logIO( 'O', 'Not sending your HTTP Basic credentials to ' . $host . ' because it is not the site you entered or one of its subdomains (or the connection would not be encrypted). If the site uses other subdomains, enter its main domain (for example example.com instead of www.example.com).' );
			return null;
		}
		return 'Basic ' . base64_encode( $this->HTTP_auth_user_login . ':' . $this->HTTP_auth_user_pass );
	}

	/**
	 * An address that the validator refuses can come from the site itself (a
	 * redirect, the RSD link or the RSD document). Say so, because the address the
	 * visitor entered is then not the problem.
	 */
	private function named_by_site( $error, $url ) {
		$authority = function ( $address ) {
			$parts = wp_parse_url( (string) $address );
			return isset( $parts['host'] ) ? strtolower( $parts['host'] ) . ( isset( $parts['port'] ) ? ':' . $parts['port'] : '' ) : '';
		};
		// An error with a context came from the site, which can choose any fault code.
		if ( 'unsafe_url' !== $error->get_error_code() || XML_RPC_Validator_Diagnosis::error_context( $error ) || $authority( $url ) === $authority( $this->site_URL ) ) {
			return $error;
		}
		$data  = $error->get_error_data();
		$about = array(
			'kind'      => 'refused',
			'url'       => (string) $url,
			'port_only' => is_array( $data ) && ! empty( $data['port_only'] ),
		);
		return new WP_Error( 'unsafe_url_from_site', $error->get_error_message(), array( 'xrv_context' => $about ) );
	}

	/** The reply of system.listMethods, or the error. */
	private function list_methods( $url ) {
		$client           = $this->new_client( $url );
		$methods          = $client->open( 'system.listMethods', '' );
		$this->blank_line = $client->has_blank_line_before_xml();
		return is_wp_error( $methods ) ? $this->named_by_site( $methods, $url ) : $methods;
	}

	private function new_client( $url ) {
		$client = new wp_xmlrpc_client( $url, false, $this->user_agent );
		$auth   = $this->basic_auth_header_for( $url );
		if ( $auth ) {
			$client->set_basic_header( $auth );
		}
		$client->set_secrets(
			array_values(
				array_filter(
					array( $this->user_pass, $this->HTTP_auth_user_pass ),
					function ( $secret ) {
						return is_string( $secret ) && '' !== $secret;
					}
				)
			)
		);
		return $client;
	}

	function getUsersBlogs() {
		global $xml_rpc_validator_errors;
		if ( '' === $this->user_login ) {
			return new WP_Error( 'missing_credentials', __( 'Please enter a username and password.' ) );
		}
		$client = $this->new_client( $this->xmlrpc_endpoint_URL );
		$result = $client->open( 'wp.getUsersBlogs', $this->user_login, $this->user_pass );
		if ( is_wp_error( $result ) ) {
			$this->userBlogs = $result;
			return $result;
		}
		if ( ! is_array( $result ) ) {
			$error_obj = $xml_rpc_validator_errors['XMLRPC_RESPONSE_MALFORMED_2'];
			return new WP_Error( $error_obj['code'], $error_obj['message'], 'wp.getUsersBlogs did not return a list of blogs.' );
		}
		$blogs = array();
		foreach ( $result as $blog ) {
			if ( ! is_array( $blog ) || ! isset( $blog['xmlrpc'] ) || ! is_string( $blog['xmlrpc'] ) || '' === $blog['xmlrpc'] || strlen( $blog['xmlrpc'] ) > XMLRPC_VALIDATOR_MAX_URL_BYTES ) {
				continue;
			}
			if ( count( $blogs ) >= self::MAX_BLOGS ) {
				$this->more_blogs = true;
				break;
			}
			$blogs[] = array(
				'xmlrpc'   => $blog['xmlrpc'],
				'blogName' => ( isset( $blog['blogName'] ) && is_scalar( $blog['blogName'] ) ) ? mb_substr( (string) $blog['blogName'], 0, 200, 'UTF-8' ) : '',
			);
		}
		$this->userBlogs = $blogs;
		return true;
	}

	function execute_call( $method_name, $parameters = null ) {
		if ( '' === $this->user_login ) {
			return new WP_Error( 'missing_credentials', __( 'Please enter a username and password.' ) );
		}
		$client = $this->new_client( $this->xmlrpc_endpoint_URL );
		if ( null !== $parameters ) {
			$result = $client->open( $method_name, '', $this->user_login, $this->user_pass, $parameters );
		} else {
			$result = $client->open( $method_name, '', $this->user_login, $this->user_pass );
		}
		return is_wp_error( $result ) ? $this->named_by_site( $result, $this->xmlrpc_endpoint_URL ) : $result;
	}

	/*
	 * Discover and validate the XML-RPC endpoint:
	 * 1. Discover the endpoint (guess <site>/xmlrpc.php, else follow the RSD link)
	 * 2. Verify the response from the endpoint
	 * 3. Verify that the XML-RPC methods the apps use are available
	 */
	function find_and_validate_xmlrpc_endpoint() {
		global $xml_rpc_validator_errors;
		$methods     = null; // reply of system.listMethods, when the search already got it
		$guess_error = null;

		if ( false !== strripos( $this->site_URL, 'xmlrpc.php' ) ) {
			$this->xmlrpc_endpoint_URL = $this->site_URL;
			xml_rpc_validator_logIO( 'O', "The string 'xmlrpc.php' found in the input URL '" . $this->site_URL . "'. The validator will use the input URL as-is, without launching the XML-RPC discovery process." );
		} else {
			xml_rpc_validator_logIO( 'O', "The validator will start the XML-RPC discovery process by using the URL '" . $this->site_URL . "' as base URL." );
			$this->find_addresses();
			if ( $this->home_url !== $this->site_URL ) {
				xml_rpc_validator_logIO( 'O', 'This is an address inside WordPress. The validator uses the site address ' . $this->base_url . ' instead.' );
			}
			$guess = $this->base_url . '/xmlrpc.php';
			xml_rpc_validator_logIO( 'O', 'The validator is going to the test following URL: ' . $guess . ' by doing the XML-RPC call system.listMethods on it.' );
			$methods = $this->list_methods( $guess );

			if ( is_wp_error( $methods ) ) {
				xml_rpc_validator_logIO( 'O', "The validator hasn't found the XML-RPC Endpoint at the URL: " . $guess );
				$guess_error = $methods;
				$methods     = null; // ask the endpoint the site names
				$RSD_link    = $this->find_rsd_document_url();
				if ( is_wp_error( $RSD_link ) ) {
					return $this->more_useful_error( $guess_error, $RSD_link, true );
				}
				$discoverResult = $this->findXMLRPCEndpointFromRSDlink( $RSD_link );
				if ( is_wp_error( $discoverResult ) ) {
					// xmlrpc.php makes the RSD document as well. When only the document is
					// unusable, an XML-RPC call to that file still works or shows the reason.
					$named    = preg_replace( '/[?#].*$/s', '', $RSD_link );
					$unusable = in_array( $discoverResult->get_error_code(), array( 1000001, 1000002, 1000004 ), true ) || XML_RPC_Validator_Diagnosis::http_status( $discoverResult ) >= 400;
					if ( ! $unusable || $named === $guess || ! preg_match( '#/xmlrpc\.php$#i', $named ) ) {
						return $this->more_useful_error( $guess_error, $discoverResult, false );
					}
					xml_rpc_validator_logIO( 'O', 'The RSD document cannot be used. The validator is testing the file that makes it: ' . $named );
					$methods = $this->list_methods( $named );
					if ( is_wp_error( $methods ) ) {
						$no_help = XML_RPC_Validator_Diagnosis::is_weak( $methods ) || 'time_budget_exceeded' === $methods->get_error_code();
						return $no_help ? $this->more_useful_error( $guess_error, $discoverResult, false ) : $methods;
					}
					$discoverResult = $named;
				}
				$this->xmlrpc_endpoint_URL = $discoverResult;
			} else {
				xml_rpc_validator_logIO( 'O', 'The validator has found the XML-RPC Endpoint at the URL: ' . $guess );
				$this->xmlrpc_endpoint_URL = $guess;
			}
		}

		if ( empty( $this->xmlrpc_endpoint_URL ) ) {
			$error_obj = $xml_rpc_validator_errors['NO_XMLRPC_IN_RSD_FOUND'];
			return new WP_Error( $error_obj['code'], $error_obj['message'] );
		}

		xml_rpc_validator_logIO( 'O', 'Checking the available XML-RPC methods available at ' . $this->xmlrpc_endpoint_URL );
		$allMethodsAreAvailable = $this->checkAvailableMethods( $methods );
		if ( is_wp_error( $allMethodsAreAvailable ) ) {
			// "It redirects" or "not found" at the address the site names explains less
			// than, for example, a block at the usual address.
			if ( $guess_error && XML_RPC_Validator_Diagnosis::is_weak( $allMethodsAreAvailable ) && ! XML_RPC_Validator_Diagnosis::is_weak( $guess_error ) ) {
				return $guess_error;
			}
			return $allMethodsAreAvailable;
		}

		// No sign-in attempt here: any XML-RPC login, even with empty credentials,
		// can be recorded as a failed login (for example on sites that use
		// Application Passwords). Authentication is tested in step 2 with the
		// user's own credentials.
		return $this->xmlrpc_endpoint_URL;
	}

	/**
	 * The endpoint did not answer at its usual address, and looking for another
	 * one failed too. Report the error that says why: "xmlrpc.php is blocked"
	 * helps, "the page has no RSD link" (which many sites hide) does not.
	 *
	 * @param WP_Error $first     Error from <site>/xmlrpc.php.
	 * @param WP_Error $later     Error from the search.
	 * @param bool     $from_home True when $later is about the home page, false when
	 *                            it is about the RSD document the home page names.
	 */
	private function more_useful_error( $first, $later, $from_home ) {
		$status       = XML_RPC_Validator_Diagnosis::http_status( $first );
		$later_status = XML_RPC_Validator_Diagnosis::http_status( $later );
		$later_weak   = XML_RPC_Validator_Diagnosis::is_weak( $later );

		if ( $from_home && 'insecure_redirect' === $later->get_error_code() ) {
			return $later; // the site itself only works over plain HTTP: page.php tries that next
		}
		if ( $status >= 300 && $status < 400 ) {
			// Where xmlrpc.php redirects to is the answer, unless the site refuses more
			// than that or the connection fails there. The RSD document is part of
			// xmlrpc.php, so it redirects as well.
			$no_reply = in_array( $later->get_error_code(), array( 'http_request_failed', 'time_budget_exceeded' ), true );
			if ( $no_reply && ! XML_RPC_Validator_Diagnosis::redirects_within_site( $first ) ) {
				return $first; // the other site is dead: the redirect itself is the problem
			}
			return ! $later_weak && ( $from_home || $later_status || $no_reply ) ? $later : $first;
		}
		if ( 404 === $status || 410 === $status ) {
			// Nothing here. What the home page answers does not change that.
			return $from_home && ! $later_weak ? $first : $later;
		}
		if ( ( $status >= 200 && $status < 300 ) || 1000006 === $first->get_error_code() ) { // XMLRPC_RESPONSE_EMPTY
			// WordPress answers like this while it is updating or cannot reach its
			// database. The home page then says so (503 or 500).
			if ( $later_status >= 500 || ( ! $from_home && $later_status && ! $later_weak ) ) {
				return $later;
			}
		}
		return $first;
	}

	/*
	 * Find the RSD document URL in the site's HTML <head>.
	 */
	private function find_rsd_document_url() {
		global $xml_rpc_validator_errors;
		$rsdURL = null;
		xml_rpc_validator_logIO( 'O', 'NOTE: WordPress sites normally include an RSD (Really Simple Discovery) link in their HTML <head> section, even if XML-RPC is later blocked by security plugins.' );

		$response = $this->home_page();
		if ( is_wp_error( $response ) ) {
			return $response;
		}
		if ( 200 !== (int) wp_remote_retrieve_response_code( $response ) ) {
			return $this->http_error( $response, 'home' );
		}

		xml_rpc_validator_logIO( 'O', 'Parsing the HTML response document trying to match the RSD Endpoint declaration...' );
		xml_rpc_validator_logIO( 'O', 'Looking for: <link rel="EditURI" type="application/rsd+xml" title="RSD" href="..."> in HTML <head>' );
		$xpath = xml_rpc_validator_html_xpath( wp_remote_retrieve_body( $response ) );
		if ( $xpath ) {
			foreach ( $xpath->query( '/html/head/link[@rel = "EditURI" and @type="application/rsd+xml" and @title="RSD"]' ) as $link ) {
				$rsdURL = $link->getAttribute( 'href' );
			}
		}

		$rsdURL = is_string( $rsdURL ) ? trim( $rsdURL ) : '';
		if ( '' === $rsdURL || strlen( $rsdURL ) > XMLRPC_VALIDATOR_MAX_URL_BYTES ) {
			$error_obj = $xml_rpc_validator_errors['NO_RSD_FOUND'];
			xml_rpc_validator_logIO( 'O', 'RSD document link NOT found in HTML! The site may have security plugins that remove RSD references.' );
			return new WP_Error( $error_obj['code'], $error_obj['message'] );
		}
		$rsdURL = xml_rpc_validator_make_absolute_url( $rsdURL, $response['xrv_url'] );

		xml_rpc_validator_logIO( 'O', 'RSD link found in HTML (this is normal for WordPress): ' . $rsdURL );
		xml_rpc_validator_logIO( 'O', "IMPORTANT: Finding the RSD link doesn't mean XML-RPC is actually accessible - we'll verify next..." );
		return $rsdURL;
	}

	private function findXMLRPCEndpointFromRSDlink( $rsdURL ) {
		global $xml_rpc_validator_errors;
		xml_rpc_validator_logIO( 'O', 'Attempting to download RSD document from: ' . $rsdURL );
		xml_rpc_validator_logIO( 'O', 'The RSD document should contain the actual XML-RPC endpoint URL.' );
		$xmlrpcURL = null;

		$response = $this->downloadContent( $rsdURL, array( 'Accept' => 'text/xml' ), false !== stripos( $rsdURL, 'xmlrpc.php' ) ? 'endpoint' : 'rsd' );
		if ( is_wp_error( $response ) ) {
			xml_rpc_validator_logIO( 'O', 'Failed to retrieve RSD document - endpoint may be blocked' );
			return $response;
		}
		$rsd_final_url = $response['xrv_url'];

		$content_type = xml_rpc_validator_header_value( $response, 'content-type' );
		if ( false === stripos( $content_type, 'text/xml' ) && false === stripos( $content_type, 'application/xml' ) && false === stripos( $content_type, 'application/rsd+xml' ) ) {
			xml_rpc_validator_logIO( 'O', 'WARNING: RSD endpoint returned non-XML content type: ' . $content_type );
			$error_obj = $xml_rpc_validator_errors['MALFORMED_RSD'];
			return new WP_Error( $error_obj['code'], __( 'The site sent something else instead of the RSD document.' ), array( 'content_type' => $content_type ) );
		}

		$body = (string) wp_remote_retrieve_body( $response );
		if ( '' === trim( $body ) ) {
			$error_obj = $xml_rpc_validator_errors['EMPTY_RSD'];
			return new WP_Error( $error_obj['code'], $error_obj['message'] );
		}
		if ( '<' !== $body[0] ) {
			$error_obj = $xml_rpc_validator_errors['MALFORMED_RSD'];
			xml_rpc_validator_logIO( 'O', "RSD response doesn't start with '<' - likely blocked or redirected" );
			return new WP_Error( $error_obj['code'], $error_obj['message'] );
		}
		// A genuine RSD document is plain UTF-8 without a DTD. Refuse anything else
		// before parsing: entity references in attributes are expanded outside
		// PHP's memory limit, and UTF-16 would hide a DTD from a byte search. It is
		// also about 1 KB long: megabytes of namespaces keep the parser busy.
		if ( strlen( $body ) > 65536 ) {
			$error_obj = $xml_rpc_validator_errors['MALFORMED_RSD'];
			xml_rpc_validator_logIO( 'O', 'The RSD document is longer than 64 KB, which a WordPress RSD document never is. Refusing to parse it.' );
			return new WP_Error( $error_obj['code'], __( 'The RSD document is too long.' ) );
		}
		if ( ! xml_rpc_validator_xml_is_plain( $body ) ) {
			xml_rpc_validator_logIO(
				'O',
				xml_rpc_validator_xml_is_plain( $body, false )
					? 'The RSD document declares a character encoding that could hide markup from the safety checks (only UTF-8 and other ASCII-compatible encodings are accepted). Refusing to parse it.'
					: 'The RSD document contains a document type declaration (DTD), control characters or an element with very many attributes, which a WordPress RSD document never has. Refusing to parse it.'
			);
			$error_obj = $xml_rpc_validator_errors['MALFORMED_RSD'];
			return new WP_Error( $error_obj['code'], __( 'The RSD document contains something that is not allowed, such as a document type declaration (DTD).' ) );
		}

		xml_rpc_validator_logIO( 'O', 'Parsing the RSD XML document for WordPress API endpoint...' );
		$previous = libxml_use_internal_errors( true );
		try {
			$dom = new DOMDocument();
			if ( $dom->loadXML( $body, LIBXML_NONET ) && null === $dom->doctype ) {
				$xpath = new DOMXPath( $dom );
				$xpath->registerNamespace( 'lib', 'http://archipelago.phrasewise.com/rsd' );
				$hrefs = $xpath->evaluate( '/lib:rsd/lib:service/lib:apis/lib:api[@name = "WordPress"]' );
				if ( $hrefs instanceof DOMNodeList ) {
					foreach ( $hrefs as $href ) {
						$xmlrpcURL = $href->getAttribute( 'apiLink' );
					}
				}
			}
		} catch ( Throwable $e ) {
			$xmlrpcURL = null;
		} finally {
			libxml_clear_errors();
			libxml_use_internal_errors( $previous );
		}

		$xmlrpcURL = is_string( $xmlrpcURL ) ? trim( $xmlrpcURL ) : '';
		if ( '' === $xmlrpcURL || strlen( $xmlrpcURL ) > XMLRPC_VALIDATOR_MAX_URL_BYTES ) {
			$error_obj = $xml_rpc_validator_errors['NO_XMLRPC_IN_RSD_FOUND'];
			xml_rpc_validator_logIO( 'O', 'No XML-RPC endpoint found in RSD document' );
			return new WP_Error( $error_obj['code'], $error_obj['message'] );
		}
		$xmlrpcURL = xml_rpc_validator_make_absolute_url( $xmlrpcURL, $rsd_final_url );
		xml_rpc_validator_logIO( 'O', 'XML-RPC endpoint URL found in RSD: ' . $xmlrpcURL );
		xml_rpc_validator_logIO( 'O', 'Next step: Verifying if this endpoint is actually accessible...' );
		return $xmlrpcURL;
	}

	/** GET a page that must exist: any status other than 200 is an error. */
	private function downloadContent( $URL, $args, $what ) {
		$response = $this->fetch( $URL, $args );
		if ( is_wp_error( $response ) || 200 === (int) wp_remote_retrieve_response_code( $response ) ) {
			return $response;
		}
		return $this->http_error( $response, $what );
	}

	/**
	 * The error for a response that is not what was needed.
	 *
	 * @param array  $response From fetch().
	 * @param string $what     What was requested: endpoint, home, rsd or api.
	 */
	function http_error( $response, $what ) {
		$code = (int) wp_remote_retrieve_response_code( $response );
		return new WP_Error(
			$code ? $code : 'http_error',
			(string) wp_remote_retrieve_response_message( $response ),
			array( 'xrv_context' => XML_RPC_Validator_Diagnosis::context( $response, $what, $response['xrv_url'], $response['xrv_sent'] ) )
		);
	}

	/**
	 * GET a page, following up to 3 redirects. Every hop is checked and pinned by
	 * XML_RPC_Validator_HTTP; Basic credentials only go to the site the user
	 * entered; https-to-http downgrades are refused.
	 *
	 * @return array|WP_Error WP_Http response with any status, plus "xrv_url" (the
	 *                        address after redirects) and "xrv_sent" (whether that
	 *                        address got the Basic credentials), or an error.
	 */
	function fetch( $URL, $args = array() ) {
		xml_rpc_validator_logIO( 'I', 'Doing a simple HTTP GET request on the following URL ' . $URL );

		$extra_headers = is_array( $args ) ? $args : array();
		$current       = (string) $URL;
		$max_hops      = 3;
		for ( $hop = 0; ; $hop++ ) {
			$headers = array_merge( $extra_headers, array( 'User-Agent' => $this->user_agent ) );
			$auth    = $this->basic_auth_header_for( $current );
			if ( $auth ) {
				$headers['Authorization'] = $auth;
			}
			xml_rpc_validator_logIO( 'I', "HTTP request headers:\n" . xml_rpc_validator_format_headers( $headers ) );

			$response = XML_RPC_Validator_HTTP::request(
				$current,
				array(
					'method'  => 'GET',
					'headers' => $headers,
				)
			);
			if ( is_wp_error( $response ) ) {
				xml_rpc_validator_logIO( 'O', 'Request failed: ' . $response->get_error_message() );
				return $this->named_by_site( $response, $current );
			}

			$code     = (int) wp_remote_retrieve_response_code( $response );
			$location = xml_rpc_validator_header_value( $response, 'location' );
			if ( $code >= 300 && $code < 400 && '' !== $location && $hop < $max_hops ) {
				$next = xml_rpc_validator_make_absolute_url( $location, $current );
				if ( strlen( $next ) > XMLRPC_VALIDATOR_MAX_URL_BYTES ) {
					xml_rpc_validator_logIO( 'O', 'Not following a redirect (' . $code . ') to a very long address.' );
					break;
				}
				if ( 'https' === strtolower( (string) wp_parse_url( $current, PHP_URL_SCHEME ) ) && 'http' === strtolower( (string) wp_parse_url( $next, PHP_URL_SCHEME ) ) ) {
					xml_rpc_validator_logIO( 'O', 'Refusing to follow a redirect from HTTPS to plain HTTP: ' . $next );
					return new WP_Error( 'insecure_redirect', __( 'The site redirected from HTTPS to plain HTTP, which the validator does not follow.' ) );
				}
				xml_rpc_validator_logIO( 'O', 'Following redirect (' . $code . ') to ' . $next );
				$current = $next;
				continue;
			}
			break;
		}

		xml_rpc_validator_logIO( 'O', "HTTP Response Headers:\n" . xml_rpc_validator_format_headers( wp_remote_retrieve_headers( $response ) ) );
		xml_rpc_validator_logIO( 'O', 'HTTP Response Code: ' . $code . ' ' . wp_remote_retrieve_response_message( $response ) );

		if ( '' !== xml_rpc_validator_header_value( $response, 'refresh' ) || '' !== xml_rpc_validator_header_value( $response, 'location' ) ) {
			xml_rpc_validator_logIO( 'O', 'WARNING: Server returned redirect headers - content may not be authentic' );
		}

		$response['xrv_url']  = $current;
		$response['xrv_sent'] = isset( $headers['Authorization'] );
		return $response;
	}

	/** @param mixed $xmlArray The reply of system.listMethods if it is already known, else null. */
	private function checkAvailableMethods( $xmlArray = null ) {
		global $xml_rpc_validator_errors;

		if ( null === $xmlArray ) {
			xml_rpc_validator_logIO( 'O', 'Retrieving the XML-RPC methods list (system.listMethods)' );
			$xmlArray = $this->list_methods( $this->xmlrpc_endpoint_URL );
		}
		if ( is_wp_error( $xmlArray ) ) {
			return $xmlArray;
		}
		if ( ! is_array( $xmlArray ) ) {
			$error_obj = $xml_rpc_validator_errors['XMLRPC_RESPONSE_MALFORMED_2'];
			return new WP_Error( $error_obj['code'], $error_obj['message'], 'system.listMethods did not return a list of methods.' );
		}
		$methods = array_filter( $xmlArray, 'is_string' );

		// Called by the current WordPress apps for Android and iOS.
		$needed = array(
			'wp.getUsersBlogs', 'wp.getOptions', 'wp.setOptions', 'wp.getProfile', 'wp.getUsers',
			'wp.getPost', 'wp.getPosts', 'wp.newPost', 'wp.editPost', 'wp.deletePost', 'wp.getPostTypes', 'wp.getPostFormats',
			'wp.getTerm', 'wp.getTerms', 'wp.newTerm', 'wp.editTerm', 'wp.deleteTerm',
			'wp.getMediaItem', 'wp.getMediaLibrary', 'wp.uploadFile', 'wp.deleteFile',
			'wp.getComment', 'wp.getComments', 'wp.newComment', 'wp.editComment', 'wp.deleteComment',
			'metaWeblog.newPost', 'metaWeblog.editPost',
		);
		// Also part of WordPress, but only used by older apps and other tools.
		$older = array(
			'wp.getPage', 'wp.getPages', 'wp.newPage', 'wp.editPage', 'wp.deletePage', 'wp.getPageList',
			'wp.getPageTemplates', 'wp.getPageStatusList', 'wp.getPostStatusList', 'wp.getAuthors',
			'wp.getCategories', 'wp.newCategory', 'wp.deleteCategory', 'wp.suggestCategories', 'wp.getTags',
			'wp.getCommentCount', 'wp.getCommentStatusList',
			'mt.publishPost', 'mt.getTrackbackPings', 'mt.supportedTextFilters', 'mt.supportedMethods',
			'mt.setPostCategories', 'mt.getPostCategories', 'mt.getRecentPostTitles', 'mt.getCategoryList',
			'metaWeblog.getUsersBlogs', 'metaWeblog.deletePost', 'metaWeblog.newMediaObject', 'metaWeblog.getCategories',
			'metaWeblog.getRecentPosts', 'metaWeblog.getPost',
			'blogger.deletePost', 'blogger.editPost', 'blogger.newPost', 'blogger.getRecentPosts',
			'blogger.getPost', 'blogger.getUserInfo', 'blogger.getUsersBlogs',
		);

		// Not array_diff(): with names chosen by a hostile site it needs many seconds.
		$is_missing = function ( $name ) use ( $methods ) {
			return ! in_array( $name, $methods, true );
		};

		$missing_older = array_filter( $older, $is_missing );
		if ( $missing_older ) {
			xml_rpc_validator_logIO( 'O', "The following older XML-RPC methods are missing on the server:\n" . implode( "\n", $missing_older ) );
			$this->warnings[] = sprintf(
				/* translators: %s: list of XML-RPC methods. */
				__( 'Some older XML-RPC methods are missing. The WordPress apps do not use them, but other tools might: %s' ),
				implode( ', ', $missing_older )
			);
		}
		if ( $this->blank_line ) {
			$this->warnings[] = __( 'There is a blank line before the XML-RPC reply. Some apps and tools cannot read that. It usually comes from a plugin or theme file.' );
		}
		$missing = array_filter( $needed, $is_missing );
		if ( $missing ) {
			xml_rpc_validator_logIO( 'O', "The following XML-RPC methods, which the WordPress apps use, are missing on the server:\n" . implode( "\n", $missing ) );
			$error_obj = $xml_rpc_validator_errors['MISSING_XMLRPC_METHODS'];
			return new WP_Error( $error_obj['code'], $error_obj['message'], implode( ', ', $missing ) );
		}
		xml_rpc_validator_logIO( 'O', 'All XML-RPC methods that the WordPress apps use are available on the server' );
		return true;
	}

	/**
	 * Checks that the WordPress version installed on the remote server is the latest version.
	 *
	 * @param array|WP_Error $args The response of wp.getOptions.
	 * @return true|WP_Error
	 */
	function check_wp_version( $args ) {
		global $xml_rpc_validator_errors;
		$error_obj = $xml_rpc_validator_errors['CANNOT_CHECK_WP_VERSION'];

		if ( is_wp_error( $args ) ) {
			return $args; // why the call failed matters more than the version
		}
		if ( ! is_array( $args ) || ! isset( $args['software_version'] ) || ! is_array( $args['software_version'] ) || ! isset( $args['software_version']['value'] ) || ! is_scalar( $args['software_version']['value'] ) ) {
			return new WP_Error( $error_obj['code'], $error_obj['message'], 'Can\'t read the site WordPress software version' );
		}
		$remote_wp_version = (string) $args['software_version']['value'];

		$from_api = get_site_transient( 'update_core' );
		$latest   = ( is_object( $from_api ) && ! empty( $from_api->updates ) && is_array( $from_api->updates ) ) ? reset( $from_api->updates ) : null;
		if ( ! is_object( $latest ) || empty( $latest->current ) || ! is_scalar( $latest->current ) ) {
			return new WP_Error( $error_obj['code'], $error_obj['message'], 'Can\'t read the latest WordPress.org software version' );
		}
		$latest_wp_version = (string) $latest->current;

		if ( version_compare( $remote_wp_version, $latest_wp_version, '<' ) ) {
			$new_version = $xml_rpc_validator_errors['NEW_WP_VERSION_AVAILABLE'];
			return new WP_Error( $new_version['code'], sprintf( $new_version['message'], $latest_wp_version ), array( 'version' => $latest_wp_version ) );
		}
		return true;
	}
}

/* ------------------------------------------------------------------------- *
 * XML-RPC client
 * ------------------------------------------------------------------------- */

/**
 * WordPress's parser for XML-RPC replies, but it stops at replies that no site
 * sends unless it means harm: a struct with more than 5,000 names, which can be
 * chosen so that PHP needs seconds to store them, and names and values that do not
 * belong together, for which PHP writes one warning each to the error log.
 * The exception is caught in wp_xmlrpc_client::parse().
 */
class XML_RPC_Validator_Message extends IXR_Message {

	/** For each open struct how many names it has and whether the last one is in use. Null for an array. */
	private $open = array();

	function tag_open( $parser, $tag, $attr ) {
		if ( 'struct' === $tag ) {
			$this->open[] = array( 'names' => 0, 'named' => false );
		} elseif ( 'data' === $tag ) {
			$this->open[] = null;
		}
		parent::tag_open( $parser, $tag, $attr );
	}

	function tag_close( $parser, $tag ) {
		if ( 'struct' === $tag || 'data' === $tag ) {
			array_pop( $this->open );
		}
		$last   = count( $this->open ) - 1;
		$struct = $last < 0 ? null : $this->open[ $last ];
		if ( 'name' === $tag ) {
			$ok = $struct && ! $struct['named'] && $struct['names'] < 5000;
		} else {
			$ok = $struct ? $struct['named'] : 'member' !== $tag;
		}
		if ( ! $ok ) {
			throw new Exception( 'A struct with too many names, or with names and values that do not match.' );
		}
		if ( 'name' === $tag ) {
			$this->open[ $last ] = array( 'names' => $struct['names'] + 1, 'named' => true );
		} elseif ( 'member' === $tag ) {
			$this->open[ $last ]['named'] = false;
		}
		parent::tag_close( $parser, $tag );
	}
}

class wp_xmlrpc_client {

	var $URL;
	var $useragent;
	var $headers = array();
	var $response;
	var $message = false;
	var $timeout;
	var $error = false;

	/** "Basic ..." header value, set only when credentials may go to $URL. */
	private $basic_header = null;

	/** Exact argument values (passwords) to replace in the logged request. */
	private $secret_args = array();

	function __construct( $URL, $timeout = false, $useragent = false ) {
		$this->URL       = (string) $URL;
		$this->timeout   = ( false === $timeout ) ? XMLRPC_VALIDATOR_HTTP_TIMEOUT : $timeout;
		$this->useragent = ( false === $useragent ) ? XMLRPC_VALIDATOR_USER_AGENT : (string) $useragent;
	}

	/** Back-compat setter; Blog_Validator decides per URL via set_basic_header(). */
	function setHTTPCredential( $user, $pass ) {
		$this->set_basic_header( 'Basic ' . base64_encode( $user . ':' . $pass ) );
	}

	function set_basic_header( $value ) {
		$this->basic_header = $value ? (string) $value : null;
	}

	function set_secrets( $secrets ) {
		$this->secret_args = is_array( $secrets ) ? $secrets : array();
	}

	function open() {
		global $xml_rpc_validator_errors;

		$args   = func_get_args();
		$method = (string) array_shift( $args );
		if ( ! preg_match( '/^[A-Za-z0-9_.]+$/', $method ) ) {
			$this->error = new WP_Error( 'invalid_method', __( 'Invalid XML-RPC method name.' ) );
			return $this->error;
		}

		$request = new IXR_Request( $method, $args );
		$xml     = $request->getXml();

		$this->headers = array(
			'Content-Type' => 'text/xml',
			'User-Agent'   => $this->useragent,
			'Accept'       => '*/*',
		);
		if ( $this->basic_header ) {
			$this->headers['Authorization'] = $this->basic_header;
		}

		xml_rpc_validator_logIO( 'I', "HTTP request headers:\n" . xml_rpc_validator_format_headers( $this->headers ) );
		xml_rpc_validator_logIO( 'I', 'XML-RPC Request: ' . $method );
		if ( 'metaWeblog.newMediaObject' === $method ) {
			xml_rpc_validator_logIO( 'I', '[request body omitted: it carries the test image]' );
		} else {
			// Log a copy of the request built with the passwords replaced, rather
			// than scrubbing the encoded XML afterwards.
			$log_args = array();
			foreach ( $args as $arg ) {
				$log_args[] = ( is_string( $arg ) && '' !== $arg && in_array( $arg, $this->secret_args, true ) ) ? '[REDACTED]' : $arg;
			}
			$log_request = new IXR_Request( $method, $log_args );
			xml_rpc_validator_logXML( 'I', $log_request->getXml() );
		}

		$this->response = XML_RPC_Validator_HTTP::request(
			$this->URL,
			array(
				'method'  => 'POST',
				'headers' => $this->headers,
				'body'    => $xml,
			)
		);

		if ( is_wp_error( $this->response ) ) {
			xml_rpc_validator_logIO( 'O', 'Request failed: ' . $this->response->get_error_message() );
			$this->error = $this->response;
			return $this->response;
		}

		$code   = (int) wp_remote_retrieve_response_code( $this->response );
		$reason = (string) wp_remote_retrieve_response_message( $this->response );
		xml_rpc_validator_logIO( 'O', 'Response details below ->' );
		xml_rpc_validator_logIO( 'O', 'HTTP Response code: ' . $code . ' - ' . $reason );
		xml_rpc_validator_logIO( 'O', "HTTP Response headers:\n" . xml_rpc_validator_format_headers( wp_remote_retrieve_headers( $this->response ) ) );

		$about        = array( 'xrv_context' => XML_RPC_Validator_Diagnosis::context( $this->response, 'endpoint', $this->URL, isset( $this->headers['Authorization'] ) ) );
		$content_type = xml_rpc_validator_header_value( $this->response, 'content-type' );
		$is_xml       = false !== stripos( $content_type, 'text/xml' ) || false !== stripos( $content_type, 'application/xml' );
		$body         = (string) wp_remote_retrieve_body( $this->response );
		$contents     = trim( $body );
		if ( 200 !== $code ) {
			// WordPress sends "XML-RPC services are disabled" with status 405: its own
			// message says more than the status does.
			if ( $is_xml && $this->parse( $contents ) && 'fault' === $this->message->messageType ) {
				xml_rpc_validator_logIO( 'O', 'HTTP Response Body:' );
				xml_rpc_validator_logXML( 'O', $contents );
				$this->error = $this->fault_error( $method );
				return $this->error;
			}
			$this->error = new WP_Error( $code ? $code : 'http_error', $reason, $about );
			return $this->error;
		}

		// Longer replies are cut at this size, and a cut reply is never valid XML.
		if ( strlen( $body ) >= XMLRPC_VALIDATOR_MAX_RESPONSE_BYTES && ( $is_xml || false !== strpos( $contents, '<methodResponse' ) ) ) {
			$this->error = new WP_Error( 'reply_too_large', __( 'The reply is larger than the validator reads.' ) );
			return $this->error;
		}
		if ( ! $is_xml && '' === $contents ) {
			$error_obj   = $xml_rpc_validator_errors['XMLRPC_RESPONSE_EMPTY'];
			$this->error = new WP_Error( $error_obj['code'], $error_obj['message'] );
			return $this->error;
		}
		if ( ! $is_xml && false !== strpos( $contents, '<methodResponse' ) ) {
			// Log it untrimmed: the text before the reply may be a blank line.
			xml_rpc_validator_logIO( 'O', 'HTTP Response Body:' );
			xml_rpc_validator_logIO( 'O', $body );
			if ( ! preg_match( '/^<(\?xml|methodResponse)\b/', $body ) ) {
				// WordPress did answer, but something printed text first: PHP then sends
				// its own Content-Type.
				$error_obj   = $xml_rpc_validator_errors['XMLRPC_RESPONSE_MALFORMED_1'];
				$this->error = new WP_Error( $error_obj['code'], $error_obj['message'] );
			} elseif ( ! $this->parse( $contents ) ) {
				$error_obj   = $xml_rpc_validator_errors['XMLRPC_RESPONSE_MALFORMED_2'];
				$this->error = new WP_Error( $error_obj['code'], $error_obj['message'] );
			} elseif ( 'fault' === $this->message->messageType ) {
				$this->error = $this->fault_error( $method );
			} else {
				$this->error = new WP_Error( 'wrong_content_type', __( 'The reply is correct, but its Content-Type is not an XML type.' ), array( 'content_type' => $content_type ) );
			}
			return $this->error;
		}

		// Validate Content-Type for XML-RPC responses.
		if ( ! $is_xml ) {
			xml_rpc_validator_logIO( 'O', 'WARNING: Expected XML content but received Content-Type: ' . $content_type );
			$this->error = new WP_Error( 'invalid_content_type', __( 'The server did not send XML. The XML-RPC endpoint may be blocked or redirected.' ), $about + array( 'content_type' => $content_type ) );
			return $this->error;
		}

		// Redirect headers on a 200 usually mean a security layer answered.
		if ( '' !== xml_rpc_validator_header_value( $this->response, 'refresh' ) || '' !== xml_rpc_validator_header_value( $this->response, 'location' ) ) {
			xml_rpc_validator_logIO( 'O', 'WARNING: Server returned redirect headers with 200 status - endpoint is likely blocked' );
			$this->error = new WP_Error( 'blocked_xmlrpc', 'XML-RPC endpoint appears to be blocked or redirected by server security.', $about );
			return $this->error;
		}

		xml_rpc_validator_logIO( 'O', 'HTTP Response Body:' );
		xml_rpc_validator_logXML( 'O', $contents );

		if ( '' === $contents ) {
			$error_obj   = $xml_rpc_validator_errors['XMLRPC_RESPONSE_EMPTY'];
			$this->error = new WP_Error( $error_obj['code'], $error_obj['message'] );
			return $this->error;
		}
		if ( '<' !== $contents[0] ) {
			$error_obj   = $xml_rpc_validator_errors['XMLRPC_RESPONSE_MALFORMED_1'];
			$this->error = new WP_Error( $error_obj['code'], $error_obj['message'] );
			return $this->error;
		}
		if ( true !== $this->check_UTF8( $contents ) ) {
			$error_obj   = $xml_rpc_validator_errors['XMLRPC_RESPONSE_CONTAINS_INVALID_CHARACTERS'];
			$this->error = new WP_Error( $error_obj['code'], $error_obj['message'] );
			return $this->error;
		}

		$malformed = $xml_rpc_validator_errors['XMLRPC_RESPONSE_MALFORMED_2'];
		if ( ! xml_rpc_validator_xml_is_plain( $contents, false ) ) {
			$this->error = new WP_Error( $malformed['code'], $malformed['message'], 'The response contains a document type declaration (<!DOCTYPE or <!ENTITY>), control characters or an element with very many attributes, which a WordPress XML-RPC response never has.' );
			return $this->error;
		}
		if ( ! $this->parse( $contents ) ) {
			$this->error = new WP_Error( $malformed['code'], $malformed['message'] );
			return $this->error;
		}

		if ( 'fault' === $this->message->messageType ) {
			$this->error = $this->fault_error( $method );
			return $this->error;
		}

		if ( ! is_array( $this->message->params ) || ! array_key_exists( 0, $this->message->params ) ) {
			$this->error = new WP_Error( $malformed['code'], $malformed['message'] );
			return $this->error;
		}
		return $this->message->params[0];
	}

	/**
	 * Parse an XML-RPC reply into $this->message, if it is safe to parse.
	 *
	 * The shared pre-parse rule: no DTD, no control characters, nothing before
	 * the first "<". The declared encoding is not checked here: WordPress's
	 * parser strips the declaration, and the bytes are checked as UTF-8, so sites
	 * with any blog_charset still pass.
	 */
	private function parse( $contents ) {
		if ( '' === $contents || true !== $this->check_UTF8( $contents ) || ! xml_rpc_validator_xml_is_plain( $contents, false ) ) {
			return false;
		}
		// WordPress refuses to parse more than 30,000 elements, which a site with many
		// tags or categories exceeds. The size of the reply is limited already.
		add_filter( 'xmlrpc_element_limit', '__return_zero', PHP_INT_MAX );
		try {
			$this->message = new XML_RPC_Validator_Message( $contents );
			return (bool) $this->message->parse();
		} catch ( Throwable $e ) {
			return false;
		} finally {
			remove_filter( 'xmlrpc_element_limit', '__return_zero', PHP_INT_MAX );
		}
	}

	/** An XML declaration must be the very first thing in a document. Some apps ignore a blank line before it, others do not. */
	function has_blank_line_before_xml() {
		return ! is_wp_error( $this->response ) && 1 === preg_match( '/^\s+<\?xml/', (string) wp_remote_retrieve_body( $this->response ) );
	}

	/** The error for the XML-RPC fault in $this->message. */
	private function fault_error( $method ) {
		global $xml_rpc_validator_utils;
		$fault_code   = $this->message->faultCode;
		$fault_string = $this->message->faultString;
		if ( is_int( $fault_code ) || ( is_string( $fault_code ) && preg_match( '/^-?\d{1,9}$/', $fault_code ) ) ) {
			$code = (int) $fault_code;
		} elseif ( is_string( $fault_code ) && '' !== $fault_code ) {
			$code = substr( $xml_rpc_validator_utils->redact( $fault_code ), 0, 64 );
		} else {
			$code = 0;
		}
		if ( 0 === $code ) {
			$code = 'xmlrpc_fault';
		}
		$message = is_scalar( $fault_string ) ? (string) $fault_string : '[the server sent a fault message that is not text]';
		$about   = array(
			'kind'   => 'fault',
			'url'    => $this->URL,
			'method' => $method,
		);
		return new WP_Error( $code, $message, array( 'xrv_context' => $about ) );
	}

	function getResponse() {
		return ( $this->message && isset( $this->message->params[0] ) ) ? $this->message->params[0] : null;
	}

	function isError() {
		return is_object( $this->error );
	}

	function getError() {
		return $this->error;
	}

	/**
	 * True when the response is valid UTF-8 and contains only characters allowed
	 * in XML 1.0 (emoji and other characters above U+FFFF are allowed).
	 */
	private function check_UTF8( $textToCheck ) {
		if ( ! preg_match( '//u', $textToCheck ) ) {
			return false; // not valid UTF-8 (includes overlong forms and surrogates)
		}
		return ! preg_match( '/[^\x{9}\x{A}\x{D}\x{20}-\x{D7FF}\x{E000}-\x{FFFD}\x{10000}-\x{10FFFF}]/u', $textToCheck );
	}
}

/* ------------------------------------------------------------------------- *
 * Shared instances (global even if this file is included inside a function)
 * ------------------------------------------------------------------------- */

global $xml_rpc_validator_utils, $xml_rpc_validator_errors;
$xml_rpc_validator_utils  = new xml_rpc_validator_utils();
$xml_rpc_validator_errors = $xml_rpc_validator_utils->xml_rpc_validator_errors;

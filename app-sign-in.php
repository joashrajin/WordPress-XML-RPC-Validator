<?php
/**
 * Can the current WordPress apps sign in to the site?
 *
 * They sign in to self-hosted sites with an application password. For that they
 * look for the REST API and read in it where the visitor can approve the app.
 * This class follows the same steps, up to the point where the visitor would
 * sign in: https://github.com/Automattic/wordpress-rs (login-spec.md).
 *
 * All requests go through Blog_Validator::fetch(), so they have the same address
 * checks, limits and time budget as the XML-RPC check.
 */

defined( 'ABSPATH' ) || exit;

final class XML_RPC_Validator_App_Sign_In {

	/** The name of the link to the REST API, in the "Link" header and in the page. */
	const LINK = 'https://api.w.org/';

	/**
	 * Longer replies are not decoded: a site can choose the names in one so that
	 * decoding 2 MB takes 8 seconds, or needs 100 MB. Sites with many plugins have
	 * more than this, and are asked for the needed part only.
	 */
	const MAX_JSON_BYTES = 262144;

	/** Most colons in it, so at most this many names. WordPress sends 8,000 without plugins. */
	const MAX_JSON_COLONS = 15000;

	/** What the apps need in the reply. They stop when one of these is missing. */
	private static $needed = array( 'name', 'description', 'url', 'home', 'namespaces', 'authentication', 'routes' );

	/** Errors of WordPress about the username and password that came with a request. */
	private static $password_errors = array( 'invalid_username', 'invalid_email', 'incorrect_password', 'application_passwords_disabled', 'application_passwords_disabled_for_user' );

	/** Plugins that can turn application passwords off, by their name in the REST API. The apps use the same list. */
	private static $plugins = array(
		'wordfence/v1'              => 'Wordfence',
		'hostinger-tools-plugin/v1' => 'Hostinger Tools',
		'fluent-auth'               => 'FluentAuth',
	);

	/**
	 * Look for the address where the visitor can approve an app.
	 *
	 * @param Blog_Validator      $client       For the address that was checked.
	 * @param Blog_Validator|null $https_client For the same address with https://, when http:// was
	 *                                          entered. The apps try both.
	 * @param bool                $is_wordpress Whether it is already known that this is a WordPress site.
	 * @return array|WP_Error Array with "type" (application-passwords or wordpress.com),
	 *                        "authorize" and "api" (addresses the site named).
	 */
	public static function check( $client, $https_client = null, $is_wordpress = false ) {
		xml_rpc_validator_logIO( 'O', 'Checking whether the current WordPress apps can sign in. They look for the REST API of the site and for application passwords in it.' );
		$found = self::try_site( $client, $is_wordpress );
		if ( is_wp_error( $found ) && $https_client ) {
			xml_rpc_validator_logIO( 'O', 'The apps also try the address with https://, so the validator does the same.' );
			$secure = self::try_site( $https_client, $is_wordpress );
			// Like the apps, show the result that got further. WordPress only looks at an
			// HTTP username when it offers application passwords, so that counts too.
			if ( self::rank( $secure ) > self::rank( $found ) || 'password' === self::kind( $secure ) || ( self::rank( $secure ) >= 3 && self::rank( $secure ) === self::rank( $found ) ) ) {
				$found = $secure;
			}
		}
		if ( is_wp_error( $found ) ) {
			xml_rpc_validator_logIO( 'O', 'No way to sign in was found: ' . XML_RPC_Validator_Diagnosis::message( $found ) );
		} else {
			xml_rpc_validator_logIO( 'O', 'The site offers a way to sign in (' . $found['type'] . '): ' . $found['authorize'] );
		}
		return $found;
	}

	/**
	 * The apps also try https:// when http:// was entered. Not with a port number,
	 * which belongs to one of the two only.
	 *
	 * @return string The https:// address, or ''.
	 */
	public static function https_address( $address ) {
		return preg_match( '#^http://([^/:?\#]+(?:[/?\#].*)?)$#is', $address, $m ) ? 'https://' . $m[1] : '';
	}

	private static function try_site( $client, $is_wordpress ) {
		$page    = $client->home_page();
		$default = $client->base_url() . '/wp-json';
		$link    = '';
		if ( ! is_wp_error( $page ) ) {
			$link = self::link_in_header( $page );
			if ( '' === $link ) {
				$html         = self::read_page( $page );
				$link         = $html['link'];
				$is_wordpress = $is_wordpress || $html['wordpress'];
			}
		}

		if ( '' !== $link ) {
			xml_rpc_validator_logIO( 'O', 'The page names the address of the REST API: ' . $link );
			$named = self::read_api( $client, $link );
			// The address can be out of date, so the apps try the usual one as well, unless
			// that is on the same server and the connection already failed.
			if ( self::is_answer( $named ) || rtrim( $link, '/' ) === $default || ( 'http_request_failed' === $named->get_error_code() && self::origin( $link ) === self::origin( $default ) ) ) {
				return $named;
			}
			$usual = self::read_api( $client, $default );
			return self::rank( $usual ) > max( 1, self::rank( $named ) ) ? $usual : $named;
		}

		if ( is_wp_error( $page ) && ! $is_wordpress && ! XML_RPC_Validator_Diagnosis::is_about_one_page( $page ) ) {
			return $page; // nothing at this address can be reached
		}
		xml_rpc_validator_logIO( 'O', 'The page does not name the address of the REST API. Trying the usual one: ' . $default );
		$usual = self::read_api( $client, $default );
		if ( self::rank( $usual ) >= 3 ) {
			return $usual;
		}
		if ( is_wp_error( $page ) ) {
			return $page;
		}

		// Neither names the REST API. A block or a failure says more than "not found".
		$status       = (int) wp_remote_retrieve_response_code( $page );
		$page_error   = $client->http_error( $page, 'home' );
		$page_refused = XML_RPC_Validator_Diagnosis::is_refusal( $page_error );
		if ( $page_refused && ! $is_wordpress ) {
			return $page_error;
		}
		if ( 1 !== self::rank( $usual ) ) {
			return $is_wordpress ? $usual : self::unsure( $usual );
		}
		if ( $page_refused || ( $status >= 300 && $status < 400 ) || ( 200 !== $status && ! $is_wordpress ) ) {
			return $page_error;
		}
		$context = array( 'xrv_context' => array( 'kind' => 'none', 'url' => $default ) );
		return $is_wordpress
			? new WP_Error( 'rest_api_hidden', __( 'The page does not name the address of the REST API, and it is not at its usual address.' ), $context )
			: new WP_Error( 'not_wordpress', __( 'The page shows no sign of WordPress, and there is no REST API at its usual address.' ), $context );
	}

	/** Note that the page showed no sign of WordPress: the address may be wrong. */
	private static function unsure( $error ) {
		$context = XML_RPC_Validator_Diagnosis::error_context( $error );
		return $context ? new WP_Error( $error->get_error_code(), $error->get_error_message(), array( 'xrv_context' => array( 'unsure' => true ) + $context ) ) : $error;
	}

	private static function origin( $url ) {
		$parts = array_change_key_case( (array) wp_parse_url( $url ) ) + array( 'scheme' => '', 'host' => '', 'port' => '' );
		return strtolower( $parts['scheme'] . '://' . $parts['host'] . ':' . $parts['port'] );
	}

	/** Whether WordPress itself answered, even if only to say no. Another address will not say more. */
	private static function is_answer( $result ) {
		return self::rank( $result ) >= 4;
	}

	/**
	 * How far the check got: 0 no connection, 1 nothing there, 2 refused, 3 a REST
	 * API that cannot be read, 4 it refuses, 5 it has no application passwords,
	 * 6 a way to sign in.
	 */
	private static function rank( $result ) {
		if ( ! is_wp_error( $result ) ) {
			return 6;
		}
		$ranks = array(
			'app'      => 5,
			'rest'     => 4,
			'password' => 4,
			'damaged'  => 3,
			'none'     => 1,
		);
		$kind  = self::kind( $result );
		if ( isset( $ranks[ $kind ] ) ) {
			return $ranks[ $kind ];
		}
		if ( 'http' === $kind ) {
			return XML_RPC_Validator_Diagnosis::is_refusal( $result ) ? 2 : 1;
		}
		return 0;
	}

	/** The kind of an error: unlike its code, the site cannot choose this. */
	private static function kind( $error ) {
		$context = XML_RPC_Validator_Diagnosis::error_context( $error );
		return isset( $context['kind'] ) ? $context['kind'] : '';
	}

	/** The address of the REST API in the "Link" header, or ''. */
	private static function link_in_header( $response ) {
		$header = substr( xml_rpc_validator_header_values( $response, 'link' ), 0, 16384 );
		preg_match_all( '/<([^<>]*)>([^<>]*)/', $header, $links, PREG_SET_ORDER );
		foreach ( $links as $link ) {
			if ( preg_match( '/;\s*rel\s*=\s*"?([^";]*)/i', $link[2], $rel ) && in_array( self::LINK, preg_split( '/[\s,]+/', $rel[1] ), true ) ) {
				return self::absolute( $link[1], $response );
			}
		}
		return '';
	}

	/** What the page itself says: the address of the REST API, and whether WordPress made it. */
	private static function read_page( $response ) {
		$found = array(
			'link'      => '',
			'wordpress' => false,
		);
		$xpath = xml_rpc_validator_html_xpath( wp_remote_retrieve_body( $response ) );
		if ( ! $xpath ) {
			return $found;
		}
		$found['link']      = self::absolute( $xpath->evaluate( 'string((//link[@rel="' . self::LINK . '"]/@href)[1])' ), $response );
		$found['wordpress'] = $xpath->evaluate(
			// Not "|": sorting very many results would take seconds.
			'boolean(//link[contains(@href,"wp-content") or contains(@href,"wp-includes")])'
			. ' or boolean(//script[contains(@src,"wp-content") or contains(@src,"wp-includes")])'
			. ' or boolean(//meta[@name="generator" and contains(@content,"WordPress")])'
		);
		return $found;
	}

	private static function absolute( $link, $response ) {
		$link = trim( $link );
		return '' === $link || strlen( $link ) > XMLRPC_VALIDATOR_MAX_URL_BYTES ? '' : (string) xml_rpc_validator_make_absolute_url( $link, $response['xrv_url'] );
	}

	/** Read the first page of the REST API, which lists the ways to sign in. */
	private static function read_api( $client, $url ) {
		$needed   = self::$needed;
		$response = $client->fetch( $url );
		if ( ! is_wp_error( $response ) && self::is_long( wp_remote_retrieve_body( $response ) ) ) {
			if ( false === strpos( wp_remote_retrieve_body( $response ), '"namespaces"' ) ) {
				return $client->http_error( $response, 'api' ); // a web page
			}
			// Sites with many plugins. The apps read all of it, but this is all that is needed here.
			xml_rpc_validator_logIO( 'O', 'The reply is long. Asking for the needed part only.' );
			array_pop( $needed ); // the list of routes is what makes it long
			$response = $client->fetch( add_query_arg( '_fields', implode( ',', $needed ), $url ) );
		}
		if ( is_wp_error( $response ) ) {
			// Say which address it was: the page itself may well have answered.
			return 'http_request_failed' === $response->get_error_code()
				? new WP_Error( 'http_request_failed', $response->get_error_message(), array( 'xrv_context' => array( 'kind' => 'connection', 'url' => $url ) ) )
				: $response;
		}
		$context = array(
			'kind'   => 'damaged',
			'url'    => $response['xrv_url'],
			'status' => (int) wp_remote_retrieve_response_code( $response ),
		);
		$body    = (string) wp_remote_retrieve_body( $response );
		if ( self::is_long( $body ) ) {
			return new WP_Error( 'reply_too_large', __( 'The reply is larger than the validator reads.' ), array( 'xrv_context' => $context ) );
		}
		if ( 0 === strpos( $body, "\xEF\xBB\xBF" ) ) {
			$body = (string) substr( $body, 3 );
		}

		list( $before, $data, $after ) = self::find_object( $body );
		if ( in_array( trim( $body ), array( '[]', '{}' ), true ) ) {
			$data = array(); // PHP writes an empty reply like the first one
		}

		$is_before = '' !== trim( $before, " \t\r\n" );
		if ( $is_before || '' !== trim( $after, " \t\r\n" ) ) {
			if ( ! self::is_api( $data, false ) ) {
				return $client->http_error( $response, 'api' );
			}
			// The whole text: a password that is cut in two is not recognised.
			$context['text'] = $is_before ? $before : $after;
			return $is_before
				? new WP_Error( 'rest_text_before', __( 'There is text before the reply of the REST API.' ), array( 'xrv_context' => $context ) )
				: new WP_Error( 'rest_text_after', __( 'There is text after the reply of the REST API.' ), array( 'xrv_context' => $context ) );
		}
		if ( is_array( $data ) && ! self::is_api( $data, true ) && isset( $data['code'], $data['message'] ) && is_string( $data['code'] ) && is_string( $data['message'] ) && '' !== $data['code'] ) {
			if ( 401 === $context['status'] && $response['xrv_sent'] && in_array( $data['code'], self::$password_errors, true ) ) {
				$context['kind'] = 'password';
				return new WP_Error( 'http_password_refused', __( 'WordPress refused the HTTP username or password that you entered.' ), array( 'xrv_context' => $context ) );
			}
			$context['kind'] = 'rest'; // the site chose the code and the text
			return new WP_Error( $data['code'], $data['message'], array( 'xrv_context' => $context ) );
		}
		// WordPress adds the header to all its replies, also to an empty one.
		if ( self::is_api( $data, true ) || ( is_array( $data ) && 200 === $context['status'] && '' !== self::link_in_header( $response ) ) ) {
			return self::read_index( $data, $needed, $context );
		}
		return $client->http_error( $response, 'api' );
	}

	/** Whether decoding this would take too much time or memory. */
	private static function is_long( $body ) {
		return strlen( $body ) > self::MAX_JSON_BYTES || substr_count( $body, ':' ) > self::MAX_JSON_COLONS;
	}

	/**
	 * Whether this is the first page of the REST API. Some sites remove parts of it, so one is
	 * enough when it is all that the site sent. A web page can have an object with one of these
	 * names in it, so with other text around it there must be two.
	 */
	private static function is_api( $data, $is_alone ) {
		if ( ! is_array( $data ) ) {
			return false;
		}
		if ( $is_alone ) {
			return isset( $data['namespaces'] ) || isset( $data['authentication'] ) || isset( $data['routes'] );
		}
		return count( array_filter( array_intersect_key( $data, array_flip( array( 'namespaces', 'authentication', 'routes' ) ) ), 'is_array' ) ) > 1;
	}

	/**
	 * Find the reply of the REST API in what the site sent. A plugin may print something before
	 * it, also with an object in it: <script>var x = {"a":1};</script>
	 *
	 * @return array The text before it, the object, the text after it. Without a reply of the REST
	 *               API, the first object. Without any object, null in place of it.
	 */
	private static function find_object( $body ) {
		$first = array( '', null, '' );
		$from  = strspn( $body, " \t\r\n" );
		$to    = strlen( rtrim( $body, " \t\r\n" ) );
		$any   = '/\{\s*+"/';
		// The reply of WordPress starts with the name of the site: look there first.
		foreach ( array( '/\{\s*+"name"\s*+:/', $any ) as $pattern ) {
			$work = 0;
			$at   = 0;
			// Objects that end are read once. The others are read again and again, so there is a limit.
			while ( $work < self::MAX_JSON_BYTES && preg_match( $pattern, $body, $match, PREG_OFFSET_CAPTURE, $at ) ) {
				$start = $match[0][1];
				$end   = self::end_of_json( $body, $start );
				$data  = $end ? json_decode( substr( $body, $start, $end - $start ), true ) : null;
				if ( ! is_array( $data ) ) {
					$work += ( $end ? $end : strlen( $body ) ) - $start;
					$at    = $start + 1;
					continue;
				}
				$at     = $end;
				$is_api = self::is_api( $data, $start <= $from && $end >= $to );
				if ( $is_api || ( $any === $pattern && null === $first[1] ) ) {
					$first = array( substr( $body, 0, $start ), $data, (string) substr( $body, $end ) );
				}
				if ( $is_api ) {
					return $first;
				}
			}
		}
		return $first;
	}

	/** Where the object that starts at $start ends, or 0 when it does not end. */
	private static function end_of_json( $body, $start ) {
		$depth = 0;
		$size  = strlen( $body );
		for ( $at = $start; $at < $size; $at++ ) {
			$at += strcspn( $body, '{}"', $at );
			$is  = substr( $body, $at, 1 );
			if ( '"' === $is ) {
				if ( ! preg_match( '/\G"(?:[^"\\\\]++|\\\\.)*+"/s', $body, $text, 0, $at ) ) {
					return 0;
				}
				$at += strlen( $text[0] ) - 1;
			} elseif ( '{' === $is ) {
				$depth++;
			} elseif ( '}' === $is && 0 === --$depth ) {
				return $at + 1;
			}
		}
		return 0;
	}

	private static function read_index( $data, $needed, $context ) {
		$missing = self::missing( $data, $needed );
		if ( $missing ) {
			$context['missing'] = $missing;
			return new WP_Error( 'rest_incomplete', __( 'The reply of the REST API is not complete.' ), array( 'xrv_context' => $context ) );
		}
		$context['kind'] = 'app';
		return self::read_ways_to_sign_in( $data, $context );
	}

	/** Which of the needed parts are missing, or are not what the apps expect. */
	private static function missing( $data, $needed ) {
		$missing = array();
		foreach ( $needed as $name ) {
			$value = isset( $data[ $name ] ) ? $data[ $name ] : null;
			if ( 'namespaces' === $name ) {
				$ok = is_array( $value ) && array_values( $value ) === $value && array_filter( $value, 'is_string' ) === $value;
			} elseif ( 'authentication' === $name ) {
				$ok = is_array( $value );
			} elseif ( 'routes' === $name ) {
				$ok = is_array( $value ) && array_filter( array_keys( $value ), 'is_string' );
			} else {
				$ok = is_string( $value );
			}
			if ( ! $ok ) {
				$missing[] = $name;
			}
		}
		return $missing;
	}

	private static function read_ways_to_sign_in( $data, $context ) {
		$ways = $data['authentication'];
		if ( isset( $ways['application-passwords']['endpoints']['authorization'] ) && self::is_web_address( $ways['application-passwords']['endpoints']['authorization'] ) ) {
			return array(
				'type'      => 'application-passwords',
				'authorize' => $ways['application-passwords']['endpoints']['authorization'],
				'api'       => $context['url'],
			);
		}
		if ( isset( $ways['oauth2']['authorize'] ) && self::is_web_address( $ways['oauth2']['authorize'] ) && preg_match( '/(^|\.)wordpress\.com$/i', (string) wp_parse_url( $ways['oauth2']['authorize'], PHP_URL_HOST ) ) ) {
			return array(
				'type'      => 'wordpress.com',
				'authorize' => $ways['oauth2']['authorize'],
				'api'       => $context['url'],
			);
		}
		$context['plugins'] = array();
		foreach ( self::$plugins as $namespace => $name ) {
			if ( in_array( $namespace, $data['namespaces'], true ) ) {
				$context['plugins'][] = $name;
			}
		}
		// WordPress leaves application passwords out when the request did not use
		// HTTPS, or when it does not know that it did.
		$context['http'] = 0 === stripos( $context['url'], 'http://' ) || ( isset( $data['url'] ) && is_string( $data['url'] ) && 0 === stripos( $data['url'], 'http://' ) );
		return new WP_Error( 'app_passwords_off', __( 'The REST API does not offer application passwords.' ), array( 'xrv_context' => $context ) );
	}

	private static function is_web_address( $url ) {
		return is_string( $url ) && strlen( $url ) <= XMLRPC_VALIDATOR_MAX_URL_BYTES && preg_match( '#^https?://#i', $url ) && wp_parse_url( $url, PHP_URL_HOST );
	}
}

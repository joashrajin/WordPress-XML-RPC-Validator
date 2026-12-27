<?php
/**
 * Template for the validator page (selected by xml_rpc_validator_page_template()).
 *
 * Flow: home form -> check_step1 (discover + validate the endpoint, then look for
 * the sign-in that the current WordPress apps use) ->
 * check_step2 (sign in, list blogs) -> deep test via AJAX.
 * Every step that makes outbound requests needs a POST with a valid nonce and
 * is rate limited. A link with ?auto_check=true&site_url=... pre-fills the home
 * form and submits it from the visitor's browser.
 */

defined( 'ABSPATH' ) || exit;

global $xml_rpc_validator_utils;
require_once __DIR__ . '/commons.php';

if ( ! defined( 'DONOTCACHEPAGE' ) ) {
	define( 'DONOTCACHEPAGE', true ); // pages carry nonces and, after step 1, credentials
}
nocache_headers();
if ( ! headers_sent() ) {
	// WordPress before 6.8 leaves out no-store for visitors who are not signed in.
	header( 'Cache-Control: no-cache, no-store, private, must-revalidate, max-age=0' );
}

// Never act on a request made by a validator: that is how request loops start.
if ( xml_rpc_validator_loop_detected() ) {
	status_header( 508, 'Loop Detected' ); // WordPress has no built-in description for 508, and silently skips codes it cannot describe
	header( 'Content-Type: text/plain; charset=utf-8' );
	echo 'Refusing to run: this request came from an XML-RPC validator.';
	return;
}

send_frame_options_header();

$xrv_is_post = isset( $_SERVER['REQUEST_METHOD'] ) && 'POST' === $_SERVER['REQUEST_METHOD'];
$xrv_action  = $xrv_is_post ? xml_rpc_validator_post( 'action' ) : '';
if ( ! in_array( $xrv_action, array( 'check_step1', 'check_step2' ), true ) ) {
	$xrv_action = 'home';
}
$xrv_auto_check = ( 'home' === $xrv_action && 'true' === xml_rpc_validator_get( 'auto_check' ) );

/** Rate-limit, then take a concurrency slot. Returns '' or an error message. */
$xrv_gate = function ( $limits ) {
	$admitted = XML_RPC_Validator_Limits::admit( $limits );
	if ( is_wp_error( $admitted ) ) {
		return $admitted->get_error_message();
	}
	$slot = XML_RPC_Validator_Limits::acquire_slot();
	return is_wp_error( $slot ) ? $slot->get_error_message() : '';
};

/** The buttons under a result. $report: plain text for "Copy report", or ''. */
$xrv_actions = function ( $report = '' ) {
	?>
	<div class="xrv-actions">
		<?php if ( '' !== $report ) : ?>
		<button type="button" id="xrv_copy_report" class="xrv-button"><?php esc_html_e( 'Copy report' ); ?></button>
		<?php endif; ?>
		<a class="xrv-button" href="<?php echo esc_url( get_permalink( get_the_ID() ) ); ?>"><?php esc_html_e( 'Check another site' ); ?></a>
		<span id="xrv_copy_status" role="status" aria-live="polite"></span>
	</div>
	<?php if ( '' !== $report ) : ?>
	<textarea id="xrv_report" class="xrv-report" rows="12" readonly hidden aria-label="<?php esc_attr_e( 'Report' ); ?>"><?php echo xml_rpc_validator_esc( $report ); ?></textarea>
	<?php endif; ?>
	<?php
};

/**
 * The result of XML_RPC_Validator_App_Sign_In::check().
 *
 * @param array|WP_Error  $app     That result.
 * @param string|WP_Error $xmlrpc  The result of the XML-RPC check.
 * @param bool            $has_401 Whether an HTTP username was entered.
 */
$xrv_app_result = function ( $app, $xmlrpc, $has_401 ) {
	?>
	<h2 class="xrv-part"><?php esc_html_e( 'App sign-in' ); ?></h2>
	<?php
	if ( XML_RPC_Validator_Diagnosis::is_same_failure( $xmlrpc, $app ) ) :
		?>
		<div class="xrv-result xrv-warning" id="xrv_app"><?php esc_html_e( 'This could not be checked, for the same reason.' ); ?></div>
		<?php
	elseif ( is_wp_error( $app ) ) :
		$unclear = XML_RPC_Validator_Diagnosis::is_inconclusive( $app );
		?>
		<div class="xrv-result <?php echo $unclear ? 'xrv-warning' : 'xrv-failed'; ?>" id="xrv_app" data-xrv-code="<?php echo esc_attr( XML_RPC_Validator_Diagnosis::line( $app->get_error_code(), 80 ) ); ?>">
			<?php echo XML_RPC_Validator_Diagnosis::html( $app, 'app' ); // Escaped inside html(). ?>
			<?php if ( ! $unclear ) : ?>
			<div class="xrv-text"><?php esc_html_e( 'The current WordPress apps sign in this way, so they may not be able to connect until this is solved.' ); ?>
				<?php
				if ( ! is_wp_error( $xmlrpc ) ) {
					esc_html_e( 'XML-RPC is reachable, so other apps and services that use it may still be able to connect.' );
				}
				?>
			</div>
			<?php endif; ?>
		</div>
		<?php
	elseif ( 'wordpress.com' === $app['type'] ) :
		?>
		<div class="xrv-result xrv-passed" id="xrv_app">
			<strong class="xrv-title"><?php esc_html_e( 'The apps sign in with a WordPress.com account' ); ?></strong>
			<div class="xrv-text"><?php esc_html_e( 'This site is on WordPress.com. In the app, choose to continue with WordPress.com and use the account that the site belongs to.' ); ?></div>
		</div>
		<?php
	else :
		?>
		<div class="xrv-result xrv-passed" id="xrv_app">
			<strong class="xrv-title"><?php esc_html_e( 'The site offers the sign-in that the apps use' ); ?></strong>
			<div class="xrv-text"><?php esc_html_e( 'The current WordPress apps sign in with an application password. For that they open this page, where you approve the app:' ); ?> <em><?php echo xml_rpc_validator_esc( XML_RPC_Validator_Diagnosis::line( $app['authorize'], 300 ) ); ?></em></div>
			<?php if ( $has_401 ) : ?>
			<div class="xrv-text"><?php esc_html_e( 'You entered an HTTP username. If the server really asks for one, the apps cannot sign in: application passwords do not work together with a server password.' ); ?></div>
			<?php endif; ?>
			<?php if ( is_wp_error( $xmlrpc ) ) : ?>
			<div class="xrv-text"><?php esc_html_e( 'Correct the XML-RPC problem as well: the app for iPhone and iPad still uses XML-RPC after signing in.' ); ?></div>
			<?php endif; ?>
			<div class="xrv-text"><?php esc_html_e( 'This check does not sign in. If the app still cannot connect after you approve it, ask your host whether the server removes the “Authorization” header from requests.' ); ?></div>
		</div>
		<?php
	endif;
};

// Send a result page in one piece when the check is done. Otherwise the browser
// swaps the form and its progress message for a blank page while the check runs.
if ( 'home' !== $xrv_action ) {
	ob_start();
}

include __DIR__ . '/header.php';
?> <div id="xmlrpc_validator_main"> <?php

if ( 'home' === $xrv_action ) :

	$prefill_url = xml_rpc_validator_get( 'site_url' );
	$prefill_ua  = xml_rpc_validator_get( 'user_agent' );
	$has_ua      = '' !== $prefill_ua;
	?>
	<form name="loginform" id="loginform" action="<?php echo esc_url( get_permalink( get_the_ID() ) ); ?>" method="post" onsubmit="return xml_rpc_validator.check_url() &amp;&amp; xml_rpc_validator.show_progress( this );">
		<?php wp_nonce_field( 'checkstep1', 'name_of_nonce_field_checkstep1', false ); ?>
		<p class="intro">Enter the address of a WordPress site to check that its XML-RPC endpoint works and that it offers the sign-in the WordPress apps use.</p>
		<div class="tipcontainer"><span class="errortipwrap"><span class="errortiptext">Please Try Again</span></span></div>
		<p>
			<label for="site_url" title="Address of site to Validate">Address</label>
			<input type='text' name='site_url' id='site_url' class='input' value='<?php echo esc_attr( $prefill_url ); ?>' size='30' tabindex='10' placeholder='https://example.com' autocomplete='url' autocapitalize='none' spellcheck='false'/>
		</p>
		<a href="#" id="xmlrpc_validator_advanced_settings_switcher" onclick="xml_rpc_validator.toggle_advanced_settings( ); return false;">More Options</a>
		<fieldset id="xmlrpc_validator_advanced_settings" style="display:none;">
			<p>
			<label for="user_agent_selection"><?php _e( 'User Agent' ); ?></label>
				<select id="user_agent_selection">
				<?php if ( ! $has_ua ) { ?>
				  <option value="custom">Custom User Agent</option>
				  <option selected="selected" value="WordPress XML-RPC Client">WordPress XML-RPC Client</option>
				<?php } else { ?>
				  <option selected="selected" value="">Custom User Agent</option>
				  <option value="WordPress XML-RPC Client">WordPress XML-RPC Client</option>
				<?php } ?>
				  <?php // As sent by WordPress for Android 28.3 and WordPress for iOS 27.5 (December 2026). ?>
				  <option value="Dalvik/2.1.0 (Linux; U; Android 16; Pixel 9 Build/BP2A.250605.031.A2) wp-android/28.3">WordPress for Android</option>
				  <option value="Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 wp-iphone/27.5">WordPress for iPhone</option>
				  <option value="Mozilla/5.0 (iPad; CPU OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 wp-iphone/27.5">WordPress for iPad</option>
				</select>
				<input type='text' name='user_agent' id='user_agent' class='input' value='<?php echo esc_attr( $has_ua ? $prefill_ua : 'WordPress XML-RPC Client/1.1' ); ?>' size='70' aria-label='<?php esc_attr_e( 'User Agent' ); ?>'/>
			</p>
			<div id="xmlrpc_validator_http_auth">
			<br/>
			<p>
				<label for="enable_401_auth_checkbox"><?php _e( 'Enable HTTP Auth' ); ?></label>
				<input type="checkbox" name="enable_401_auth" id="enable_401_auth_checkbox" value="yes" />
			</p>
			<p style="margin-top:10px">
				<label for="HTTP_auth_user_login"><?php _e( 'Username' ); ?></label>
				<input type="text" name="HTTP_auth_user_login" id="HTTP_auth_user_login" class="input" value="" size="20" tabindex="200" autocomplete="off" />
			</p>
			<p style="margin-top:10px;margin-bottom:10px;">
				<label for="HTTP_auth_user_pass"><?php _e( 'Password' ); ?></label>
				<input type="password" name="HTTP_auth_user_pass" id="HTTP_auth_user_pass" class="input" value="" size="20" tabindex="210" autocomplete="new-password" />
			</p>
			</div>
		</fieldset>

		<p class="submit_button">
			<input type="submit" name="wp-submit" id="wp-submit" value="<?php esc_attr_e( 'Check' ); ?>" />
		</p>

		<div class="xrv-progress" role="status" aria-live="polite"></div>

		<input type="hidden" name="action" value="check_step1"/>
	</form>
	<?php if ( $xrv_auto_check && '' !== $prefill_url ) : ?>
	<script>
	/* ?auto_check=true: submit the pre-filled form from the browser. */
	document.addEventListener( 'DOMContentLoaded', function () {
		var form = document.getElementById( 'loginform' );
		if ( form && window.xml_rpc_validator && xml_rpc_validator.check_url() ) {
			xml_rpc_validator.show_progress( form );
			form.submit();
		}
	} );
	</script>
	<?php endif; ?>
	<?php

elseif ( 'check_step1' === $xrv_action ) :

	$error              = '';
	$unescaped_site_url = '';
	$scheme_added       = false;
	if ( ! wp_verify_nonce( xml_rpc_validator_post( 'name_of_nonce_field_checkstep1' ), 'checkstep1' ) ) {
		$error = 'Sorry, your session expired. Please go back and try again.';
	} elseif ( '' !== xml_rpc_validator_too_long() ) {
		$error = xml_rpc_validator_too_long();
	} else {
		$unescaped_site_url = trim( xml_rpc_validator_post( 'site_url' ) );
		if ( in_array( $unescaped_site_url, array( '', 'http://', 'https://', 'Enter a blog URL' ), true ) ) {
			$error = __( 'Please enter a blog URL' );
		} else {
			if ( ! preg_match( '#^[a-z][a-z0-9+.\-]*://#i', $unescaped_site_url ) ) {
				$unescaped_site_url = 'https://' . $unescaped_site_url; // prefer an encrypted connection
				$scheme_added       = true;
			}
			$base_url = preg_replace( '|^(?:https?://)?([^/?#]+).*$|i', '$1', $unescaped_site_url );
			// International domain names: convert the host to punycode (xn--...) so the
			// rest of the check works on the name that is actually looked up.
			if ( is_string( $base_url ) && preg_match( '/[^\x00-\x7f]/', $base_url ) && preg_match( '/^([^:]+)(:\d{1,5})?$/', $base_url, $host_parts ) ) {
				$ascii_host = xml_rpc_validator_idn_to_ascii( $host_parts[1] );
				if ( false !== $ascii_host ) {
					$ascii_base         = $ascii_host . ( isset( $host_parts[2] ) ? $host_parts[2] : '' );
					$unescaped_site_url = preg_replace( '#^(https?://)' . preg_quote( $base_url, '#' ) . '#i', '${1}' . $ascii_base, $unescaped_site_url, 1 );
					$base_url           = $ascii_base;
				}
			}
			if ( ! is_string( $base_url ) || ! preg_match( '/^[-.a-z0-9]+(:\d{1,5})?$/i', $base_url ) ) {
				$error = preg_match( '/[^\x00-\x7f]/', (string) $base_url )
					? __( 'Please enter this international domain name in its xn-- (punycode) form.' )
					: __( 'Please enter a valid blog URL, for example https://example.com' );
			}
		}
	}
	if ( '' === $error ) {
		$xrv_limits = array( 'check' => XML_RPC_Validator_Limits::client_key() );
		// With HTTP Basic credentials this check is also a password attempt on the
		// site, so it counts against the site's allowance too.
		if ( '' !== xml_rpc_validator_post( 'enable_401_auth' ) ) {
			$xrv_limits['target'] = XML_RPC_Validator_Limits::target_key( $unescaped_site_url );
		}
		$xrv_limits['global'] = 'all';
		$error                = $xrv_gate( $xrv_limits );
	}

	if ( '' !== $error ) :
		?><p class="cross xrv-banner"><?php echo esc_html( $error ); ?></p>
		<?php
		$xrv_actions();
	else :
		XML_RPC_Validator_HTTP::start_run();
		$user_agent_selected = xml_rpc_validator_post( 'user_agent' );
		if ( '' === $user_agent_selected ) {
			$user_agent_selected = 'WordPress XML-RPC Client';
		}
		$enable_401_auth      = '' !== xml_rpc_validator_post( 'enable_401_auth' );
		$HTTP_auth_user_login = xml_rpc_validator_post( 'HTTP_auth_user_login' );
		$HTTP_auth_user_pass  = xml_rpc_validator_post( 'HTTP_auth_user_pass' );

		if ( $enable_401_auth ) {
			xml_rpc_validator_logIO( 'O', 'HTTP auth enabled' );
		}
		$make_client = function ( $url ) use ( $user_agent_selected, $enable_401_auth, $HTTP_auth_user_login, $HTTP_auth_user_pass ) {
			$client = new Blog_Validator( esc_url_raw( $url ) );
			$client->setUserAgent( $user_agent_selected );
			if ( $enable_401_auth ) {
				$client->setHTTPCredential( $HTTP_auth_user_login, $HTTP_auth_user_pass );
			}
			return $client;
		};

		$client            = $make_client( $unescaped_site_url );
		$xmlrpcEndpointURL = $client->find_and_validate_xmlrpc_endpoint();

		// No scheme was typed and HTTPS could not connect (or the site sends HTTPS
		// visitors to plain HTTP): try plain HTTP once, as the validator did before
		// it preferred HTTPS. Never with HTTP Basic credentials, which would then
		// travel unencrypted without the user having chosen http://.
		$https_failed = $scheme_added && is_wp_error( $xmlrpcEndpointURL ) && in_array( $xmlrpcEndpointURL->get_error_code(), array( 'http_request_failed', 'insecure_redirect', 'tls_unavailable' ), true );
		$http_hint    = '';
		if ( $https_failed && $enable_401_auth ) {
			$http_hint = 'The site could not be reached over HTTPS. If it only supports plain HTTP, enter its address starting with http:// (your HTTP Basic password will then be sent unencrypted).';
		} elseif ( $https_failed ) {
			xml_rpc_validator_logIO( 'O', 'Could not connect over HTTPS; trying plain HTTP because no scheme was entered.' );
			$http_url    = 'http://' . substr( $unescaped_site_url, strlen( 'https://' ) );
			$http_client = $make_client( $http_url );
			$http_result = $http_client->find_and_validate_xmlrpc_endpoint();
			// If plain HTTP fails as well, show what the site said over HTTP, unless it
			// said nothing, only sent the visitor back to HTTPS, or said "not here" while
			// the HTTPS error has a clear cause.
			$keep_https = false;
			if ( ! is_wp_error( $http_result ) ) {
				$https_warning = XML_RPC_Validator_Diagnosis::https_warning( $xmlrpcEndpointURL, $http_result );
				if ( '' !== $https_warning ) {
					$http_client->warnings[] = $https_warning;
				}
			} else {
				$no_answer    = in_array( $http_result->get_error_code(), array( 'http_request_failed', 'time_budget_exceeded', 'unsafe_url' ), true );
				$clear_reason = 'insecure_redirect' === $xmlrpcEndpointURL->get_error_code() || XML_RPC_Validator_Diagnosis::is_certificate_error( $xmlrpcEndpointURL );
				$keep_https   = $no_answer || XML_RPC_Validator_Diagnosis::is_https_redirect( $http_result ) || ( $clear_reason && XML_RPC_Validator_Diagnosis::is_weak( $http_result ) );
			}
			if ( ! $keep_https ) {
				$unescaped_site_url = $http_url;
				$client             = $http_client;
				$xmlrpcEndpointURL  = $http_result;
			}
		}

		$https_address = $https_failed ? '' : XML_RPC_Validator_App_Sign_In::https_address( $unescaped_site_url );
		$xrv_app       = XML_RPC_Validator_App_Sign_In::check( $client, '' !== $https_address ? $make_client( $https_address ) : null, ! is_wp_error( $xmlrpcEndpointURL ) );

		$xrv_report = XML_RPC_Validator_Diagnosis::report( $unescaped_site_url, $xmlrpcEndpointURL, $client->warnings, $user_agent_selected, $xrv_app );
		?>
		<h2 class="xrv-part"><?php esc_html_e( 'XML-RPC' ); ?></h2>
		<?php
		if ( is_wp_error( $xmlrpcEndpointURL ) ) {
			?>
			<div class="xrv-result xrv-failed" data-xrv-code="<?php echo esc_attr( XML_RPC_Validator_Diagnosis::line( $xmlrpcEndpointURL->get_error_code(), 80 ) ); ?>">
				<div class="xrv-site"><?php echo esc_html( $unescaped_site_url ); ?></div>
				<?php
				echo $xml_rpc_validator_utils->printErrors( $xmlrpcEndpointURL ); // Escaped inside printErrors().
				if ( '' !== $http_hint ) {
					?><div class="xrv-text"><?php echo esc_html( $http_hint ); ?></div><?php
				}
				?>
			</div>
			<?php
			$xrv_app_result( $xrv_app, $xmlrpcEndpointURL, $client->has_http_credentials() );
			$xrv_actions( $xrv_report );
		} else {
			$endpoint_host   = (string) wp_parse_url( $xmlrpcEndpointURL, PHP_URL_HOST );
			$endpoint_scheme = strtolower( (string) wp_parse_url( $xmlrpcEndpointURL, PHP_URL_SCHEME ) );
			?>
			<div class="xrv-result xrv-passed">
				<div class="xrv-site"><?php echo esc_html( $unescaped_site_url ); ?></div>
				<strong class="xrv-title">XML-RPC is reachable and answers correctly</strong>
				<div class="xrv-text">If an app asks for the XML-RPC address, use <em><?php echo esc_html( $xmlrpcEndpointURL ); ?></em></div>
				<div class="xrv-text">This check does not sign in. If an app still cannot connect, sign-in over XML-RPC may be turned off or blocked on the site. Look for that setting in your security plugin, or ask your host.</div>
			</div>
			<?php foreach ( $client->warnings as $xrv_warning ) : ?>
			<div class="xrv-result xrv-warning"><?php echo esc_html( $xrv_warning ); ?></div>
			<?php endforeach; ?>
			<?php $xrv_app_result( $xrv_app, $xmlrpcEndpointURL, $client->has_http_credentials() ); ?>
			<?php $xrv_actions( $xrv_report ); ?>
			<form name="credentialInfoform" id="credentialInfoform" action="<?php echo esc_url( get_permalink( get_the_ID() ) ); ?>" method="post" autocomplete="off" onsubmit="return xml_rpc_validator.check_credentials() &amp;&amp; xml_rpc_validator.show_progress( this );">
				<p>Please insert your credentials below to start a deep test of the blog.
				Your username and password are sent to <strong><?php echo esc_html( $endpoint_host ); ?></strong> and, during the deep test, to the blog you pick from the list it returns. They are not stored.</p>
				<?php if ( 'https' !== $endpoint_scheme ) : ?>
				<p class="cross xrv-banner">Warning: this endpoint uses plain HTTP, so your password would be sent unencrypted.</p>
				<?php endif; ?>
				<?php wp_nonce_field( 'checkstep2', 'name_of_nonce_field_checkstep2', false ); ?>
				<p style="margin-top:10px">
					<label for="xrv_user_login"><?php _e( 'Username' ); ?></label>
					<input type="text" name="xrv_user_login" id="xrv_user_login" class="input" value="" size="20" tabindex="20" autocomplete="off" />
				</p>
				<p style="margin-top:10px;margin-bottom:10px;">
					<label for="xrv_user_pass"><?php _e( 'Password' ); ?></label>
					<input type="password" name="xrv_user_pass" id="xrv_user_pass" class="input" value="" size="20" tabindex="30" autocomplete="new-password" />
				</p>
				<p class="submit_button">
					<input type="submit" name="wp-submit" id="wp-submit" class="button-primary" value="<?php esc_attr_e( 'Check' ); ?>" tabindex="1000" />
				</p>
				<div class="xrv-progress" role="status" aria-live="polite"></div>

				<input type="hidden" name="site_url" value="<?php echo esc_attr( $unescaped_site_url ); ?>"/>
				<input type="hidden" name="xmlrpc_url" value="<?php echo esc_attr( $xmlrpcEndpointURL ); ?>"/>
				<input type="hidden" name="xmlrpc_token" value="<?php echo esc_attr( xml_rpc_validator_endpoint_token( $xmlrpcEndpointURL ) ); ?>"/>
				<input type="hidden" name="action" value="check_step2"/>
				<input type="hidden" name="user_agent" value="<?php echo esc_attr( $user_agent_selected ); ?>"/>
				<?php if ( $enable_401_auth ) { ?>
				<input type="hidden" name="enable_401_auth" value="yes" />
				<input type="hidden" name="HTTP_auth_user_login" value="<?php echo esc_attr( $HTTP_auth_user_login ); ?>" />
				<input type="hidden" name="HTTP_auth_user_pass" value="<?php echo esc_attr( $HTTP_auth_user_pass ); ?>" />
				<?php } ?>
			</form>
			<?php
		}
	endif;

elseif ( 'check_step2' === $xrv_action ) :

	$error      = '';
	$site_url   = xml_rpc_validator_post( 'site_url' );
	$xmlrpc_url = xml_rpc_validator_post( 'xmlrpc_url' );
	$login      = xml_rpc_validator_post( 'xrv_user_login' );
	$password   = xml_rpc_validator_post( 'xrv_user_pass' );

	if ( ! wp_verify_nonce( xml_rpc_validator_post( 'name_of_nonce_field_checkstep2' ), 'checkstep2' ) ) {
		$error = 'Sorry, your session expired. Please start the check again.';
	} elseif ( ! xml_rpc_validator_endpoint_token_valid( $xmlrpc_url, xml_rpc_validator_post( 'xmlrpc_token' ) ) ) {
		$error = 'Sorry, this check has expired. Please start it again.';
	} elseif ( '' === $login || '' === $password ) {
		$error = 'Please enter a username and password.';
	} else {
		$error = xml_rpc_validator_too_long();
	}
	if ( '' === $error ) {
		$error = $xrv_gate(
			array(
				'login'  => XML_RPC_Validator_Limits::client_key(),
				'target' => XML_RPC_Validator_Limits::target_key( $xmlrpc_url ),
				'global' => 'all',
			)
		);
	}

	if ( '' !== $error ) :
		?><p class="cross xrv-banner"><?php echo esc_html( $error ); ?></p>
		<?php
		$xrv_actions();
	else :
		XML_RPC_Validator_HTTP::start_run();
		$client = new Blog_Validator( esc_url_raw( $site_url ) );
		$client->xmlrpc_endpoint_URL = $xmlrpc_url;
		$client->setWPCredential( $login, $password );
		$user_agent_selected = xml_rpc_validator_post( 'user_agent' );
		$client->setUserAgent( $user_agent_selected );

		$enable_401_auth = '' !== xml_rpc_validator_post( 'enable_401_auth' );
		$req_http_login  = xml_rpc_validator_post( 'HTTP_auth_user_login' );
		$req_http_pass   = xml_rpc_validator_post( 'HTTP_auth_user_pass' );
		if ( $enable_401_auth ) {
			xml_rpc_validator_logIO( 'O', 'HTTP auth enabled' );
			$client->setHTTPCredential( $req_http_login, $req_http_pass );
		}

		$basicCallsRes = $client->getUsersBlogs();

		if ( is_wp_error( $basicCallsRes ) ) {
			?>
			<div class="xrv-result xrv-failed" data-xrv-code="<?php echo esc_attr( XML_RPC_Validator_Diagnosis::line( $basicCallsRes->get_error_code(), 80 ) ); ?>">
				<div class="xrv-site"><?php echo esc_html( $xmlrpc_url ); ?></div>
				<?php echo $xml_rpc_validator_utils->printErrors( $basicCallsRes ); // Escaped inside printErrors(). ?>
			</div>
			<?php
			$xrv_actions();
		} elseif ( empty( $client->userBlogs ) ) {
			?><p class="cross xrv-banner">The site did not return any blogs for this account.</p>
			<?php
		} else {
			?>
			<form name="xml_rpc_single_site_form" id="xml_rpc_single_site_form" action="#" method="post" onsubmit="return false;" autocomplete="off">
			<p>Please select the blog you wanna test:</p>
			<?php
			$endpoint_https = 'https' === strtolower( (string) wp_parse_url( $xmlrpc_url, PHP_URL_SCHEME ) );
			$endpoint_host  = strtolower( (string) wp_parse_url( $xmlrpc_url, PHP_URL_HOST ) );
			foreach ( $client->userBlogs as $blog ) {
				$blog_url = $blog['xmlrpc'];
				// Do not downgrade: a blog on the same host as an HTTPS endpoint is tested over HTTPS.
				if ( $endpoint_https && 'http' === strtolower( (string) wp_parse_url( $blog_url, PHP_URL_SCHEME ) ) && strtolower( (string) wp_parse_url( $blog_url, PHP_URL_HOST ) ) === $endpoint_host ) {
					$blog_url = 'https://' . substr( $blog_url, strlen( 'http://' ) );
				}
				$notes = array();
				if ( ! xml_rpc_validator_same_site( $xmlrpc_url, $blog_url ) ) {
					/* translators: %s: host name. */
					$notes[] = sprintf( 'a different site: your password will also be sent to %s', (string) wp_parse_url( $blog_url, PHP_URL_HOST ) );
				}
				if ( 'https' !== strtolower( (string) wp_parse_url( $blog_url, PHP_URL_SCHEME ) ) ) {
					$notes[] = 'plain HTTP: your password would be sent unencrypted';
				}
				// Values come from the remote server: escape them, and sign the URL so
				// the AJAX endpoint only accepts URLs that came from this list.
				echo '<p style="margin-top:10px"><label><input type="radio" name="single_site_xmlrpc_url" value="' . esc_attr( $blog_url ) . '" data-token="' . esc_attr( xml_rpc_validator_endpoint_token( $blog_url ) ) . '"> ' . esc_html( $blog['blogName'] ) . ' - ' . esc_html( $blog_url ) . '</label>'
					. ( $notes ? ' <em class="xrv-note">(' . esc_html( implode( '; ', $notes ) ) . ')</em>' : '' ) . '</p>';
			}
			if ( $client->more_blogs ) {
				/* translators: %d: number of blogs. */
				echo '<p class="xrv-note">' . esc_html( sprintf( __( 'Only the first %d blogs are listed. To test another one, check its own address.' ), count( $client->userBlogs ) ) ) . '</p>';
			}
			?>
			<input type="hidden" name="xrv_user_login" id="xrv_user_login" value="<?php echo esc_attr( $login ); ?>"/>
			<input type="hidden" name="xrv_user_pass" id="xrv_user_pass" value="<?php echo esc_attr( $password ); ?>"/>
			<input type="hidden" name="site_url" id="xrv_site_url" value="<?php echo esc_attr( $site_url ); ?>"/>
			<input type="hidden" name="user_agent" id="user_agent" value="<?php echo esc_attr( $user_agent_selected ); ?>"/>
			<?php if ( $enable_401_auth ) { ?>
				<input type="hidden" id="enable_401_auth" name="enable_401_auth" value="yes" />
				<input type="hidden" id="HTTP_auth_user_login" name="HTTP_auth_user_login" value="<?php echo esc_attr( $req_http_login ); ?>" />
				<input type="hidden" id="HTTP_auth_user_pass" name="HTTP_auth_user_pass" value="<?php echo esc_attr( $req_http_pass ); ?>" />
			<?php } ?>
			<p class="submit_button">
			<input type="submit" name="xml_rpc_single_site_form-submit" id="xml_rpc_single_site_form-submit" class="button-primary" value="<?php esc_attr_e( 'Check' ); ?>" tabindex="1000"/>
			</p>
			</form>
			<div id="xmlrpc_validator_ajax_calls_response" style="display:none">
					<p id="check_wp_version" class="wait">WordPress Version</p>
					<p id="xml_rpc_error_check_wp_version" class="xml_rpc_error" style="display:none"></p>

					<p id="get_options" class="wait">wp.getOptions</p>
					<p id="xml_rpc_error_get_options" class="xml_rpc_error" style="display:none"></p>

					<p id="get_post_formats" class="wait">wp.getPostFormats</p>
					<p id="xml_rpc_error_get_post_formats" class="xml_rpc_error" style="display:none"></p>

					<p id="get_categories" class="wait">wp.getCategories</p>
					<p id="xml_rpc_error_get_categories" class="xml_rpc_error" style="display:none"></p>

					<p id="get_tags" class="wait">wp.getTags</p>
					<p id="xml_rpc_error_get_tags" class="xml_rpc_error" style="display:none"></p>

					<p id="get_post_status_list" class="wait">wp.getPostStatusList</p>
					<p id="xml_rpc_error_get_post_status_list" class="xml_rpc_error" style="display:none"></p>

					<p id="get_comments" class="wait">wp.getComments</p>
					<p id="xml_rpc_error_get_comments" class="xml_rpc_error" style="display:none"></p>

					<p id="get_page_list" class="wait">wp.getPageList</p>
					<p id="xml_rpc_error_get_page_list" class="xml_rpc_error" style="display:none"></p>

					<p id="upload_picture" class="wait">metaWeblog.newMediaObject (uploads a small test image to the Media Library)</p>
					<p id="xml_rpc_error_upload_picture" class="xml_rpc_error" style="display:none"></p>
			</div>
			<?php
		}
	endif;

endif;
?>
</div>
<?php include __DIR__ . '/footer.php';

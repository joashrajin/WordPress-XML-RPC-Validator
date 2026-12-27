<?php defined( 'ABSPATH' ) || exit; ?><!DOCTYPE html>
<html <?php language_attributes(); ?>>
<head>
<meta charset="<?php bloginfo( 'charset' ); ?>" />
<meta name="viewport" content="width=device-width, initial-scale=1.0, minimum-scale=1.0">
<?php if ( ! current_theme_supports( 'title-tag' ) && ! ( function_exists( 'wp_is_block_theme' ) && wp_is_block_theme() ) ) : // block themes print their own title ?>
<title><?php echo esc_html( wp_get_document_title() ); ?></title>
<?php endif; ?>
<?php
global $ua_info;

$xrv_page_url = get_permalink( get_the_ID() );

wp_enqueue_style( 'xml_rpc_validator_stylesheet', XMLRPC_VALIDATOR__PLUGIN_URL . '/xml-rpc-validator.css', array(), XMLRPC_VALIDATOR_VERSION );
wp_enqueue_script( 'xml-rpc-validator-script', XMLRPC_VALIDATOR__PLUGIN_URL . '/xml-rpc-validator.js', array( 'jquery' ), XMLRPC_VALIDATOR_VERSION );
// The deep-test AJAX calls go to this same page (the template filter routes
// action=ajax_calls to xml-rpc-validator-ajax.php), whatever the front page is.
wp_localize_script(
	'xml-rpc-validator-script',
	'XML_RPC_Setting',
	array(
		'ajax_url'    => esc_url_raw( $xrv_page_url ),
		'nonce'       => wp_create_nonce( 'xml-rpc-ajax-nonce' ),
		'max_seconds' => (int) ceil( XML_RPC_Validator_HTTP::budget() ),
	)
);

if ( $ua_info->is_blackbeberry() ) { ?>
<!-- detected a BB device -->
<meta name="HandheldFriendly" content="true" />
<?php } elseif ( $ua_info->is_iphone_or_ipod() || $ua_info->is_android() || $ua_info->is_opera_mobile() ) { ?>
<!-- detected an HighEnd device -->
<?php } elseif ( $ua_info->is_WindowsPhone7() ) { ?>
<!-- detected a Win7 device -->
<?php
}
wp_head();
?>
</head>
<body <?php body_class( 'xml-rpc-validator-page' ); ?>>
	<div id="banner">
		<h1 id="title">
			<a href="<?php echo esc_url( $xrv_page_url ); ?>"><span>XML-RPC Validation Service for WordPress</span> </a>
		</h1>
		<p id="tagline">Check the XML-RPC Endpoint of your site</p>
	</div>
	<div id="content">

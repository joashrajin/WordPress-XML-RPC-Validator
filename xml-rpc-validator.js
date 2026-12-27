var jq = jQuery;

// setup everything when document is ready
jq(document).ready(function($) {
	jq('#xml_rpc_single_site_form-submit').click( xml_rpc_validator.start_ajax_calls );
	jq('select#user_agent_selection').change(function(){ //the event here is change
		if (jq(this).val() === "custom" ) //check the value into the select
		{
			//jq('input#user_agent').removeAttr('disabled');
			jq('input#user_agent').val("");
		}
		else
		{
			//jq('input#user_agent').attr('disabled','disabled');
			jq('input#user_agent').val(jq(this).val());
		}
	});
	jq('#xrv_copy_report').on( 'click', xml_rpc_validator.copy_report );
	// Coming back with the browser's Back button can restore the page as it was
	// left, with the progress message still on it.
	jq(window).on( 'pageshow', xml_rpc_validator.hide_progress );
});

var xml_rpc_validator = {
		request: false,
		xml_rpc_test_calls : [ 
		    {'div_id': "check_wp_version", 'xmlrpc_call':"check_wp_version"},
			{'div_id': "get_options", 'xmlrpc_call':"wp.getOptions"},
			{'div_id': "get_post_formats", 'xmlrpc_call':"wp.getPostFormats"},
			{'div_id': "get_categories", 'xmlrpc_call':"wp.getCategories"}, 
			{'div_id': "get_tags", 'xmlrpc_call':"wp.getTags"},
			{'div_id': "get_post_status_list", 'xmlrpc_call':"wp.getPostStatusList"},
			{'div_id': "get_comments", 'xmlrpc_call':"wp.getComments"},
			{'div_id': "get_page_list", 'xmlrpc_call':"wp.getPageList"},
			{'div_id': "upload_picture", 'xmlrpc_call':"metaWeblog.newMediaObject"},
		],
		current_call_index : 0,
		
		init: function() {
			this.unload(); // Unbind any previous bindings.
		},
		unload: function() {
			
		},	
		show_log : function( ) {
			jq( '#xmlrpc_validator_main' ).hide( );
			jq( '#xmlrpc_validator_log' ).show( );
			jq( '#action-main' ).removeClass('active');
			jq( '#action-log' ).addClass('active');	
		},
		show_main : function( ) {
			jq( '#xmlrpc_validator_main' ).show( );
			jq( '#xmlrpc_validator_log' ).hide( );
			jq( '#action-main' ).addClass('active');
			jq( '#action-log' ).removeClass('active');			
		},
		toggle_advanced_settings : function( ) {
			jq('#xmlrpc_validator_advanced_settings' ).fadeToggle(function() {
				if( jq('#xmlrpc_validator_advanced_settings').is(':visible') ) {
				    // it's visible, do something
					jq('#xmlrpc_validator_advanced_settings_switcher' ).text( 'Less Options');
				}
				else {
				    // it's not visible so do something else
					jq('#xmlrpc_validator_advanced_settings_switcher' ).text( 'More Options');
				}
		  }
			);
		},
		toggle_log : function( ) {
			jq('#xmlrpc_validator_log' ).fadeToggle(function() {
				if( jq('#xmlrpc_validator_log').is(':visible') ) {
				    // it's visible, do something
					jq('#xmlrpc_validator_log_view_switcher' ).text( 'Hide Log');
				}
				else {
				    // it's not visible so do something else
					jq('#xmlrpc_validator_log_view_switcher' ).text( 'Show Log');
				}
		  }
			);
		},
		check_url : function ( ) {
			var myVariable = jq.trim( jq('#site_url').val() || '' );
			// Accept a bare host name: validate it as https://..., but submit it as typed so the
			// server knows no scheme was chosen (it tries HTTPS first, then falls back to HTTP).
			if ( myVariable && ! /^[a-z][a-z0-9+.\-]*:\/\//i.test( myVariable ) ) {
				myVariable = 'https://' + myVariable;
			}
			if(/^([a-z]([a-z]|\d|\+|-|\.)*):(\/\/(((([a-z]|\d|-|\.|_|~|[\u00A0-\uD7FF\uF900-\uFDCF\uFDF0-\uFFEF])|(%[\da-f]{2})|[!\$&'\(\)\*\+,;=]|:)*@)?((\[(|(v[\da-f]{1,}\.(([a-z]|\d|-|\.|_|~)|[!\$&'\(\)\*\+,;=]|:)+))\])|((\d|[1-9]\d|1\d\d|2[0-4]\d|25[0-5])\.(\d|[1-9]\d|1\d\d|2[0-4]\d|25[0-5])\.(\d|[1-9]\d|1\d\d|2[0-4]\d|25[0-5])\.(\d|[1-9]\d|1\d\d|2[0-4]\d|25[0-5]))|(([a-z]|\d|-|\.|_|~|[\u00A0-\uD7FF\uF900-\uFDCF\uFDF0-\uFFEF])|(%[\da-f]{2})|[!\$&'\(\)\*\+,;=])*)(:\d*)?)(\/(([a-z]|\d|-|\.|_|~|[\u00A0-\uD7FF\uF900-\uFDCF\uFDF0-\uFFEF])|(%[\da-f]{2})|[!\$&'\(\)\*\+,;=]|:|@)*)*|(\/((([a-z]|\d|-|\.|_|~|[\u00A0-\uD7FF\uF900-\uFDCF\uFDF0-\uFFEF])|(%[\da-f]{2})|[!\$&'\(\)\*\+,;=]|:|@)+(\/(([a-z]|\d|-|\.|_|~|[\u00A0-\uD7FF\uF900-\uFDCF\uFDF0-\uFFEF])|(%[\da-f]{2})|[!\$&'\(\)\*\+,;=]|:|@)*)*)?)|((([a-z]|\d|-|\.|_|~|[\u00A0-\uD7FF\uF900-\uFDCF\uFDF0-\uFFEF])|(%[\da-f]{2})|[!\$&'\(\)\*\+,;=]|:|@)+(\/(([a-z]|\d|-|\.|_|~|[\u00A0-\uD7FF\uF900-\uFDCF\uFDF0-\uFFEF])|(%[\da-f]{2})|[!\$&'\(\)\*\+,;=]|:|@)*)*)|((([a-z]|\d|-|\.|_|~|[\u00A0-\uD7FF\uF900-\uFDCF\uFDF0-\uFFEF])|(%[\da-f]{2})|[!\$&'\(\)\*\+,;=]|:|@)){0})(\?((([a-z]|\d|-|\.|_|~|[\u00A0-\uD7FF\uF900-\uFDCF\uFDF0-\uFFEF])|(%[\da-f]{2})|[!\$&'\(\)\*\+,;=]|:|@)|[\uE000-\uF8FF]|\/|\?)*)?(\#((([a-z]|\d|-|\.|_|~|[\u00A0-\uD7FF\uF900-\uFDCF\uFDF0-\uFFEF])|(%[\da-f]{2})|[!\$&'\(\)\*\+,;=]|:|@)|\/|\?)*)?$/i.test(myVariable)) {
			  {
				  jq('span.errortipwrap').fadeOut(150);
				  return true;
			  }
			} else {
				jq( '.errortiptext' ).text( 'Invalid URL' );
				jq( 'span.errortipwrap' ).fadeIn( 'fast' );
				return false;
			}
		},
		// Say that the check is running, and ignore a double click. Only for a moment:
		// after pressing Stop, or to correct a typing error, a new check must start.
		show_progress : function ( form ) {
			var $form = jq( form );
			var $button = $form.find( 'input[type="submit"]' );
			if ( $button.attr( 'aria-disabled' ) ) {
				return false;
			}
			$button.attr( 'aria-disabled', 'true' );
			setTimeout( function () {
				$button.removeAttr( 'aria-disabled' );
			}, 2000 );
			$form.find( '.xrv-progress' ).empty().append(
				jq( '<span class="loading" aria-hidden="true"></span>' ),
				jq( '<span></span>' ).text( 'Checking the site. This can take up to ' + XML_RPC_Setting.max_seconds + ' seconds.' )
			);
			return true;
		},
		hide_progress : function ( ) {
			jq( '.xrv-progress' ).empty().closest( 'form' ).find( 'input[type="submit"]' ).removeAttr( 'aria-disabled' );
		},
		copy_report : function ( ) {
			var field = document.getElementById( 'xrv_report' );
			var status = jq( '#xrv_copy_status' ).text( '' );
			var done = function () {
				status.text( 'Copied' );
			};
			// Without clipboard access, show the text so that it can be copied by hand.
			var by_hand = function () {
				field.hidden = false;
				field.focus();
				field.select();
				var copied = false;
				try {
					copied = document.execCommand( 'copy' );
				} catch ( e ) {}
				status.text( copied ? 'Copied' : 'Select the text below and copy it' );
			};
			if ( navigator.clipboard && navigator.clipboard.writeText ) {
				navigator.clipboard.writeText( field.value ).then( done, by_hand );
			} else {
				by_hand();
			}
		},
		check_credentials : function (  ) {
			var user_login = jq('#xrv_user_login').val() || '';
			var user_pass = jq('#xrv_user_pass').val() || '';
			if ( user_pass.length > 0 && user_pass.trim() != "" &&  user_login.length > 0 && user_login.trim() != "")
				return true;
			else {
				alert('Please, insert the Credentials...');
				return false;
			}
		},
		start_ajax_calls : function( ) {
			if ( ! jq('input:radio[name=single_site_xmlrpc_url]:checked').length ) {
				alert('Please select the blog you want to test.');
				return false;
			}
			jq('.running').removeClass('running').addClass('wait');
			jq('.tick').removeClass('tick').addClass('wait');
			jq('.cross').removeClass('cross').addClass('wait');
			jq('.xml_rpc_error').hide().text('');
			
			//reset the log as a real table so the appended <tr> rows render correctly
			jq('#xmlrpc_validator_log').html('<table><thead><tr><th>Date</th><th>Message</th></tr></thead><tbody></tbody></table>');
			 
			if ( typeof xml_rpc_validator.request == 'object' )
				xml_rpc_validator.request.abort();
			
			jq('#xml_rpc_single_site_form').fadeOut('fast');
			jq('#xmlrpc_validator_ajax_calls_response').fadeIn('fast');
			xml_rpc_validator.current_call_index = 0;
			xml_rpc_validator.make_ajax_call( );
			},
			
		make_ajax_call : function( ) {

			var arrayAssoc = xml_rpc_validator.xml_rpc_test_calls;
			if(xml_rpc_validator.current_call_index >= arrayAssoc.length) 
				return;
			
			var call_obj = arrayAssoc[xml_rpc_validator.current_call_index];
			jq('#'+call_obj['div_id']).removeClass('wait').addClass('running');
			var selected = jq('input:radio[name=single_site_xmlrpc_url]:checked');
			var url = selected.val();
			var endpoint_token = selected.attr('data-token');
			
			xml_rpc_validator.request = jq.ajax({
				    type: "POST",
				    url: XML_RPC_Setting.ajax_url,
				    timeout: 30000,
				    data: {
				        xmlrpc_url: url,
				        endpoint_token: endpoint_token,
				        site_url: jq( '#xrv_site_url').val(),
				        method_name : call_obj['xmlrpc_call'],
						action : 'ajax_calls',
				        _ajax_nonce: XML_RPC_Setting.nonce,
				        user_login: jq( '#xrv_user_login').val(),
						user_pass: jq( '#xrv_user_pass').val(),
						user_agent: jq( '#user_agent').val(),
						enable_401_auth: jq( '#enable_401_auth').val(),
						HTTP_auth_user_login: jq( '#HTTP_auth_user_login').val(),
						HTTP_auth_user_pass: jq( '#HTTP_auth_user_pass').val()
				    },
				    success: function(msg) {
				    	var call_obj = arrayAssoc[xml_rpc_validator.current_call_index];
				    	var currentLogMsg = '';
				    	var obj;

				    	try {
				    		obj = ( typeof msg === 'string' ) ? JSON.parse( msg ) : msg;
				    	} catch ( e ) {
				    		obj = [ 'error', 'The server returned an unexpected (non-JSON) response.', '' ];
				    	}

				    	if( 'ok' == obj[0] ) {
							jq('#'+call_obj['div_id']).removeClass('running').addClass('tick');
							currentLogMsg = obj[1] || '';
				        } else {
							jq('#'+call_obj['div_id']).removeClass('running').addClass('cross');
							jq('#xml_rpc_error_'+call_obj['div_id']).html(obj[1] || '').show();
							currentLogMsg = obj[2] || '';
				        }

				    	// append the server log rows into the table body (valid HTML, renders correctly)
				    	jq('#xmlrpc_validator_log tbody').append( currentLogMsg );
				        xml_rpc_validator.current_call_index++;
				        xml_rpc_validator.make_ajax_call( );
				    },
				    error: function(jqXHR, textStatus) {
				    	var call_obj = arrayAssoc[xml_rpc_validator.current_call_index];
						jq('#'+call_obj['div_id']).removeClass('running').addClass('cross');

						var reason = textStatus === 'timeout'
							? 'The request timed out.'
							: 'The request could not be completed (' + ( textStatus || 'error' ) + ').';
						jq('#xml_rpc_error_'+call_obj['div_id']).text(reason).show();

						// No server-side log is available on a transport error; leave the log as-is.
						xml_rpc_validator.current_call_index++;
						xml_rpc_validator.make_ajax_call( );
				    }
				});
			},
}


/*
<script type="text/javascript" >
jQuery(document).ready(function($) {

	var data = {
		action: 'my_special_action',
		whatever: 1234
	};

	// since 2.8 ajaxurl is always defined in the admin header and points to admin-ajax.php
	jQuery.post(ajaxurl, data, function(response) {
		alert('Got this from the server: ' + response);
	});
});
</script>
*/
		
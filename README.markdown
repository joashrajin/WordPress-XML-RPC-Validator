# WordPress XML-RPC validator #

WordPress plugin that checks the validity of the XML-RPC Endpoint of WordPress sites.

If you're having throubles login into your site by using one of the WordPress mobile apps, this plugin can help you to find the real cause of the issue. 

**Advanced usage**

It's possible to launch the validator by passing parameters to it.

Available parameters are _site_url_ and _user_agent_, which pre-fill the form.
Add _auto_check=true_ to start the check straight away (the visitor's browser submits the pre-filled form).
EX: https://example.com/xml-rpc-validator/?auto_check=true&user_agent=my-user-agent-here&site_url=example.org

**Note**

Plugins and incompatible themes can also cause issues when using your site on a mobile app.

If deactivating all the plugins doesn’t help then suggest they try a default theme. Also check what user role they’re signing in with.
Sometimes signing in as an unusual user (something other than administrator) can cause strange things with the app.


## Details ##

This plugin does the following:

= First Step
- Call system.listMethods on xmlrpc.php at the URL specified on the web form
- If that fails, look for another endpoint: download the page, then find-download-parse the RSD Document
- Verify that the methods the current WordPress apps use are available. Missing older methods only give a warning
- No sign-in attempt is made in this step (any XML-RPC login, even with empty credentials, can count as a failed login on the target, e.g. on sites that use Application Passwords); authentication is tested in step two with your own credentials

= The result
- When a check fails, the page says what is wrong and what to do about it. It tells apart, among others: a firewall (Cloudflare, Wordfence, Sucuri, Imperva, Imunify360, ModSecurity), a server password, request limits, redirects, server errors, certificate and connection problems, and text printed before the reply. These texts are in diagnosis.php
- "Copy report" copies the result, the technical details and the requests that were made, without passwords, for a support ticket
- A passed check means that XML-RPC is reachable and answers correctly, not that signing in works

= Steps Two
- Get the user blogs
- Start few XML-RPC calls and analyses the server response
- Upload a small (about 1 KB) picture by using the metaWeblog.newMediaObject call (The picture is not published or attached to any post, but it will be available in the Media Library, named xml-rpc-validator-test-NNNNNN.jpg)

## Running it as a public service ##

The validator page is public and anyone can use it. To keep that from harming the
host site or third parties, it:

- only contacts public addresses: every request, redirect hop, RSD link and
  endpoint is checked, and curl is made to connect to exactly the checked address
  (no loopback, private, link-local or cloud-metadata addresses). Host names
  that curl would rewrite before connecting (percent-escapes, hex/decimal IP
  forms) are refused, international names are converted to punycode first, and
  only ports 80, 443 and 8080 are allowed (WordPress's `http_allowed_safe_ports`)
- needs the PHP curl extension (built with TLS support to check HTTPS sites;
  requests always go through curl), and refuses to run when WordPress sends requests
  through a proxy (the proxy would resolve names itself), unless you opt in with
  the `xml_rpc_validator_allow_proxy` filter
- refuses to run when the request itself comes from a validator (stops request loops)
- limits each check: 10 s per request, 45 s per step, 2 MB per response, and
  refuses RSD documents and XML-RPC responses that contain a DTD, and RSD
  documents that declare an encoding that could hide one (such as UTF-7,
  UTF-16 or ISO-2022)
- rate limits per visitor (IPv4 address, or IPv6 /64), per target site and
  site-wide (step 1 with HTTP Basic credentials also counts against the target
  site), and caps how many checks run at once
- only accepts endpoints it discovered itself, and only the nine deep-test calls
- only sends HTTP Basic credentials to the site you entered (its www./apex alias
  or its subdomains; enter the main domain if the site spans several subdomains),
  never over a downgrade from HTTPS to HTTP, and never writes passwords to the log
- tries HTTPS first when no scheme is typed, and falls back to plain HTTP only
  when HTTPS cannot connect and no HTTP Basic credentials are involved

Nothing from the plugin runs on the rest of the site: it only loads on its own page.

### Filters for site owners ###

- `xml_rpc_validator_client_ip`: return the real visitor IP. **Needed behind a
  reverse proxy or CDN (e.g. Cloudflare)**, otherwise all visitors share the
  proxy's IP and its rate limit. Only read a header your proxy sets and visitors
  cannot spoof.
- `xml_rpc_validator_rate_limits`: change the limits (`check_max`, `check_window`,
  `login_max`, `login_window`, `target_max`, `target_window`, `global_max`,
  `global_window`, `concurrency`). A `*_max` or `concurrency` of 0 disables that limit.
  Windows are fixed: each counter starts again when its window ends. Counters are
  rows named `xrv_rl_*` in the options table, removed daily and on deactivation.
- `xml_rpc_validator_allow_proxy`: return true to allow checks through the
  WordPress outbound proxy (the address checks then rely on the proxy).
- `xml_rpc_validator_allowed_internal_hosts`: host names that may resolve to
  private addresses (e.g. an intranet site you want to check).
- `xml_rpc_validator_time_budget` and `xml_rpc_validator_request_timeout`: seconds
  allowed per step and per request.

Example, in a small plugin or your theme's functions.php:

    add_filter( 'xml_rpc_validator_client_ip', function ( $ip ) {
        // Only if all traffic reaches the site through Cloudflare.
        return isset( $_SERVER['HTTP_CF_CONNECTING_IP'] ) ? $_SERVER['HTTP_CF_CONNECTING_IP'] : $ip;
    } );

To restrict access instead, password-protect the validator page: the plugin
respects WordPress page passwords.

PHP cannot put a timeout on DNS lookups, so one lookup can block for as long
as the server's resolver allows (`timeout` x `attempts` x name servers in
`/etc/resolv.conf`). On a public service, keep those low (for example
`options timeout:2 attempts:2`, or a local caching resolver) and give PHP a
wall-clock limit such as PHP-FPM's `request_terminate_timeout = 150`. Keep that
limit below `slot_ttl` (by default the time budget + 120 s, so 165 s), or a
stalled request can outlive its concurrency slot.

### Hiding form fields ###

To keep password fields off your page, add this under Additional CSS:

    /* HTTP Auth fields under "More Options", and the step two login form */
    #xmlrpc_validator_http_auth, #credentialInfoform { display: none !important; }

"More Options" then only offers the user agent. This hides the fields; it does
not turn the features off on the server.

## Tests ##

`tests/run.sh` tests the plugin end to end on a throwaway WordPress; it also runs on every pull request.
See [tests/README.md](tests/README.md) for settings and how to add a check.

## External libs ##

This plugin uses the following libs:

- https://github.com/daniloercoli/php-mobile-useragent

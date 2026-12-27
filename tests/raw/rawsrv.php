<?php
if ( 'cli' !== PHP_SAPI ) {
	exit; // Test code: never runs on a live site.
}
// Raw-socket fixture server, for replies that php -S cannot send (such as bare-LF header lines).
// Single-threaded. Started by start.sh; listens on RAWPORT and logs to <build>/logs/raw.requests.log.
require dirname( __DIR__ ) . '/tools/bootstrap.php';
$log = E2E_BUILD . '/logs/raw.requests.log';
$srv = stream_socket_server('tcp://127.0.0.1:' . (getenv('RAWPORT') ?: '8788'), $en, $es);
if (!$srv) { fwrite(STDERR, "listen failed: $es\n"); exit(1); }
$methods = array('wp.getProfile','wp.getUsers','wp.getPost','wp.getPosts','wp.newPost','wp.editPost','wp.deletePost','wp.getPostTypes','wp.getPostFormats','wp.getTerm','wp.getTerms','wp.newTerm','wp.editTerm','wp.deleteTerm','wp.getMediaItem','wp.getMediaLibrary','wp.deleteFile','wp.getUsersBlogs','wp.getPage','wp.getCommentStatusList','wp.newComment','wp.editComment','wp.deleteComment','wp.getComments','wp.getComment','wp.setOptions','wp.getOptions','wp.getPageTemplates','wp.getPageStatusList','wp.getPostStatusList','wp.getCommentCount','wp.uploadFile','wp.suggestCategories','wp.deleteCategory','wp.newCategory','wp.getTags','wp.getCategories','wp.getAuthors','wp.getPageList','wp.editPage','wp.deletePage','wp.newPage','wp.getPages','mt.publishPost','mt.getTrackbackPings','mt.supportedTextFilters','mt.supportedMethods','mt.setPostCategories','mt.getPostCategories','mt.getRecentPostTitles','mt.getCategoryList','metaWeblog.getUsersBlogs','metaWeblog.deletePost','metaWeblog.newMediaObject','metaWeblog.getCategories','metaWeblog.getRecentPosts','metaWeblog.getPost','metaWeblog.editPost','metaWeblog.newPost','blogger.deletePost','blogger.editPost','blogger.newPost','blogger.getRecentPosts','blogger.getPost','blogger.getUserInfo','blogger.getUsersBlogs','system.listMethods');
function lm_xml($methods, $pad) {
  $v = '';
  foreach ($methods as $m) $v .= "<value><string>$m</string></value>";
  $v .= '<value><string>PADSTART' . str_repeat('A', $pad) . '</string></value>';
  return '<?xml version="1.0"?><methodResponse><params><param><value><array><data>' . $v . '</data></array></value></param></params></methodResponse>';
}
$fault403 = '<?xml version="1.0"?><methodResponse><fault><value><struct><member><name>faultCode</name><value><int>403</int></value></member><member><name>faultString</name><value><string>Incorrect username or password.</string></value></member></struct></value></fault></methodResponse>';
$pad = (int) (getenv('PAD') ?: 10*1024*1024);
$bomb = gzencode(gzencode(lm_xml($methods, $pad), 9), 9);
file_put_contents($log, date('H:i:s') . " ready bomb=" . strlen($bomb) . " pad=$pad\n", FILE_APPEND);
while (true) {
  $c = @stream_socket_accept($srv, 3600);
  if (!$c) continue;
  stream_set_timeout($c, 5);
  $req = '';
  while (false === strpos($req, "\r\n\r\n") && !feof($c)) { $l = fgets($c); if ($l === false) break; $req .= $l; }
  $len = preg_match('/content-length:\s*(\d+)/i', $req, $m) ? (int)$m[1] : 0;
  $body = $len ? stream_get_contents($c, $len) : '';
  $first = strtok($req, "\r\n");
  $path = explode(' ', $first)[1] ?? '/';
  $meth = preg_match('#<methodName>([^<]+)#', $body, $mm) ? $mm[1] : '-';
  file_put_contents($log, date('H:i:s') . " $first method=$meth\n", FILE_APPEND);
  $route = explode('/', trim($path, '/'))[0];
  if ($route === 'quit') { fwrite($c, "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbye"); fclose($c); break; }
  if ($meth === 'wp.getUsersBlogs') {
    $resp = "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: " . strlen($fault403) . "\r\nConnection: close\r\n\r\n" . $fault403;
  } elseif ($route === 'lf') {
    $resp = "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nX-Pad: 1\nContent-Encoding: gzip\r\nContent-Length: " . strlen($bomb) . "\r\nConnection: close\r\n\r\n" . $bomb;
  } elseif ($route === 'crlf') {
    $resp = "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nX-Pad: 1\r\nContent-Encoding: gzip\r\nContent-Length: " . strlen($bomb) . "\r\nConnection: close\r\n\r\n" . $bomb;
  } elseif ($route === 'chain' && strpos($first, 'GET /chain/ ') === 0) {
    usleep(9500000);
    $resp = "HTTP/1.1 302 Found\r\nLocation: /chain/r2\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
  } elseif ($route === 'chain' && strpos($first, 'GET /chain/r2 ') === 0) {
    usleep(5500000);
    $resp = "HTTP/1.1 302 Found\r\nLocation: /chain/next\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
  } elseif ($route === 'chain') {
    usleep(9900000);
    $junk = 'this is not gzip at all, just text';
    $resp = "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Encoding: gzip\r\nContent-Length: " . strlen($junk) . "\r\nConnection: close\r\n\r\n" . $junk;
  } elseif ($route === 'badenc') {
    sleep((int)(getenv('STALL') ?: 8));
    $junk = 'this is not gzip at all, just text';
    $resp = "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Encoding: gzip\r\nContent-Length: " . strlen($junk) . "\r\nConnection: close\r\n\r\n" . $junk;
  } elseif ($route === 'banner') {
    $resp = "SSH-2.0-OpenSSH_9.6\r\n"; // not a web server
  } elseif ($route === 'hangup') {
    $resp = ''; // closes without a reply
  } elseif ($route === 'cut') {
    $resp = "HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: 5000\r\nConnection: close\r\n\r\n" . substr(lm_xml($methods, 0), 0, 300);
  } else {
    $resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
  }
  @fwrite($c, $resp);
  fclose($c);
}

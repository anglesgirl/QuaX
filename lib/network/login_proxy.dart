import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:http/http.dart' as http;
import 'package:logging/logging.dart';

import 'diag_log.dart';
import 'ech_http_client.dart';

final _log = Logger('ECH login proxy');

/// Host suffixes the login page may reach through the proxy. Everything
/// the X login flow loads (page, bundles, API, images, captcha) is on
/// one of these; anything else (Google sign-in, analytics) is left to
/// the WebView directly and simply fails if the network blocks it.
const _allowedSuffixes = [
  'x.com',
  'twitter.com',
  'twimg.com',
  'pscp.tv',
  'arkoselabs.com',
  'funcaptcha.com',
  'hcaptcha.com',
  'recaptcha.net',
  'castle.io',
  'prelude.dev',
];

bool isLoginProxyHost(String host) {
  final lower = host.toLowerCase();
  return _allowedSuffixes.any((suffix) => lower == suffix || lower.endsWith('.$suffix'));
}

/// Sends one upstream request. Injectable for tests.
typedef LoginProxySender = Future<EchRawResponse> Function(http.BaseRequest request);

/// 127.0.0.1 forwarding proxy for the X login WebView.
///
/// The system WebView connects with plaintext SNI, so x.com is reset
/// (ERR_CONNECTION_RESET) on networks that filter SNI. This is the
/// proven in-app-browser login route (co3 LocalEchProxy): the WebView
/// only ever talks to this loopback server, which restores
/// Host/Origin/Referer and forwards through the ECH client. The
/// browser submits natively (no JS-hijacked POST), so captcha and
/// submission share one egress.
///
/// Every allowed host is mapped under one loopback origin,
/// `http://127.0.0.1:<port>/__x/<host>/<path>`, so cookies set by
/// x.com and api.x.com land in one jar and the page script can read
/// ct0. x.com itself is the exception: it maps unprefixed
/// (`http://127.0.0.1:<port>/i/flow/login`), because the SPA router
/// reads location.pathname and a `/__x/x.com/...` prefix renders its
/// "not found" page instead of the login flow (device 2026-12-31).
/// Unprefixed paths already default to x.com in [upstreamUri]. Absolute URLs in HTML/JS/CSS/JSON are rewritten to the proxy,
/// an injected script rewrites runtime fetch/XHR/beacon/DOM URLs, and
/// CSP/HSTS/Alt-Svc are stripped (upgrade-insecure-requests would
/// otherwise upgrade the loopback origin to https and kill it).
/// Set-Cookie loses Domain/Secure and SameSite becomes Lax so the
/// cookies stick to the loopback origin. Redirects are not followed:
/// the WebView must see them (and their cookies) itself.
class EchLoginProxy {
  EchLoginProxy({LoginProxySender? sender}) : _sender = sender ?? echHttpNoRedirect.sendRaw;

  final LoginProxySender _sender;
  HttpServer? _server;

  /// The proxy saw X set a non-empty auth_token cookie: login succeeded
  /// even if the SPA never reports reaching /home.
  bool sawAuthTokenCookie = false;

  int get port => _server!.port;

  String get origin => 'http://127.0.0.1:$port';

  /// Loopback URL for an https URL on an allowed host. x.com stays
  /// unprefixed so the SPA router sees the real path.
  String proxyUrl(String url) {
    final uri = Uri.parse(url);
    final path = uri.path.isEmpty ? '/' : uri.path;
    final query = uri.hasQuery ? '?${uri.query}' : '';
    if (uri.host.toLowerCase() == 'x.com') return '$origin$path$query';
    return '$origin/__x/${uri.host}$path$query';
  }

  String get loginUrl => proxyUrl('https://x.com/i/flow/login');

  /// URL the WebView cookies for the login session are read from.
  String get cookieUrl => loginUrl;

  Future<void> start() async {
    final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    server.idleTimeout = const Duration(minutes: 5);
    _server = server;
    server.listen(_handle, onError: (Object e) => _log.warning('Login proxy server error: $e'));
    _log.info('Login proxy listening on 127.0.0.1:${server.port}');
  }

  Future<void> stop() async {
    await _server?.close(force: true);
    _server = null;
  }

  /// The upstream https URI for a loopback request path. Paths outside
  /// `/__x/<host>/` are the SPA's absolute paths (`/i/api/...`,
  /// `/home`) and belong to x.com.
  static Uri? upstreamUri(Uri requestUri) {
    final segments = requestUri.pathSegments;
    final String host;
    final List<String> rest;
    if (segments.length >= 2 && segments[0] == '__x') {
      host = segments[1].toLowerCase();
      rest = segments.sublist(2);
      if (!isLoginProxyHost(host)) return null;
    } else {
      host = 'x.com';
      rest = segments;
    }
    final path = '/${rest.map(Uri.encodeComponent).join('/')}';
    return Uri.parse('https://$host$path${requestUri.hasQuery ? '?${requestUri.query}' : ''}');
  }

  Future<void> _handle(HttpRequest request) async {
    // Page-side diagnosis beacon from the injected script: JS errors,
    // console output and DOM state. Resources can all return 200 while
    // the SPA still renders nothing (device 2026-12-31, black 32s),
    // and only the page itself can say why. Never forwarded upstream.
    if (request.uri.path == '/__quax_diag') {
      final body = await request.fold<List<int>>([], (all, chunk) => all..addAll(chunk));
      final text = utf8.decode(body, allowMalformed: true);
      _log.warning('Login page diag: ${text.length > 2000 ? text.substring(0, 2000) : text}');
      unawaited(DiagLog.uploadNow(force: true));
      request.response.statusCode = HttpStatus.noContent;
      await request.response.close();
      return;
    }
    final upstream = upstreamUri(request.uri);
    if (upstream == null) {
      await _fail(request, HttpStatus.forbidden, 'Host not allowed');
      return;
    }
    try {
      final body = await request.fold<List<int>>([], (all, chunk) => all..addAll(chunk));
      final outgoing = http.Request(request.method, upstream)..bodyBytes = body;
      request.headers.forEach((name, values) {
        if (_hopByHop.contains(name) || name == 'accept-encoding') return;
        outgoing.headers[name] = values.join(', ');
      });
      // Restore the real origin/referer the page would have had.
      if (outgoing.headers.containsKey('origin')) {
        outgoing.headers['origin'] = 'https://x.com';
      }
      final referer = outgoing.headers['referer'];
      if (referer != null && referer.startsWith(origin)) {
        final mapped = upstreamUri(Uri.parse(referer));
        if (mapped != null) outgoing.headers['referer'] = mapped.toString();
      }
      outgoing.headers.remove('sec-fetch-site');

      final started = DateTime.now();
      EchRawResponse response;
      try {
        response = await _sender(outgoing);
      } catch (e) {
        // One retry for idempotent loads: a single reset bundle
        // otherwise leaves the login SPA on a black page forever,
        // because the entry module never re-requests a failed chunk.
        if (request.method != 'GET' && request.method != 'HEAD') rethrow;
        _log.warning(
          'Login proxy ${request.method} ${upstream.host}${upstream.path} failed, retrying once: $e',
        );
        await Future<void>.delayed(const Duration(milliseconds: 700));
        final retry = http.Request(request.method, upstream)
          ..bodyBytes = body
          ..headers.addAll(outgoing.headers);
        response = await _sender(retry);
      }
      // Warning, not info: which login resources loaded (host, path,
      // status, time) must survive in an exported log to diagnose a
      // black page. Queries and cookies never go to the log.
      _log.warning(
        'Login proxy ${request.method} ${upstream.host}${upstream.path} '
        '-> ${response.statusCode} in ${DateTime.now().difference(started).inMilliseconds}ms',
      );
      await _respond(request, upstream, response);
    } catch (e) {
      // Host and path only: queries and cookies never go to the log.
      _log.warning('Login proxy ${request.method} ${upstream.host}${upstream.path} failed: $e');
      await _fail(request, HttpStatus.badGateway, '登录页加载失败，请返回重试。');
    }
  }

  Future<void> _fail(HttpRequest request, int status, String message) async {
    try {
      request.response
        ..statusCode = status
        ..headers.contentType = ContentType('text', 'plain', charset: 'utf-8')
        ..write(message);
      await request.response.close();
    } catch (_) {
      // Client already gone.
    }
  }

  static const _hopByHop = {
    'host',
    'connection',
    'content-length',
    'transfer-encoding',
    'keep-alive',
    'proxy-authorization',
    'proxy-connection',
    'te',
    'trailer',
    'upgrade',
  };

  static const _droppedResponseHeaders = {
    'content-security-policy',
    'content-security-policy-report-only',
    'strict-transport-security',
    'alt-svc',
    'cross-origin-opener-policy',
    'cross-origin-resource-policy',
    'cross-origin-embedder-policy',
    'x-frame-options',
    'content-encoding',
    'transfer-encoding',
    'connection',
    'keep-alive',
  };

  Future<void> _respond(HttpRequest request, Uri upstream, EchRawResponse response) async {
    final out = request.response..statusCode = response.statusCode;
    final contentType = response.header('content-type') ?? '';
    final isText = _isTextType(contentType);
    final noBody = request.method == 'HEAD' ||
        response.statusCode == HttpStatus.noContent ||
        response.statusCode == HttpStatus.notModified;

    for (final header in response.headers) {
      final name = header.key.toLowerCase();
      if (_droppedResponseHeaders.contains(name)) continue;
      if (name == 'set-cookie') {
        final cookie = rewriteSetCookie(header.value);
        if (cookie != null) {
          if (cookie.startsWith('auth_token=') && !cookie.startsWith('auth_token=;')) {
            sawAuthTokenCookie = true;
          }
          out.headers.add('set-cookie', cookie);
        }
      } else if (name == 'location') {
        out.headers.set(name, rewriteLocation(header.value, upstream.host));
      } else if (name == 'link') {
        out.headers.set(name, rewriteText(header.value));
      } else if (name == 'content-length') {
        if (noBody) out.headers.set(name, header.value);
      } else {
        out.headers.add(name, header.value);
      }
    }

    if (noBody) {
      await response.body.drain<void>().catchError((_) {});
      await out.close();
      return;
    }
    if (isText) {
      final bytes = await response.body.fold<List<int>>([], (all, chunk) => all..addAll(chunk));
      var text = rewriteText(utf8.decode(bytes, allowMalformed: true));
      if (contentType.contains('text/html')) text = _injectRuntimeRewrite(text);
      final encoded = utf8.encode(text);
      out.headers.set('content-length', '${encoded.length}');
      out.add(encoded);
    } else {
      await out.addStream(response.body);
    }
    await out.close();
  }

  /// Only these types are decoded and URL-rewritten. Everything else
  /// streams through byte-identical: jf.x.com onboarding answers
  /// `text/plain` with a binary protobuf body, and decoding that as
  /// UTF-8 (allowMalformed) and re-encoding corrupted it, so the SPA
  /// mounted, fetched onboarding 200, then rendered a black page
  /// forever (device 2026-12-31). Resource hosts (img/twimg/api/jf)
  /// are all treated like x.com upstream: WTO IPv4 + shared ECH in
  /// the ECH client; this proxy only maps their paths.
  static bool _isTextType(String contentType) {
    final type = contentType.split(';').first.trim().toLowerCase();
    return type == 'text/html' ||
        type == 'text/css' ||
        type == 'text/javascript' ||
        type == 'application/javascript' ||
        type == 'application/x-javascript' ||
        type == 'application/json' ||
        type == 'application/manifest+json' ||
        type == 'image/svg+xml';
  }

  /// Strips Domain/Secure, forces SameSite=Lax and Path=/ so the
  /// cookie sticks to the loopback origin and is sent on every
  /// `/__x/<host>/` path. Null for a cookie with no name=value.
  static String? rewriteSetCookie(String value) {
    final parts = value.split(';');
    final first = parts.first.trim();
    if (!first.contains('=')) return null;
    final kept = <String>[first];
    for (final part in parts.skip(1)) {
      final attr = part.trim();
      final name = attr.split('=').first.trim().toLowerCase();
      if (name == 'domain' || name == 'secure' || name == 'samesite' || name == 'path' || name == 'partitioned') {
        continue;
      }
      if (attr.isNotEmpty) kept.add(attr);
    }
    kept.add('Path=/');
    kept.add('SameSite=Lax');
    return kept.join('; ');
  }

  String rewriteLocation(String location, String currentHost) {
    final uri = Uri.tryParse(location);
    if (uri == null) return location;
    if (uri.hasScheme) {
      return isLoginProxyHost(uri.host) ? proxyUrl(location) : location;
    }
    if (location.startsWith('//')) {
      final host = uri.host;
      return isLoginProxyHost(host) ? proxyUrl('https:$location') : location;
    }
    if (location.startsWith('/')) {
      return currentHost == 'x.com' ? '$origin$location' : '$origin/__x/$currentHost$location';
    }
    return location;
  }

  static final _absoluteUrl = RegExp(
    r'''(https?:)(\\?/\\?/)([a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+)(?::[0-9]+)?(?=[/"'\\ )\]},;]|$)''',
  );
  static final _protocolRelative = RegExp(
    r'''(?<![\w:/])(//)([a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+)(?=[/"' )\]},;])''',
  );

  /// Rewrites absolute URLs of allowed hosts in HTML/JS/CSS/JSON to
  /// the loopback proxy, including `https:\/\/host` JSON-escaped ones.
  String rewriteText(String text) {
    var result = text.replaceAllMapped(_absoluteUrl, (match) {
      final host = match.group(3)!;
      if (!isLoginProxyHost(host)) return match.group(0)!;
      final escaped = match.group(2)!.contains(r'\');
      if (host.toLowerCase() == 'x.com') {
        return escaped ? 'http:\\/\\/127.0.0.1:$port' : origin;
      }
      return escaped ? 'http:\\/\\/127.0.0.1:$port\\/__x\\/$host' : '$origin/__x/$host';
    });
    result = result.replaceAllMapped(_protocolRelative, (match) {
      final host = match.group(2)!;
      if (!isLoginProxyHost(host)) return match.group(0)!;
      return host.toLowerCase() == 'x.com' ? origin : '$origin/__x/$host';
    });
    return result;
  }

  String _injectRuntimeRewrite(String html) {
    final script = '<script>${runtimeRewriteScript(origin)}</script>';
    final head = RegExp(r'<head[^>]*>', caseSensitive: false).firstMatch(html);
    if (head != null) return html.replaceRange(head.end, head.end, script);
    return '$script$html';
  }

  /// Script injected into login HTML (and re-run on page finish) that
  /// rewrites runtime requests the static rewrite cannot see: fetch,
  /// XHR, sendBeacon, window.open, and DOM src/href/action attributes
  /// added later (webpack chunks, captcha iframes).
  static String runtimeRewriteScript(String origin) => '''
(function(){
if(window.__quaxLoginProxy)return;window.__quaxLoginProxy=true;
var ORIGIN=${jsonEncode(origin)};
var SUFFIXES=${jsonEncode(_allowedSuffixes)};
function allowed(h){h=(h||'').toLowerCase();for(var i=0;i<SUFFIXES.length;i++){var s=SUFFIXES[i];if(h===s||h.endsWith('.'+s))return true;}return false;}
function rewrite(u){
  if(typeof u!=='string')return u;
  try{
    var url=new URL(u,location.href);
    if((url.protocol==='https:'||url.protocol==='http:')&&allowed(url.hostname)){
      if(url.hostname.toLowerCase()==='x.com')return ORIGIN+url.pathname+url.search+url.hash;
      return ORIGIN+'/__x/'+url.hostname+url.pathname+url.search+url.hash;
    }
  }catch(e){}
  return u;
}
var origFetch=window.fetch;
if(origFetch){window.fetch=function(input,init){
  if(typeof input==='string'){input=rewrite(input);}
  else if(input&&input.url){var r=rewrite(input.url);if(r!==input.url){try{input=new Request(r,input);}catch(e){input=r;}}}
  return origFetch.call(this,input,init);
};}
var origOpen=XMLHttpRequest.prototype.open;
XMLHttpRequest.prototype.open=function(method,url){arguments[1]=rewrite(url);return origOpen.apply(this,arguments);};
if(navigator.sendBeacon){var origBeacon=navigator.sendBeacon.bind(navigator);
  navigator.sendBeacon=function(url,data){return origBeacon(rewrite(url),data);};}
var origWindowOpen=window.open;
window.open=function(url){if(url)arguments[0]=rewrite(url);return origWindowOpen.apply(this,arguments);};
function fixAttrs(root){
  if(!root||root.nodeType!==1)return;
  var els=[root].concat(Array.prototype.slice.call(root.querySelectorAll?root.querySelectorAll('[src],[href],[action]'):[]));
  els.forEach(function(el){
    var tag=(el.tagName||'').toLowerCase();
    if(tag==='a')return;
    ['src','href','action'].forEach(function(attr){
      var v=el.getAttribute&&el.getAttribute(attr);
      if(v){var r=rewrite(v);if(r!==v)el.setAttribute(attr,r);}
    });
  });
}
document.addEventListener('DOMContentLoaded',function(){fixAttrs(document.documentElement);});
new MutationObserver(function(mutations){
  mutations.forEach(function(m){
    if(m.type==='attributes')fixAttrs(m.target);
    m.addedNodes&&m.addedNodes.forEach(fixAttrs);
  });
}).observe(document.documentElement,{childList:true,subtree:true,attributes:true,attributeFilter:['src','href','action']});
document.addEventListener('click',function(e){
  var a=e.target&&e.target.closest?e.target.closest('a[href]'):null;
  if(!a)return;
  var r=rewrite(a.href);
  if(r!==a.href){e.preventDefault();location.href=r;}
},true);
if(navigator.serviceWorker&&navigator.serviceWorker.getRegistrations){
  navigator.serviceWorker.getRegistrations().then(function(rs){rs.forEach(function(r){r.unregister();});}).catch(function(){});
}
// Black-screen diagnosis: the login SPA paints a dark background
// before its bundles run, so a failed bundle/API load looks like a
// plain black page. Show progress on the page itself from 3s, turn
// red at 10s, and name the resources that failed to load; the
// banner removes itself once content renders. Its own text must
// not count as content. Red only at 25s: with every chunk a fresh
// TLS handshake the splash legitimately sat past 13s on device
// while resources were still arriving (none had failed).
var diagQueue=[];
function diag(kind,msg){
  try{
    var line=kind+': '+String(msg).slice(0,500);
    if(diagQueue.indexOf(line)>=0)return;
    diagQueue.push(line);
    var sent=false;
    if(navigator.sendBeacon)sent=navigator.sendBeacon(ORIGIN+'/__quax_diag',line);
    if(!sent&&window.fetch)fetch(ORIGIN+'/__quax_diag',{method:'POST',body:line,keepalive:true}).catch(function(){});
  }catch(e){}
}
function describeEl(el){
  if(!el||el.nodeType!==1)return String(el);
  var r=el.getBoundingClientRect?el.getBoundingClientRect():{x:0,y:0,width:0,height:0};
  var cs=window.getComputedStyle?getComputedStyle(el):{};
  var src=el.getAttribute&&el.getAttribute('src');
  return (el.tagName||'?').toLowerCase()
    +(el.id?'#'+el.id:'')
    +(el.className&&typeof el.className==='string'?'.'+el.className.split(' ').slice(0,3).join('.'):'')
    +'['+Math.round(r.x)+','+Math.round(r.y)+' '+Math.round(r.width)+'x'+Math.round(r.height)+']'
    +' op='+cs.opacity+' vis='+cs.visibility+' pe='+cs.pointerEvents+' z='+cs.zIndex
    +(src?' src='+String(src).replace(location.origin,'').slice(0,80):'')
    +((el.textContent||'').trim()?' text='+(el.textContent||'').trim().slice(0,30):'');
}
// Account-confirmation page rendered but phone field and
// "use password" did not respond to taps (device 2026-12-31):
// either an invisible full-screen layer (fingerprint iframe /
// modal backdrop) is eating the touches, or the SPA left the
// controls disabled while a fingerprint signal never completed.
// Report every tap with what is actually on top at that point,
// and stop invisible full-screen layers from intercepting.
var tapCount=0;
['pointerdown','click','focusin'].forEach(function(type){
  document.addEventListener(type,function(e){
    tapCount+=1;
    if(tapCount>40)return;
    var top=(e.clientX!=null&&document.elementFromPoint)
      ?document.elementFromPoint(e.clientX,e.clientY):null;
    diag('tap',type+' #'+tapCount+' target='+describeEl(e.target)
      +(top&&top!==e.target?' top='+describeEl(top):'')
      +' active='+describeEl(document.activeElement));
  },true);
});
function scanOverlays(){
  try{
    var vw=window.innerWidth,vh=window.innerHeight;
    var els=document.querySelectorAll('iframe,div');
    for(var i=0;i<els.length;i++){
      var el=els[i];
      if(el.id==='__quaxLoginBanner')continue;
      var root=document.getElementById('react-root');
      if(root&&(el===root||el.contains(root)))continue;
      var r=el.getBoundingClientRect();
      if(r.width<vw*0.85||r.height<vh*0.85)continue;
      var cs=getComputedStyle(el);
      if(cs.pointerEvents==='none'||cs.display==='none')continue;
      var invisible=parseFloat(cs.opacity)<0.05||cs.visibility==='hidden'
        ||el.getAttribute('aria-hidden')==='true';
      diag('overlay',describeEl(el)+(invisible?' -> pointer-events none':' (visible, left alone)'));
      if(invisible)el.style.pointerEvents='none';
    }
  }catch(e){}
}
setInterval(scanOverlays,1000);
window.addEventListener('error',function(e){
  if(e&&(e.message||e.filename))diag('jserror',(e.message||'')+' @ '+(e.filename||'')+':'+(e.lineno||''));
},true);
window.addEventListener('unhandledrejection',function(e){
  var r=e&&e.reason;diag('unhandledrejection',(r&&(r.stack||r.message))||r);
});
['error','warn'].forEach(function(level){
  var orig=console[level];
  console[level]=function(){
    try{diag('console.'+level,Array.prototype.map.call(arguments,function(a){
      return (a&&a.stack)||String(a);}).join(' '));}catch(e){}
    return orig&&orig.apply(console,arguments);
  };
});
var diagTicks=0;
var diagTimer=setInterval(function(){
  diagTicks+=1;
  var root=document.getElementById('react-root');
  var text=(document.body&&document.body.innerText||'').trim();
  var inputs=Array.prototype.map.call(document.querySelectorAll('input'),function(el){
    return (el.type||'text')+(el.disabled?':disabled':'')+(el.readOnly?':readonly':'')
      +':len='+(el.value||'').length;
  }).join(',');
  var center=document.elementFromPoint
    ?document.elementFromPoint(window.innerWidth/2,window.innerHeight/2):null;
  diag('dom','t='+diagTicks*5+'s path='+location.pathname+' ready='+document.readyState
    +' textLen='+text.length+' rootChildren='+(root?root.childElementCount:-1)
    +' bodyChildren='+(document.body?document.body.childElementCount:-1)
    +' inputs=['+inputs+'] center='+describeEl(center));
  if(diagTicks>=24)clearInterval(diagTimer);
},5000);
var failed=[];
window.addEventListener('error',function(e){
  var t=e&&e.target;
  if(t&&(t.src||t.href))failed.push(String(t.src||t.href).replace(location.origin,''));
},true);
var waited=0;
var timer=setInterval(function(){
  waited+=1;
  var text=(document.body&&document.body.innerText||'').trim();
  var banner=document.getElementById('__quaxLoginBanner');
  var own=banner?banner.textContent.length:0;
  if(text.length>own+20){if(banner)banner.remove();clearInterval(timer);return;}
  if(waited>=3&&document.body){
    if(!banner){
      banner=document.createElement('div');
      banner.id='__quaxLoginBanner';
      document.body.appendChild(banner);
    }
    var bad=waited>=25;
    banner.textContent=(bad?'登录页资源没加载出来':'正在加载登录页…')+'（已等'+waited+'秒）'
      +(failed.length?' 失败资源: '+failed.slice(-3).join(' , '):'')
      +(bad?' 请截图反馈。':'');
    banner.style.cssText='position:fixed;top:0;left:0;right:0;z-index:99999;color:#fff;padding:12px;font-size:15px;text-align:center;word-break:break-all;background:'+(bad?'#b00020':'#444')+';';
  }
},1000);
})();
''';
}

import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:quax/network/ech_http_client.dart';
import 'package:quax/network/login_proxy.dart';

void main() {
  // flutter_test installs a mock HttpClient; these tests talk to the
  // real loopback proxy with a fake upstream sender.
  setUp(() => HttpOverrides.global = null);

  group('upstreamUri', () {
    test('maps the host prefix to https', () {
      expect(
        EchLoginProxy.upstreamUri(Uri.parse('http://127.0.0.1:9/__x/api.x.com/1.1/guest/activate.json?a=1')),
        Uri.parse('https://api.x.com/1.1/guest/activate.json?a=1'),
      );
    });

    test('maps SPA absolute paths to x.com', () {
      expect(
        EchLoginProxy.upstreamUri(Uri.parse('http://127.0.0.1:9/i/api/graphql/abc')),
        Uri.parse('https://x.com/i/api/graphql/abc'),
      );
    });

    test('refuses hosts outside the allowlist', () {
      expect(EchLoginProxy.upstreamUri(Uri.parse('http://127.0.0.1:9/__x/evil.example.com/')), isNull);
      expect(EchLoginProxy.upstreamUri(Uri.parse('http://127.0.0.1:9/__x/x.com.evil.example.com/')), isNull);
    });
  });

  group('rewriteSetCookie', () {
    test('strips Domain and Secure, forces Path and SameSite', () {
      expect(
        EchLoginProxy.rewriteSetCookie(
          'auth_token=abc; Domain=.x.com; Path=/; Secure; HttpOnly; SameSite=None; '
          'Expires=Wed, 30 Dec 2027 00:00:00 GMT',
        ),
        'auth_token=abc; HttpOnly; Expires=Wed, 30 Dec 2027 00:00:00 GMT; Path=/; SameSite=Lax',
      );
    });
  });

  group('proxy server', () {
    late EchLoginProxy proxy;
    late List<http.BaseRequest> sent;
    late List<String> bodies;

    setUp(() async {
      sent = [];
      bodies = [];
      proxy = EchLoginProxy(
        sender: (request) async {
          sent.add(request);
          bodies.add(request is http.Request ? request.body : '');
          switch (request.url.path) {
            case '/i/flow/login':
              return EchRawResponse(
                200,
                const [
                  MapEntry('content-type', 'text/html; charset=utf-8'),
                  MapEntry('content-security-policy', "default-src 'self'; upgrade-insecure-requests"),
                  MapEntry('strict-transport-security', 'max-age=631138519'),
                  MapEntry('set-cookie', 'guest_id=v1%3A123; Domain=.x.com; Path=/; Secure'),
                  MapEntry('set-cookie', 'ct0=csrf; Domain=.x.com; Path=/; Secure; SameSite=Lax'),
                ],
                Stream.value(
                  utf8.encode(
                    '<html><head><script src="https://abs.twimg.com/x-web/main.js"></script></head>'
                    '<body><a href="https://x.com/tos">tos</a>'
                    '<a href="https://example.com/x">other</a>'
                    r'<script>var u="https:\/\/api.x.com\/1.1\/guest\/activate.json";</script>'
                    '</body></html>',
                  ),
                ),
              );
            case '/i/api/1.1/onboarding/task.json':
              return EchRawResponse(
                302,
                const [
                  MapEntry('location', 'https://x.com/home'),
                  MapEntry('set-cookie', 'auth_token=secret; Domain=.x.com; Path=/; Secure; HttpOnly'),
                ],
                const Stream.empty(),
              );
            case '/onboarding/web':
              // jf.x.com answers text/plain with a binary protobuf.
              return EchRawResponse(
                200,
                const [MapEntry('content-type', 'text/plain')],
                Stream.value(const [0x0a, 0x1f, 0xff, 0xfe, 0x80, 0x00, 0x12, 0x03, 0x61, 0x62, 0x63]),
              );
            default:
              return EchRawResponse(404, const [], const Stream.empty());
          }
        },
      );
      await proxy.start();
    });

    tearDown(() => proxy.stop());

    Future<HttpClientResponse> fetch(String url, {String method = 'GET', String? body}) async {
      final client = HttpClient();
      final request = await client.openUrl(method, Uri.parse(url));
      request.followRedirects = false;
      request.headers.set('origin', proxy.origin);
      request.headers.set('referer', proxy.loginUrl);
      if (body != null) request.write(body);
      return request.close();
    }

    test('rewrites the login page, strips CSP/HSTS, keeps both cookies', () async {
      final response = await fetch(proxy.loginUrl);
      final text = await utf8.decoder.bind(response).join();

      expect(response.statusCode, 200);
      expect(response.headers.value('content-security-policy'), isNull);
      expect(response.headers.value('strict-transport-security'), isNull);
      expect(text, contains('${proxy.origin}/__x/abs.twimg.com/x-web/main.js'));
      expect(text, contains('${proxy.origin}/tos'), reason: 'x.com stays unprefixed for the SPA router');
      expect(text, contains('https://example.com/x'), reason: 'other hosts are left alone');
      expect(text, contains(r'http:\/\/127.0.0.1:'), reason: 'JSON-escaped URLs are rewritten');
      expect(text, contains('__quaxLoginProxy'), reason: 'runtime rewrite is injected');
      expect(text, contains('scanOverlays'), reason: 'invisible overlay guard is injected');
      expect(text, contains("diag('tap'"), reason: 'tap diagnosis is injected');
      final cookies = response.headers['set-cookie']!;
      expect(cookies, hasLength(2));
      expect(cookies.join('\n'), isNot(contains('Domain=')));
      expect(cookies.join('\n'), isNot(contains('Secure')));
      expect(sent.single.url, Uri.parse('https://x.com/i/flow/login'));
    });

    test('forwards the login POST with restored origin and rewrites the redirect', () async {
      final response = await fetch(
        '${proxy.origin}/__x/api.x.com/i/api/1.1/onboarding/task.json',
        method: 'POST',
        body: '{"flow_token":"x"}',
      );
      await response.drain<void>();

      expect(response.statusCode, 302);
      expect(response.headers.value('location'), '${proxy.origin}/home');
      expect(proxy.sawAuthTokenCookie, isTrue);
      expect(sent.single.method, 'POST');
      expect(bodies.single, '{"flow_token":"x"}');
      expect(sent.single.headers['origin'], 'https://x.com');
      expect(sent.single.headers['referer'], 'https://x.com/i/flow/login');
    });

    test('retries a failed GET once, never a POST', () async {
      var attempts = 0;
      final flaky = EchLoginProxy(
        sender: (request) async {
          attempts++;
          if (attempts == 1) throw Exception('connection reset');
          return EchRawResponse(200, const [], Stream.value(utf8.encode('ok')));
        },
      );
      await flaky.start();
      addTearDown(flaky.stop);
      final client = HttpClient();
      final get = await (await client.getUrl(Uri.parse('${flaky.origin}/__x/abs.twimg.com/x.js'))).close();
      expect(get.statusCode, 200);
      await get.drain<void>();
      expect(attempts, 2);

      attempts = 0;
      final failing = EchLoginProxy(
        sender: (request) async {
          attempts++;
          throw Exception('connection reset');
        },
      );
      await failing.start();
      addTearDown(failing.stop);
      final post = await client.postUrl(Uri.parse('${failing.origin}/__x/api.x.com/i/api/task.json'));
      final postResponse = await post.close();
      expect(postResponse.statusCode, 502);
      await postResponse.drain<void>();
      expect(attempts, 1, reason: 'a login POST must not be replayed');
    });

    test('login URL is unprefixed so the SPA router sees /i/flow/login', () {
      expect(Uri.parse(proxy.loginUrl).path, '/i/flow/login');
      expect(proxy.proxyUrl('https://api.x.com/1.1/x.json'),
          '${proxy.origin}/__x/api.x.com/1.1/x.json');
    });

    test('passes binary text/plain (jf onboarding protobuf) through byte-identical', () async {
      final response = await fetch('${proxy.origin}/__x/jf.x.com/onboarding/web?mode=login');
      final bytes = await response.fold<List<int>>([], (all, chunk) => all..addAll(chunk));
      expect(response.statusCode, 200);
      expect(bytes, const [0x0a, 0x1f, 0xff, 0xfe, 0x80, 0x00, 0x12, 0x03, 0x61, 0x62, 0x63]);
      expect(sent.single.url.host, 'jf.x.com');
    });

    test('refuses a host outside the allowlist without sending', () async {
      final response = await fetch('${proxy.origin}/__x/evil.example.com/');
      await response.drain<void>();
      expect(response.statusCode, 403);
      expect(sent, isEmpty);
    });
  });
}

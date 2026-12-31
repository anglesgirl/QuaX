import 'dart:async';
import 'dart:io' show HttpOverrides;
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:http/io_client.dart';
import 'package:logging/logging.dart';
import 'package:rhttp/rhttp.dart' as rhttp;

import 'ech.dart';

final _log = Logger('ECH');

/// Shared client for every HTTPS request the app makes itself (X API,
/// guest token, transaction-id pages, downloads, translation, update
/// check). Images and video go through [EchNetworkImageProvider] and the
/// local media proxy, which both ride on this client.
final EchHttpClient echHttp = EchHttpClient();

/// Same ECH client, but redirects are returned to the caller instead
/// of followed. The login proxy needs this: the WebView must see the
/// redirect (and its Set-Cookie headers) itself.
final EchHttpClient echHttpNoRedirect = EchHttpClient(followRedirects: false);

/// A response with its headers unmerged, so repeated headers such as
/// Set-Cookie survive. [EchHttpClient.send] merges them into a map,
/// which mangles cookie expiry dates.
class EchRawResponse {
  final int statusCode;
  final List<MapEntry<String, String>> headers;
  final Stream<List<int>> body;

  const EchRawResponse(this.statusCode, this.headers, this.body);

  String? header(String name) {
    for (final header in headers) {
      if (header.key.toLowerCase() == name) return header.value;
    }
    return null;
  }
}

/// An [http.Client] backed by rhttp (Rust reqwest + rustls) with ECH.
///
/// Every host connects to wto.org's IPv4 addresses with the shared
/// Cloudflare ECH config (cloudflare-ech.com): the outer SNI is the
/// cover name, the real host stays in the encrypted inner
/// ClientHello, and Cloudflare's edge routes by the inner SNI. The
/// whole X family is on Cloudflare (user decision 2026-12-30), so
/// there is no per-host classification, no TLS fragmentation and
/// no plaintext fallback: if ECH cannot be established the request
/// fails closed instead of leaking the SNI. IPv4 only.
///
/// Retry chain (request bodies are buffered, so they can be replayed):
/// 1. ECH attempt.
/// 2. On failure the cached config may have rotated: refresh it and
///    retry ECH once, then fail.
///
/// Non-HTTPS and loopback requests (the mock X server in tests) bypass
/// rhttp and use the platform client directly.
class EchHttpClient extends http.BaseClient {
  EchHttpClient({this.followRedirects = true});

  final bool followRedirects;
  final http.Client _plain = IOClient();

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async {
    final raw = await sendRaw(request);
    final headers = <String, String>{};
    for (final header in raw.headers) {
      final key = header.key.toLowerCase();
      headers[key] = headers.containsKey(key) ? '${headers[key]}, ${header.value}' : header.value;
    }
    return http.StreamedResponse(
      raw.body,
      raw.statusCode,
      contentLength: int.tryParse(headers['content-length'] ?? ''),
      request: request,
      headers: headers,
      isRedirect: raw.statusCode >= 300 && raw.statusCode < 400,
    );
  }

  /// Like [send], but repeated response headers stay separate.
  Future<EchRawResponse> sendRaw(http.BaseRequest request) async {
    final uri = request.url;
    if (uri.scheme != 'https' ||
        uri.host == 'localhost' ||
        uri.host == '127.0.0.1') {
      return _rawOf(await _plain.send(request));
    }
    // Tests install HttpOverrides to fake image responses, or a zone
    // client via runWithClient; honour both instead of doing real ECH
    // requests. Production sets neither: http.Client() is an IOClient
    // there, and no overrides are installed.
    final zoned = http.Client();
    if (zoned is! IOClient) {
      return _rawOf(await zoned.send(request));
    }
    if (HttpOverrides.current != null) {
      return _rawOf(await IOClient().send(request));
    }
    final body = await request.finalize().toBytes();
    final headers = Map<String, String>.from(request.headers);
    try {
      final res = await _requestWithEchRetry(
        request.method,
        uri,
        headers,
        body,
      );
      return EchRawResponse(
        res.statusCode,
        [for (final entry in res.headers) MapEntry(entry.$1, entry.$2)],
        res.body,
      );
    } catch (e) {
      throw http.ClientException('ECH request failed: $e', uri);
    }
  }

  EchRawResponse _rawOf(http.StreamedResponse response) => EchRawResponse(
        response.statusCode,
        response.headers.entries.toList(),
        response.stream,
      );

  /// Pooled rhttp clients, keyed by redirect mode + ECH config.
  /// Creating a client per request (Rhttp.request) meant a fresh
  /// TCP+TLS handshake for every bundle/API call: on device each
  /// login-page chunk took ~1.1s and the SPA splash sat for tens of
  /// seconds (diag 2026-12-31). A pooled client reuses connections
  /// (HTTP/2 multiplexing per host) across all EchHttpClient
  /// instances; the config is the same shared one for every host,
  /// and a rotated config simply keys a new pool.
  static final _pools = <String, Future<rhttp.RhttpClient>>{};

  Future<rhttp.RhttpClient> _clientFor(
    Uri uri, {
    bool forceRefresh = false,
  }) async {
    final settings = await _settingsFor(uri, forceRefresh: forceRefresh);
    final config = settings.tlsSettings?.echConfigList ?? const <int>[];
    final key = '$followRedirects:${config.join(',')}';
    return _pools.putIfAbsent(key, () async {
      try {
        return await rhttp.RhttpClient.create(settings: settings);
      } catch (_) {
        _pools.remove(key);
        rethrow;
      }
    });
  }

  Future<rhttp.ClientSettings> _settingsFor(
    Uri uri, {
    bool forceRefresh = false,
  }) async {
    final direct = EchManager.isDirectThirdParty(uri.host);
    final echConfig = await EchManager.instance.getEchConfig(
      uri.host,
      forceRefresh: forceRefresh,
    );
    if (!direct && (echConfig == null || echConfig.isEmpty)) {
      // Fail closed: no fragmentation, no plaintext SNI for X hosts.
      throw StateError('No ECH config available for ${uri.host}');
    }
    if (direct) {
      // Non-Cloudflare third party (prelude/captcha): own IPs and
      // plain TLS with its own SNI; WTO + shared ECH only earns a
      // TLS alert there (device diag 2026-12-31).
      _log.warning('Direct TLS for ${uri.host} (non-CF third party)');
    } else {
      _log.warning('ECH enabled for ${uri.host}, config ${echConfig!.length} bytes');
    }
    return rhttp.ClientSettings(
      proxySettings: const rhttp.ProxySettings.noProxy(),
      redirectSettings: followRedirects
          ? const rhttp.RedirectSettings.limited(5)
          : const rhttp.RedirectSettings.none(),
      timeoutSettings: const rhttp.TimeoutSettings(
        connectTimeout: Duration(seconds: 15),
        keepAliveTimeout: Duration(seconds: 60),
        keepAlivePing: Duration(seconds: 30),
      ),
      throwOnStatusCode: false,
      // IPv4 only, WTO IPs for every host. The dynamic
      // resolver also covers redirect targets, which a static
      // per-host override would miss.
      dnsSettings: rhttp.DnsSettings.dynamic(
        resolver: EchManager.instance.resolveIpv4,
      ),
      tlsSettings: rhttp.TlsSettings(
        // Bundled Mozilla roots only: the platform verifier's OCSP/CRL
        // check reports valid certificates as Revoked when the
        // responder is unreachable (Venera ech8 lesson).
        rootCertSource: rhttp.RootCertSource.webpki,
        verifyCertificates: true,
        echConfigList: echConfig,
      ),
    );
  }

  Future<rhttp.HttpStreamResponse> _requestWithEchRetry(
    String method,
    Uri uri,
    Map<String, String> headers,
    Uint8List body,
  ) async {
    final client = await _clientFor(uri);
    try {
      return await _do(method, uri, headers, body, client);
    } catch (e) {
      _log.warning(
        'Request failed with ECH for ${uri.host}, '
        'refreshing config and retrying once: $e',
      );
      if (_isDeterministic(e)) {
        EchManager.instance.recordDeterministicFailure(uri.host);
      } else {
        EchManager.instance.invalidate(uri.host);
      }
      final fresh = await _clientFor(uri, forceRefresh: true);
      // Second failure propagates: fail closed, never plaintext.
      return _do(method, uri, headers, body, fresh);
    }
  }

  Future<rhttp.HttpStreamResponse> _do(
    String method,
    Uri uri,
    Map<String, String> headers,
    Uint8List body,
    rhttp.RhttpClient client,
  ) async {
    final sw = Stopwatch()..start();
    try {
      final res = await client.request(
        method: rhttp.HttpMethod(method),
        url: uri.toString(),
        expectBody: rhttp.HttpExpectBody.stream,
        body: body.isEmpty ? null : rhttp.HttpBody.bytes(body),
        headers: rhttp.HttpHeaders.rawMap(
          headers.map((k, v) => MapEntry(k, v.trim())),
        ),
      );
      if (res is! rhttp.HttpStreamResponse) {
        throw StateError('Invalid response type: ${res.runtimeType}');
      }
      // Host+path only, never the query: enough to see which step of
      // the timeline died, nothing credential-bearing.
      _log.warning(
        'ECH $method ${uri.host}${uri.path} -> HTTP ${res.statusCode} '
        'in ${sw.elapsedMilliseconds}ms',
      );
      return res;
    } catch (e) {
      _log.warning(
        'ECH $method ${uri.host}${uri.path} FAILED '
        'in ${sw.elapsedMilliseconds}ms: $e',
      );
      rethrow;
    }
  }

  static bool _isDeterministic(Object e) =>
      _isCertificateError(e) || _isTlsAlertError(e);

  static bool _isTlsAlertError(Object e) =>
      e.toString().contains('AlertReceived');

  static bool _isCertificateError(Object e) {
    if (e is rhttp.RhttpInvalidCertificateException) return true;
    return e.toString().contains('InvalidCertificate');
  }

  @override
  void close() {
    // The shared instance must stay usable; only the plain fallback
    // client is closed. The pooled rhttp clients are process-wide
    // and intentionally kept for connection reuse.
    _plain.close();
  }
}

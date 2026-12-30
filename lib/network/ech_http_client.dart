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
/// X publishes no `ech=` of its own, so [EchManager] falls back to the
/// shared Cloudflare ECH config (cloudflare-ech.com): the outer SNI is
/// the cover name, the real host stays in the encrypted inner
/// ClientHello. Cloudflare hosts connect to wto.org's IPv4 addresses
/// (see [EchManager.resolveIpv4]); every host is IPv4-only. When no
/// ECH config is available, or ECH fails, the request falls back to
/// TLS record fragmentation (100 bytes: a ClientHello is only a few
/// hundred bytes, so 500-byte records would not cut it at all and the
/// SNI would stay in one visible record — the Venera wnacg lesson),
/// then to plain records if the
/// server rejects fragmented handshakes. The IP selection is the same
/// on every attempt: only the SNI visibility changes.
///
/// Retry chain (request bodies are buffered, so they can be replayed):
/// 1. ECH attempt.
/// 2. Certificate error / TLS alert: deterministic, record the host and
///    fall back to fragmentation without retrying ECH.
/// 3. Network error: the cached config may have rotated; refresh it and
///    retry ECH once, then fall back to fragmentation.
/// 4. Fragmented handshake rejected with a TLS alert: retry plain.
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

  Future<rhttp.ClientSettings> _settingsFor(
    Uri uri, {
    bool useEch = true,
    bool forceRefresh = false,
    bool useFragmentation = true,
  }) async {
    Uint8List? echConfig;
    if (useEch) {
      echConfig = await EchManager.instance.getEchConfig(
        uri.host,
        forceRefresh: forceRefresh,
      );
      if (echConfig != null) {
        _log.info('ECH enabled for ${uri.host}');
      }
    }
    int? fragmentSize;
    if (echConfig == null && useFragmentation) {
      fragmentSize = 100;
      _log.warning(
        'No ECH config for ${uri.host}, using TLS fragmentation ($fragmentSize)',
      );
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
      // IPv4 only, WTO IPs for Cloudflare hosts. The dynamic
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
        maxFragmentSize: fragmentSize,
      ),
    );
  }

  Future<rhttp.HttpStreamResponse> _requestWithEchRetry(
    String method,
    Uri uri,
    Map<String, String> headers,
    Uint8List body,
  ) async {
    final settings = await _settingsFor(uri);
    final echUsed = settings.tlsSettings?.echConfigList?.isNotEmpty ?? false;
    if (!echUsed) {
      return _doWithNoFragRetry(method, uri, headers, body, settings);
    }
    try {
      return await _do(method, uri, headers, body, settings);
    } catch (e) {
      if (_isDeterministic(e)) {
        _log.warning(
          'ECH failed deterministically for ${uri.host}, '
          'falling back to TLS fragmentation: $e',
        );
        EchManager.instance.recordDeterministicFailure(uri.host);
        return _fragmentFallback(method, uri, headers, body);
      }
      _log.warning(
        'Request failed with ECH for ${uri.host}, '
        'refreshing config and retrying: $e',
      );
      EchManager.instance.invalidate(uri.host);
      final fresh = await _settingsFor(uri, forceRefresh: true);
      try {
        return await _do(method, uri, headers, body, fresh);
      } catch (e2) {
        if (_isDeterministic(e2)) {
          EchManager.instance.recordDeterministicFailure(uri.host);
        }
        _log.warning(
          'ECH retry failed for ${uri.host}, '
          'falling back to TLS fragmentation: $e2',
        );
        return _fragmentFallback(method, uri, headers, body);
      }
    }
  }

  Future<rhttp.HttpStreamResponse> _fragmentFallback(
    String method,
    Uri uri,
    Map<String, String> headers,
    Uint8List body,
  ) async {
    final settings = await _settingsFor(uri, useEch: false);
    return _doWithNoFragRetry(method, uri, headers, body, settings);
  }

  Future<rhttp.HttpStreamResponse> _doWithNoFragRetry(
    String method,
    Uri uri,
    Map<String, String> headers,
    Uint8List body,
    rhttp.ClientSettings settings,
  ) async {
    try {
      return await _do(method, uri, headers, body, settings);
    } catch (e) {
      final fragmented = (settings.tlsSettings?.maxFragmentSize ?? 0) > 0;
      if (fragmented && _isTlsAlertError(e)) {
        _log.warning(
          'Fragmented handshake rejected for ${uri.host}, '
          'retrying without fragmentation: $e',
        );
        final plain = await _settingsFor(
          uri,
          useEch: false,
          useFragmentation: false,
        );
        return _do(method, uri, headers, body, plain);
      }
      rethrow;
    }
  }

  Future<rhttp.HttpStreamResponse> _do(
    String method,
    Uri uri,
    Map<String, String> headers,
    Uint8List body,
    rhttp.ClientSettings settings,
  ) async {
    final res = await rhttp.Rhttp.request(
      method: rhttp.HttpMethod(method),
      url: uri.toString(),
      settings: settings,
      expectBody: rhttp.HttpExpectBody.stream,
      body: body.isEmpty ? null : rhttp.HttpBody.bytes(body),
      headers: rhttp.HttpHeaders.rawMap(
        headers.map((k, v) => MapEntry(k, v.trim())),
      ),
    );
    if (res is! rhttp.HttpStreamResponse) {
      throw StateError('Invalid response type: ${res.runtimeType}');
    }
    return res;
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
    // client is closed. Callers that create their own EchHttpClient
    // (downloads, spaces) close it after use, which is fine: rhttp
    // requests are one-shot and hold no client state.
    _plain.close();
  }
}

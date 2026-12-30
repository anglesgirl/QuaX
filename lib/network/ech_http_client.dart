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

/// An [http.Client] backed by rhttp (Rust reqwest + rustls) with ECH.
///
/// X publishes no `ech=` of its own, so [EchManager] falls back to the
/// shared Cloudflare ECH config (cloudflare-ech.com): the outer SNI is
/// the cover name, the real host stays in the encrypted inner
/// ClientHello. When no ECH config is available, or ECH fails, the
/// request falls back to TLS record fragmentation (500 bytes), then to
/// plain records if the server rejects fragmented handshakes.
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
  final http.Client _plain = IOClient();

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async {
    final uri = request.url;
    if (uri.scheme != 'https' ||
        uri.host == 'localhost' ||
        uri.host == '127.0.0.1') {
      return _plain.send(request);
    }
    // Tests install HttpOverrides to fake image responses, or a zone
    // client via runWithClient; honour both instead of doing real ECH
    // requests. Production sets neither: http.Client() is an IOClient
    // there, and no overrides are installed.
    final zoned = http.Client();
    if (zoned is! IOClient) {
      return zoned.send(request);
    }
    if (HttpOverrides.current != null) {
      return IOClient().send(request);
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
      return _toStreamedResponse(res, request);
    } catch (e) {
      throw http.ClientException('ECH request failed: $e', uri);
    }
  }

  http.StreamedResponse _toStreamedResponse(
    rhttp.HttpStreamResponse res,
    http.BaseRequest request,
  ) {
    final headers = <String, String>{};
    for (final entry in res.headers) {
      final key = entry.$1.toLowerCase();
      headers[key] =
          headers.containsKey(key) ? '${headers[key]}, ${entry.$2}' : entry.$2;
    }
    final length = int.tryParse(headers['content-length'] ?? '');
    return http.StreamedResponse(
      res.body,
      res.statusCode,
      contentLength: length,
      request: request,
      headers: headers,
      isRedirect: res.statusCode >= 300 && res.statusCode < 400,
    );
  }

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
      fragmentSize = 500;
      _log.warning(
        'No ECH config for ${uri.host}, using TLS fragmentation ($fragmentSize)',
      );
    }
    return rhttp.ClientSettings(
      proxySettings: const rhttp.ProxySettings.noProxy(),
      redirectSettings: const rhttp.RedirectSettings.limited(5),
      timeoutSettings: const rhttp.TimeoutSettings(
        connectTimeout: Duration(seconds: 15),
        keepAliveTimeout: Duration(seconds: 60),
        keepAlivePing: Duration(seconds: 30),
      ),
      throwOnStatusCode: false,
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

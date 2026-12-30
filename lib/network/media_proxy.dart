import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:http/http.dart' as http;
import 'package:logging/logging.dart';

import 'ech_http_client.dart';

final _log = Logger('ECH media proxy');

/// Local loopback proxy for video/audio playback.
///
/// ExoPlayer (via better_player_plus) fetches media with its own
/// plaintext-SNI stack, so video.twimg.com would bypass ECH entirely.
/// Instead the player is handed a 127.0.0.1 URL and this proxy fetches
/// the real URL through [echHttp] (shared ECH via WTO IPv4, no fallback),
/// forwarding Range requests and streaming the body back.
///
/// HLS playlists are buffered and rewritten so segment and variant
/// URIs also come back through the proxy; everything else streams.
class EchMediaProxy {
  EchMediaProxy._();

  static final EchMediaProxy instance = EchMediaProxy._();

  HttpServer? _server;
  Future<HttpServer>? _starting;

  Future<HttpServer> _ensureStarted() {
    final server = _server;
    if (server != null) return Future.value(server);
    return _starting ??= () async {
      final started = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
      started.idleTimeout = null;
      _server = started;
      started.listen(_handle, onError: (Object e) {
        _log.warning('Media proxy server error: $e');
      });
      _log.info('Media proxy listening on 127.0.0.1:${started.port}');
      return started;
    }();
  }

  /// Start the proxy ahead of first playback (called from main).
  Future<void> warmUp() async {
    await _ensureStarted();
  }

  String _proxyUrlFor(HttpServer server, String url) =>
      'http://127.0.0.1:${server.port}/proxy?u=${Uri.encodeComponent(url)}';

  /// The loopback URL the player should open for [url]. Non-HTTPS URLs
  /// are returned unchanged.
  Future<String> proxyUrl(String url) async {
    if (!url.startsWith('https://')) return url;
    // Widget tests fake the network with HttpOverrides and assert on
    // the original media URL; production sets no overrides.
    if (HttpOverrides.current != null) return url;
    final server = await _ensureStarted();
    return _proxyUrlFor(server, url);
  }

  Future<void> _handle(HttpRequest request) async {
    try {
      final target = request.uri.queryParameters['u'];
      if (target == null || !target.startsWith('https://')) {
        request.response.statusCode = HttpStatus.badRequest;
        await request.response.close();
        return;
      }
      final uri = Uri.parse(target);
      final upstream = http.Request(request.method, uri);
      // Forward the headers ExoPlayer relies on; drop hop-by-hop ones.
      for (final name in const [
        'range',
        'referer',
        'user-agent',
        'accept',
        'accept-encoding',
      ]) {
        final value = request.headers.value(name);
        if (value != null) upstream.headers[name] = value;
      }
      final streamed = await echHttp.send(upstream);
      final contentType = streamed.headers['content-type'] ?? '';
      final isPlaylist = uri.path.endsWith('.m3u8') ||
          contentType.contains('mpegurl') ||
          contentType.contains('x-mpegURL');

      request.response.statusCode = streamed.statusCode;
      streamed.headers.forEach((name, value) {
        if (name == 'transfer-encoding' || name == 'connection') return;
        if (isPlaylist && name == 'content-length') return;
        request.response.headers.set(name, value);
      });

      if (isPlaylist && streamed.statusCode == 200) {
        final text = await streamed.stream.bytesToString();
        final rewritten = _rewritePlaylist(text, uri);
        request.response.headers.contentType =
            ContentType.parse('application/vnd.apple.mpegurl');
        request.response.write(rewritten);
        await request.response.close();
      } else {
        await request.response.addStream(streamed.stream);
        await request.response.close();
      }
    } catch (e) {
      _log.warning('Media proxy request failed: $e');
      try {
        request.response.statusCode = HttpStatus.badGateway;
        await request.response.close();
      } catch (_) {
        // Client already gone (player seek/close); nothing to report.
      }
    }
  }

  String _rewritePlaylist(String playlist, Uri base) {
    final server = _server!;
    final lines = const LineSplitter().convert(playlist);
    final out = StringBuffer();
    for (final line in lines) {
      final trimmed = line.trim();
      if (trimmed.isEmpty) {
        out.writeln(line);
      } else if (trimmed.startsWith('#')) {
        // Rewrite URI="..." attributes (EXT-X-MEDIA, EXT-X-KEY, maps).
        out.writeln(line.replaceAllMapped(
          RegExp(r'URI="([^"]+)"'),
          (m) =>
              'URI="${_proxyUrlFor(server, base.resolve(m.group(1)!).toString())}"',
        ));
      } else {
        out.writeln(
          _proxyUrlFor(server, base.resolve(trimmed).toString()),
        );
      }
    }
    return out.toString();
  }
}

/// Convenience for call sites: loopback proxy URL for [url].
Future<String> echMediaUrl(String url) =>
    EchMediaProxy.instance.proxyUrl(url);

/// The original media URL behind a proxy URL from [echMediaUrl], or
/// [url] itself when it is not a proxy URL. Quality matching and
/// download naming compare against original URLs.
String? unproxyMediaUrl(String? url) {
  if (url == null) return null;
  final uri = Uri.tryParse(url);
  if (uri == null || uri.host != '127.0.0.1' || uri.path != '/proxy') {
    return url;
  }
  return uri.queryParameters['u'] ?? url;
}

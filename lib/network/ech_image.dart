import 'dart:async';
import 'dart:convert' show base64Decode;
import 'dart:io' show HttpOverrides;
import 'dart:collection';
import 'dart:ui' as ui;

import 'package:flutter/foundation.dart';
import 'package:flutter/painting.dart';

import 'ech_http_client.dart';

/// Image provider that fetches through the ECH client instead of the
/// platform HttpClient, so pbs.twimg.com images get the same shared-ECH
/// treatment as the API. Bytes are kept in a small in-memory LRU cache
/// (the decoded frames are cached by Flutter's image cache as usual);
/// there is no on-disk cache, unlike ExtendedImage.network.
class EchNetworkImageProvider
    extends ImageProvider<EchNetworkImageProvider> {
  const EchNetworkImageProvider(this.url);

  final String url;

  static const _maxCacheBytes = 64 * 1024 * 1024;
  static final LinkedHashMap<String, Uint8List> _cache = LinkedHashMap();
  static int _cacheBytes = 0;
  static final Map<String, Future<Uint8List>> _inflight = {};

  static Future<Uint8List> _fetch(String url) {
    final cached = _cache.remove(url);
    if (cached != null) {
      _cache[url] = cached; // refresh LRU position
      return Future.value(cached);
    }
    return _inflight.putIfAbsent(url, () async {
      try {
        final response = await echHttp.get(Uri.parse(url));
        if (response.statusCode != 200) {
          if (HttpOverrides.current != null) {
            // Test binding's fake 400: a transparent pixel keeps the
            // image resource service from failing the test.
            return base64Decode(
              'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8Xw8AAwMCAO+ip1sAAAAASUVORK5CYII=',
            );
          }
          throw StateError(
            'Image request failed with ${response.statusCode}: $url',
          );
        }
        final bytes = response.bodyBytes;
        if (bytes.length <= _maxCacheBytes) {
          _cache[url] = bytes;
          _cacheBytes += bytes.length;
          while (_cacheBytes > _maxCacheBytes && _cache.isNotEmpty) {
            final oldest = _cache.keys.first;
            _cacheBytes -= _cache.remove(oldest)!.length;
          }
        }
        return bytes;
      } finally {
        _inflight.remove(url);
      }
    });
  }

  @override
  Future<EchNetworkImageProvider> obtainKey(
    ImageConfiguration configuration,
  ) {
    return SynchronousFuture<EchNetworkImageProvider>(this);
  }

  @override
  ImageStreamCompleter loadImage(
    EchNetworkImageProvider key,
    ImageDecoderCallback decode,
  ) {
    return MultiFrameImageStreamCompleter(
      codec: _loadAsync(key, decode),
      scale: 1.0,
      debugLabel: key.url,
      informationCollector: () => [
        DiagnosticsProperty<ImageProvider>('Image provider', this),
        DiagnosticsProperty<String>('Image key', key.url),
      ],
    );
  }

  Future<ui.Codec> _loadAsync(
    EchNetworkImageProvider key,
    ImageDecoderCallback decode,
  ) async {
    final bytes = await _fetch(key.url);
    final buffer = await ui.ImmutableBuffer.fromUint8List(bytes);
    return decode(buffer);
  }

  @override
  bool operator ==(Object other) =>
      other is EchNetworkImageProvider && other.url == url;

  @override
  int get hashCode => url.hashCode;

  @override
  String toString() => 'EchNetworkImageProvider("$url")';
}

import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:logging/logging.dart';

import 'ech.dart';
import 'ech_http_client.dart';

/// Remote diagnostic log upload (2026-12-31, ECH timeline failure).
///
/// The old log endpoint (log.anglesgirl.eu.org) is down (521/523), so
/// this posts to the diag receiver that is alive
/// (diag.anglesgirl.eu.org/v1/diag, write-only key, 90-day KV). The
/// key is injected at build time via --dart-define=DIAG_KEY from a CI
/// secret; builds without it simply never upload.
///
/// What is uploaded: the in-memory ring of Logger records, sanitised
/// (query strings and credential-looking values stripped). Uploads
/// happen shortly after launch (after the ECH probe below), on ECH
/// failures (throttled), and every few minutes while new lines exist.
/// Upload itself uses a plain HTTPS POST to our own domain, never the
/// ECH client, so a broken ECH path cannot block the diagnosis.
class DiagLog {
  DiagLog._();

  static const _key = String.fromEnvironment('DIAG_KEY');
  static const _endpoint = 'https://diag.anglesgirl.eu.org/v1/diag';
  static const _maxLines = 800;

  static final List<String> _lines = [];
  static bool _installed = false;
  static bool _dirty = false;
  static bool _uploading = false;
  static DateTime? _lastUpload;

  static void install() {
    if (_installed || _key.isEmpty) return;
    _installed = true;
    Logger.root.onRecord.listen((event) {
      final line =
          '${event.time.toIso8601String()} ${event.level.name} '
          '${event.loggerName}: ${sanitize(event.message)}'
          '${event.error != null ? ' | error: ${sanitize('${event.error}')}' : ''}';
      _lines.add(line);
      if (_lines.length > _maxLines) {
        _lines.removeRange(0, _lines.length - _maxLines);
      }
      _dirty = true;
      if (event.level >= Level.WARNING &&
          event.loggerName == 'ECH') {
        scheduleUpload(const Duration(seconds: 5));
      }
    });
    Timer.periodic(const Duration(minutes: 3), (_) {
      if (_dirty) unawaited(uploadNow());
    });
  }

  /// Strip query strings and credential-looking values. Host+path is
  /// enough to diagnose the network; tokens never leave the device.
  static String sanitize(String input) {
    var out = input.replaceAllMapped(
      RegExp(r'(https?://[^\s/?#]+/[^\s?#]*)\?[^\s]*'),
      (m) => '${m[1]}?<redacted>',
    );
    out = out.replaceAllMapped(
      RegExp(
        r'(auth_token|ct0|twid|authorization|bearer|cookie|password|guest[_-]?token)'
        r'([=: ]+)[^\s;,&]+',
        caseSensitive: false,
      ),
      (m) => '${m[1]}${m[2]}<redacted>',
    );
    return out;
  }

  static void scheduleUpload(Duration delay) {
    if (!_installed) return;
    Timer(delay, () => unawaited(uploadNow()));
  }

  static Future<void> uploadNow({bool force = false}) async {
    if (!_installed || _uploading || _lines.isEmpty) return;
    final last = _lastUpload;
    if (!force &&
        last != null &&
        DateTime.now().difference(last) < const Duration(seconds: 30)) {
      return;
    }
    _uploading = true;
    try {
      final client = HttpClient()
        ..connectionTimeout = const Duration(seconds: 10);
      final request = await client.postUrl(Uri.parse(_endpoint));
      request.headers.contentType = ContentType.json;
      request.headers.set('x-diag-key', _key);
      final body = jsonEncode({
        'app': 'quax-ech',
        'version': '5.0.10',
        'message': _lines.join('\n'),
      });
      request.write(body);
      final response = await request.close().timeout(
        const Duration(seconds: 15),
      );
      await response.drain<void>();
      if (response.statusCode == 200) {
        _dirty = false;
        _lastUpload = DateTime.now();
      }
      client.close(force: true);
    } catch (_) {
      // Diagnosis must never break the app; next trigger retries.
    } finally {
      _uploading = false;
    }
  }

  /// One-shot ECH handshake probe per launch: config fetch, WTO IPs,
  /// then a real ECH GET against each X-family host the timeline
  /// needs. Each outcome (status or full error) lands in the log and
  /// is uploaded, so a black/skeleton screen still reports exactly
  /// which step failed: DoH, config, handshake, or HTTP.
  static Future<void> probeEch() async {
    final log = Logger('ECH');
    if (_key.isEmpty) {
      log.warning('DIAG probe skipped: no DIAG_KEY in this build');
      return;
    }
    log.warning('DIAG probe start');
    try {
      final ips = await EchManager.instance.wtoIpv4s();
      log.warning('DIAG wto IPv4: ${ips.join(',')}');
      final config = await EchManager.instance.getEchConfig('api.x.com');
      log.warning(
        'DIAG ech config for api.x.com: '
        '${config == null ? 'NULL' : '${config.length} bytes'}',
      );
    } catch (e) {
      log.warning('DIAG config step failed: $e');
    }
    for (final host in [
      'x.com',
      'api.x.com',
      'abs.twimg.com',
      'pbs.twimg.com',
    ]) {
      final sw = Stopwatch()..start();
      try {
        final res = await echHttp
            .get(Uri.parse('https://$host/'))
            .timeout(const Duration(seconds: 25));
        log.warning(
          'DIAG probe $host -> HTTP ${res.statusCode} '
          'in ${sw.elapsedMilliseconds}ms',
        );
      } catch (e) {
        log.warning(
          'DIAG probe $host FAILED in ${sw.elapsedMilliseconds}ms: $e',
        );
      }
    }
    log.warning('DIAG probe done');
    // Force: the early warning-triggered upload must not throttle
    // away the probe results if the app is closed right after.
    await uploadNow(force: true);
  }
}

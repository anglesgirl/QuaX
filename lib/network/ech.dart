import 'dart:convert';
import 'dart:io' show InternetAddress, InternetAddressType;
import 'dart:typed_data';

import 'package:rhttp/rhttp.dart' as rhttp;
import 'package:logging/logging.dart';

/// ECH (Encrypted ClientHello) config manager.
///
/// Fetches the `ech=` parameter from a domain's HTTPS DNS record over DoH,
/// base64-decodes it, and caches it per domain. The bytes are handed to
/// rhttp's `TlsSettings.echConfigList`, which makes the Rust side build an
/// ECH-enabled TLS config for that one domain.
///
/// Shared ECH fallback: a domain hosted on Cloudflare that publishes no
/// `ech=` of its own (e.g. wnacg.com, cdn.jsdelivr.net) can still use ECH
/// with the config published by a benign Cloudflare domain (default
/// cloudflare-ech.com). Cloudflare's edge shares one ECH keypair, so the
/// edge can decrypt the inner ClientHello and route by the inner SNI.
/// rustls uses the config's `public_name` as the outer (cover) SNI and the
/// real host as the inner SNI, and never requires them to match — the Rust
/// side takes only the raw config bytes, no host is ever compared
/// (see client.rs `build_custom_tls_config`). The shared config is cached
/// under its own name and under each target host, reusing the same 50-minute
/// cache as a domain's own config; no separate cache exists.
///
/// Connection IP selection (user decision 2026-12-30): every X-family
/// host connects to wto.org's IPv4 addresses with the shared ECH config
/// above: the outer SNI is the cover name, the inner SNI is the real
/// host, and Cloudflare's edge routes by the inner SNI. The whole X
/// family (x.com, twitter.com, twimg.com, pscp.tv, hcaptcha) is on
/// Cloudflare, so no X host is singled out and there is no
/// fragmentation or plaintext fallback for it. IPv4 only everywhere:
/// AAAA answers and system IPv6 results are never used, so a broken
/// IPv6 path cannot stall the connection. (The DoH bootstrap itself
/// is one exception: it must resolve before any of this exists, and
/// uses system IPv4 lookup only.)
///
/// The one carve-out is third-party login-fingerprint/captcha hosts
/// that are not X family and not on Cloudflare (prelude.dev on AWS,
/// arkoselabs/funcaptcha on AWS, castle.io, recaptcha.net on
/// Google): WTO IPs + shared ECH can never work for them — the
/// Cloudflare edge rejects the inner SNI with a TLS handshake alert
/// (device diag 2026-12-31: edge.prelude.dev/v1/signals failed twice
/// that way, and the login page then sat on the account-confirmation
/// step with the phone field and "use password" unresponsive). Those
/// hosts connect to their own DoH A records with plain TLS; their
/// SNI is their own domain, never an X domain.
///
/// Notes:
/// - The DoH request itself never uses ECH (it is the bootstrap), and it
///   goes through raw `rhttp.Rhttp` instead of `AppDio`, so there is no
///   recursion into this manager.
/// - ECH configs rotate about hourly; the cache TTL is 50 minutes.
/// - A domain that publishes no `ech=` is remembered briefly (negative
///   cache) so we don't re-query on every request.
/// - DoH endpoints are built in: Ali + 360 first (domestic, reachable),
///   Cloudflare/Google as fallback. No private endpoint is baked in.
final _log = Logger('ECH');

class EchManager {
  EchManager._();

  static final EchManager instance = EchManager._();

  /// How long a fetched ECH config stays valid.
  static const _configTtl = Duration(minutes: 50);

  /// How long a "this domain publishes no ech=" answer is remembered.
  static const _negativeTtl = Duration(minutes: 10);

  /// Built-in public DoH endpoints (JSON API), tried in order after the
  /// user-configured endpoint (if any). Ali + 360 first: they are domestic
  /// services and reachable on the user's network, while
  /// cloudflare-dns.com and dns.google are RST there, so ECH config could
  /// never be fetched from them.
  static const _publicDohEndpoints = [
    'https://dns.alidns.com/resolve',
    'https://doh.360.cn/resolve',
    'https://cloudflare-dns.com/dns-query',
    'https://dns.google/resolve',
  ];

  final Map<String, _CachedConfig> _cache = {};
  final Map<String, DateTime> _negativeCache = {};
  final Map<String, Future<Uint8List?>> _inflight = {};
  _CachedIps? _wtoCache;
  Future<List<String>>? _wtoInflight;

  /// Host whose IPv4 addresses Cloudflare hosts connect to.
  static const _wtoHost = 'wto.org';

  /// Last known wto.org IPv4 addresses, used only when every DoH
  /// endpoint fails to answer its A record.
  static const _wtoSeedIpv4 = ['104.18.41.190', '172.64.146.66'];

  /// Third-party login hosts that are not X family and not on
  /// Cloudflare (see class doc): they get their own IPs and plain
  /// TLS, because WTO IPs + shared ECH only ever earns a TLS alert
  /// from the Cloudflare edge for a non-Cloudflare inner SNI.
  static const _directThirdPartySuffixes = [
    'prelude.dev',
    'castle.io',
    'arkoselabs.com',
    'funcaptcha.com',
    'recaptcha.net',
  ];

  static bool isDirectThirdParty(String host) {
    final lower = host.toLowerCase();
    return _directThirdPartySuffixes.any(
      (suffix) => lower == suffix || lower.endsWith('.$suffix'),
    );
  }

  /// X-family hosts connect via [_wtoHost]'s IPs (see class doc).
  static bool usesWtoIp(String host) =>
      host.isNotEmpty && !isDirectThirdParty(host);

  final Map<String, _CachedIps> _directCache = {};

  /// IPv4 addresses to connect to for [host]: wto.org's, except
  /// direct third-party hosts, which get their own DoH A records.
  /// Never returns IPv6 addresses.
  Future<List<String>> resolveIpv4(String host) async {
    host = host.toLowerCase();
    if (isDirectThirdParty(host)) {
      final cached = _directCache[host];
      if (cached != null && !cached.expired) return cached.ips;
      var ips = await _fetchA(host);
      if (ips.isEmpty) ips = await _systemIpv4(host);
      if (ips.isNotEmpty) {
        _directCache[host] = _CachedIps(ips, const Duration(minutes: 5));
      }
      _log.warning('Direct IPv4 for $host: ${ips.join(',')}');
      return ips;
    }
    final ips = await wtoIpv4s();
    // Warning (not info): the chosen IPs must survive in an
    // exported log; info entries are evicted first.
    _log.warning('WTO IPv4 for $host: ${ips.join(',')}');
    return ips;
  }

  /// wto.org's current IPv4 addresses from DoH A records, cached
  /// 30 minutes; the seed addresses when DoH cannot answer.
  Future<List<String>> wtoIpv4s() async {
    final cached = _wtoCache;
    if (cached != null && !cached.expired) return cached.ips;
    return _wtoInflight ??= () async {
      try {
        final ips = await _fetchA(_wtoHost);
        if (ips.isNotEmpty) {
          _wtoCache = _CachedIps(ips, const Duration(minutes: 30));
          return ips;
        }
        _log.warning('No DoH A record for $_wtoHost, using seed IPv4');
        _wtoCache = _CachedIps(_wtoSeedIpv4, const Duration(minutes: 5));
        return _wtoSeedIpv4;
      } finally {
        _wtoInflight = null;
      }
    }();
  }

  Future<List<String>> _fetchA(String host) async {
    final endpoints = _dohEndpoints;
    for (var i = 0; i < endpoints.length; i++) {
      final data = await _dohJson(endpoints[i], host, 'A');
      if (data != null) {
        final ips = parseIpv4Answers(data);
        if (ips.isNotEmpty) return ips;
        // Answered normally with no A record; another resolver
        // would say the same.
        return const [];
      }
      if (i < endpoints.length - 1) {
        await Future.delayed(const Duration(milliseconds: 700));
      }
    }
    return const [];
  }

  Future<List<String>> _systemIpv4(String host) async {
    try {
      final addresses = await InternetAddress.lookup(
        host,
        type: InternetAddressType.IPv4,
      );
      return [for (final address in addresses) address.address];
    } catch (e) {
      _log.warning('System IPv4 lookup failed for $host: $e');
      return const [];
    }
  }

  /// IPv4 addresses from a DoH JSON answer's A records (type 1),
  /// deduplicated in answer order. CNAME/AAAA and malformed values
  /// are dropped.
  static List<String> parseIpv4Answers(Map<String, dynamic> data) {
    final ips = <String>[];
    final answers = data['Answer'] as List<dynamic>?;
    if (answers == null) return ips;
    for (final answer in answers) {
      if (answer is! Map<String, dynamic>) continue;
      if (answer['type'] != 1) continue;
      final value = answer['data'] as String?;
      if (value == null || !_isIpv4(value) || ips.contains(value)) continue;
      ips.add(value);
    }
    return ips;
  }

  static bool _isIpv4(String value) {
    final parts = value.split('.');
    if (parts.length != 4) return false;
    return parts.every((part) {
      final octet = int.tryParse(part);
      return octet != null && octet >= 0 && octet <= 255;
    });
  }

  /// Default shared ECH source: a benign Cloudflare domain that publishes
  /// `ech=`. Used when a target domain publishes no config of its own.
  static const _defaultSharedSource = 'cloudflare-ech.com';

  /// The shared ECH source domain from settings (empty means the default).
  String get sharedSource => _defaultSharedSource;

  List<String> get _dohEndpoints => _publicDohEndpoints;

  bool get enabled => true;

  /// Returns the ECH config bytes for [host], or null when ECH is disabled,
  /// the domain publishes no `ech=`, or all DoH attempts failed.
  /// When [forceRefresh] is true, the cache is bypassed (used after an ECH
  /// handshake failure, when the config may have just rotated).
  Future<Uint8List?> getEchConfig(String host, {bool forceRefresh = false}) async {
    if (!enabled) return null;
    if (host.isEmpty) return null;
    // Direct third-party hosts (prelude/captcha, not Cloudflare)
    // must not get the shared config: see class doc.
    if (isDirectThirdParty(host)) return null;
    host = host.toLowerCase();
    if (forceRefresh) {
      _cache.remove(host);
      _negativeCache.remove(host);
      // The config in use may be a shared one that just rotated; drop it
      // too so the retry fetches a fresh copy.
      _cache.remove(sharedSource);
    }
    final cached = _cache[host];
    if (cached != null &&
        DateTime.now().difference(cached.fetchedAt) < _configTtl) {
      return cached.bytes;
    }
    final negativeAt = _negativeCache[host];
    if (negativeAt != null &&
        DateTime.now().difference(negativeAt) < _negativeTtl) {
      return null;
    }
    // Coalesce concurrent fetches for the same host.
    return trackInflight(_inflight, host, () => _fetchEchConfig(host));
  }

  /// Run [start] once per [key] while it is in flight, sharing its
  /// future with concurrent callers, and drop the entry when it
  /// completes.
  ///
  /// The cleanup callback must use a block body: the arrow form
  /// `whenComplete(() => map.remove(key))` returns the stored future
  /// itself, and whenComplete waits for a future returned by its
  /// callback — the future then waits on itself and never completes.
  /// That deadlocked the first ECH config fetch for every host
  /// (2026-12-31 diag log: shared config fetched and logged, then
  /// silence; the guest-token request hung until the 30s UI timeout
  /// and no ECH request was ever attempted). Later callers hit the
  /// cache and worked, which masked it.
  static Future<T> trackInflight<T>(
    Map<String, Future<T>> inflight,
    String key,
    Future<T> Function() start,
  ) {
    return inflight.putIfAbsent(
      key,
      () => start().whenComplete(() {
        inflight.remove(key);
      }),
    );
  }

  /// Drop the cached config (and negative entry) for [host], so the next
  /// lookup fetches it again.
  void invalidate(String host) {
    host = host.toLowerCase();
    _cache.remove(host);
    _negativeCache.remove(host);
  }

  /// Record that ECH for [host] failed deterministically (e.g. the
  /// server presented a certificate that does not match the host).
  /// There is no fragmentation/plaintext fallback, so this only
  /// drops the cached config: the next attempt fetches a fresh one
  /// (the shared config may have rotated) and retries ECH.
  void recordDeterministicFailure(String host) {
    host = host.toLowerCase();
    _cache.remove(host);
    _negativeCache.remove(host);
    _cache.remove(sharedSource);
  }

  Future<Uint8List?> _fetchEchConfig(String host) async {
    final endpoints = _dohEndpoints;
    for (var i = 0; i < endpoints.length; i++) {
      final endpoint = endpoints[i];
      final answer = await _queryDoh(endpoint, host);
      if (answer.config != null) {
        _cache[host] = _CachedConfig(answer.config!, DateTime.now());
        _log.info("Fetched ECH config for $host via $endpoint");
        return answer.config;
      }
      if (answer.outcome == _DohOutcome.noConfig) {
        // The endpoint answered normally: this domain publishes no
        // `ech=`. Another resolver would return the same record, so
        // asking the remaining endpoints only burns seconds on dead
        // ones (RST/timeout) with 700ms sleeps between them. Go
        // straight to the shared fallback instead.
        break;
      }
      // Network failure: give the next endpoint a chance, with a short
      // pause so a not-yet-ready config gets a second chance instead of
      // failing closed. No sleep after the last endpoint: there is
      // nothing left to try.
      if (i < endpoints.length - 1) {
        await Future.delayed(const Duration(milliseconds: 700));
      }
    }
    // No config of its own: fall back to the shared ECH config
    // from the source domain (default cloudflare-ech.com). Every
    // host gets it — the whole X family is on Cloudflare.
    final shared = await _fetchSharedEchConfig(host);
    if (shared != null) return shared;
    _negativeCache[host] = DateTime.now();
    // Warning (not info): the 500-entry log cap evicts info entries first,
    // and a flood of image-response info lines would otherwise erase the
    // only record of why ECH was not used for this host.
    _log.warning("No ECH config for $host (own and shared DoH attempts failed)");
    return null;
  }

  /// Fetch the shared ECH config published by the source domain and cache
  /// it under both the source name and [host], so the target reuses the
  /// same 50-minute cache as a domain's own config. Returns null when the
  /// source publishes no `ech=` or all DoH attempts fail.
  Future<Uint8List?> _fetchSharedEchConfig(String host) async {
    final source = sharedSource;
    if (source.isEmpty || source == host) return null;
    final cached = _cache[source];
    if (cached != null &&
        DateTime.now().difference(cached.fetchedAt) < _configTtl) {
      _cache[host] = _CachedConfig(cached.bytes, DateTime.now());
      // Warning (not info): shared vs own config must stay distinguishable
      // in an exported log, and info entries are evicted first.
      _log.warning("Using shared ECH config from $source for $host");
      return cached.bytes;
    }
    final endpoints = _dohEndpoints;
    for (var i = 0; i < endpoints.length; i++) {
      final endpoint = endpoints[i];
      final answer = await _queryDoh(endpoint, source);
      if (answer.config != null) {
        _cache[source] = _CachedConfig(answer.config!, DateTime.now());
        _cache[host] = _CachedConfig(answer.config!, DateTime.now());
        _log.warning("Using shared ECH config from $source for $host");
        return answer.config;
      }
      if (answer.outcome == _DohOutcome.noConfig) {
        // The source publishes no `ech=`; another resolver would say
        // the same. Stop instead of burning seconds on dead endpoints.
        return null;
      }
      if (i < endpoints.length - 1) {
        await Future.delayed(const Duration(milliseconds: 700));
      }
    }
    return null;
  }

  /// One DoH JSON query; null when the endpoint did not answer
  /// normally (network failure, non-200, bad JSON, resolver error).
  /// The DoH connection itself is IPv4-only via system lookup, so it
  /// cannot recurse into [resolveIpv4]'s DoH path.
  Future<Map<String, dynamic>?> _dohJson(
    String endpoint,
    String host,
    String type,
  ) async {
    final sw = Stopwatch()..start();
    try {
      final res = await rhttp.Rhttp.requestText(
        method: rhttp.HttpMethod.get,
        url: '$endpoint?name=$host&type=$type',
        headers: rhttp.HttpHeaders.rawMap({
          'Accept': 'application/dns-json',
        }),
        settings: rhttp.ClientSettings(
          proxySettings: const rhttp.ProxySettings.noProxy(),
          timeoutSettings: const rhttp.TimeoutSettings(
            connectTimeout: Duration(seconds: 5),
          ),
          throwOnStatusCode: false,
          dnsSettings: rhttp.DnsSettings.dynamic(
            resolver: (name) => _systemIpv4(name),
          ),
        ),
      );
      if (res.statusCode != 200) {
        _log.warning(
          'DoH $endpoint $host $type -> HTTP ${res.statusCode} '
          'in ${sw.elapsedMilliseconds}ms',
        );
        return null;
      }
      final data = jsonDecode(res.body) as Map<String, dynamic>;
      final status = data['Status'] as int?;
      _log.warning(
        'DoH $endpoint $host $type -> DNS status $status, '
        '${(data['Answer'] as List?)?.length ?? 0} answers '
        'in ${sw.elapsedMilliseconds}ms',
      );
      if (status != null && status != 0 && status != 3) return null;
      return data;
    } catch (e) {
      _log.warning(
        'DoH query failed ($endpoint, $host, $type) '
        'in ${sw.elapsedMilliseconds}ms: $e',
      );
      return null;
    }
  }

  /// Query one DoH endpoint for the domain's HTTPS record and extract
  /// the `ech=` parameter.
  Future<({ _DohOutcome outcome, Uint8List? config })> _queryDoh(
    String endpoint,
    String host,
  ) async {
    final data = await _dohJson(endpoint, host, 'HTTPS');
    if (data == null) {
      return (outcome: _DohOutcome.failed, config: null);
    }
    final answers = data['Answer'] as List<dynamic>?;
    if (answers != null) {
      for (final answer in answers) {
        final record = (answer as Map<String, dynamic>)['data'] as String?;
        if (record == null) continue;
        final ech = _extractEch(record);
        if (ech != null) {
          return (outcome: _DohOutcome.config, config: ech);
        }
      }
    }
    // Answered normally, no usable `ech=` in the record.
    return (outcome: _DohOutcome.noConfig, config: null);
  }

  /// Extract and base64-decode the `ech=` parameter from one HTTPS record
  /// in presentation format, e.g. `1 . alpn=h2 ech=AAA... ipv4hint=...`.
  /// Ali/360 quote every parameter value (`ech="AAA..."`), Cloudflare and
  /// Google do not (`ech=AAA...`); both forms are accepted. Returns null
  /// when the record has no `ech=` or it cannot be decoded.
  Uint8List? _extractEch(String record) {
    for (final part in record.split(' ')) {
      if (!part.startsWith('ech=')) continue;
      var value = part.substring(4);
      // Strip surrounding quotes (Ali/360 presentation format).
      if (value.length >= 2 &&
          ((value.startsWith('"') && value.endsWith('"')) ||
              (value.startsWith("'") && value.endsWith("'")))) {
        value = value.substring(1, value.length - 1);
      }
      if (value.isEmpty) return null;
      try {
        return base64Decode(value);
      } catch (_) {
        // Presentation format is standard base64, but tolerate base64url
        // (and missing padding) just in case.
        try {
          var normalized = value.replaceAll('-', '+').replaceAll('_', '/');
          while (normalized.length % 4 != 0) {
            normalized += '=';
          }
          return base64Decode(normalized);
        } catch (_) {
          return null;
        }
      }
    }
    return null;
  }
}

/// What one DoH query established.
///
/// - [config]: the endpoint returned an `ech=` and it decoded.
/// - [noConfig]: the endpoint answered normally (HTTP 200, valid DoH
///   JSON, NOERROR/NXDOMAIN) but the record carries no usable `ech=`.
///   This is a definite answer: another resolver would return the
///   same record, so there is no point trying the next endpoint.
/// - [failed]: the query never got a usable answer (connection
///   reset, timeout, non-200, bad JSON, resolver error). Only this
///   case justifies trying the next endpoint.
///
/// Before this, all three cases collapsed to "null" and the caller
/// kept asking dead endpoints with 700ms sleeps between them: Ali
/// had already answered "no ech=" for a domain, yet the code still
/// waited on 360 (RST), cloudflare-dns.com (RST) and dns.google
/// (~5s timeout), burning ~10s per new domain on the Discover page.
enum _DohOutcome { config, noConfig, failed }

class _CachedConfig {
  final Uint8List bytes;
  final DateTime fetchedAt;

  _CachedConfig(this.bytes, this.fetchedAt);
}

class _CachedIps {
  final List<String> ips;
  final DateTime fetchedAt;
  final Duration ttl;

  _CachedIps(this.ips, this.ttl) : fetchedAt = DateTime.now();

  bool get expired => DateTime.now().difference(fetchedAt) >= ttl;
}

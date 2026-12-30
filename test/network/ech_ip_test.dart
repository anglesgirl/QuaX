import 'package:flutter_test/flutter_test.dart';
import 'package:quax/network/ech.dart';

void main() {
  group('usesWtoIp', () {
    test('every host connects via wto.org IPs', () {
      // The whole X family is on Cloudflare: no per-host split,
      // no fragmentation fallback for twimg/captcha hosts.
      for (final host in [
        'x.com',
        'api.x.com',
        'twitter.com',
        'abs.twimg.com',
        'pbs.twimg.com',
        'video.twimg.com',
        'arkoselabs.com',
        'funcaptcha.com',
        'hcaptcha.com',
        'newassets.hcaptcha.com',
        'recaptcha.net',
        'castle.io',
        'pscp.tv',
        'prelude.dev',
      ]) {
        expect(EchManager.usesWtoIp(host), isTrue, reason: host);
      }
      expect(EchManager.usesWtoIp(''), isFalse);
    });
  });

  group('parseIpv4Answers', () {
    test('keeps A records only, deduplicated, in order', () {
      final ips = EchManager.parseIpv4Answers({
        'Answer': [
          {'name': 'wto.org.', 'type': 1, 'data': '104.18.41.190'},
          {'name': 'wto.org.', 'type': 28, 'data': '2a06:98c1:3100::6812:29be'},
          {'name': 'wto.org.', 'type': 1, 'data': '172.64.146.66'},
          {'name': 'wto.org.', 'type': 1, 'data': '104.18.41.190'},
          {'name': 'wto.org.', 'type': 5, 'data': 'example.net.'},
          {'name': 'wto.org.', 'type': 1, 'data': '999.1.1.1'},
          {'name': 'wto.org.', 'type': 1, 'data': 'not-an-ip'},
        ],
      });
      expect(ips, ['104.18.41.190', '172.64.146.66']);
    });

    test('no answer means no IPs', () {
      expect(EchManager.parseIpv4Answers({}), isEmpty);
      expect(EchManager.parseIpv4Answers({'Answer': []}), isEmpty);
    });
  });
}

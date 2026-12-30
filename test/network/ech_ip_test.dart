import 'package:flutter_test/flutter_test.dart';
import 'package:quax/network/ech.dart';

void main() {
  group('usesWtoIp', () {
    test('Cloudflare hosts connect via wto.org IPs', () {
      expect(EchManager.usesWtoIp('x.com'), isTrue);
      expect(EchManager.usesWtoIp('api.x.com'), isTrue);
      expect(EchManager.usesWtoIp('twitter.com'), isTrue);
      expect(EchManager.usesWtoIp('hcaptcha.com'), isTrue);
      expect(EchManager.usesWtoIp('newassets.hcaptcha.com'), isTrue);
    });

    test('non-Cloudflare hosts keep their own IPs', () {
      // twimg.com is Fastly, arkose/castle AWS, recaptcha Google.
      expect(EchManager.usesWtoIp('abs.twimg.com'), isFalse);
      expect(EchManager.usesWtoIp('pbs.twimg.com'), isFalse);
      expect(EchManager.usesWtoIp('video.twimg.com'), isFalse);
      expect(EchManager.usesWtoIp('arkoselabs.com'), isFalse);
      expect(EchManager.usesWtoIp('recaptcha.net'), isFalse);
      expect(EchManager.usesWtoIp('castle.io'), isFalse);
      expect(EchManager.usesWtoIp('x.com.evil.example.com'), isFalse);
      expect(EchManager.usesWtoIp('notx.com'), isFalse);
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

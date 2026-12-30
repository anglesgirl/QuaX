import 'package:flutter_test/flutter_test.dart';
import 'package:quax/network/diag_log.dart';

void main() {
  test('sanitize strips query strings and credentials', () {
    expect(
      DiagLog.sanitize('GET https://api.x.com/1.1/x.json?auth_token=abc&ct0=def'),
      'GET https://api.x.com/1.1/x.json?<redacted>',
    );
    expect(
      DiagLog.sanitize('auth_token=abc123; ct0: xyz'),
      'auth_token=<redacted>; ct0: <redacted>',
    );
    expect(DiagLog.sanitize('ECH api.x.com -> HTTP 200'),
        'ECH api.x.com -> HTTP 200');
  });
}

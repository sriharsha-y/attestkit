import 'dart:io' show Platform;

import 'package:attestkit_flutter/attestkit_flutter.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  test('exceptions carry a stable code', () {
    expect(
      AttestKitException('INVALID_KEY', 'gone').toString(),
      'AttestKitException(INVALID_KEY): gone',
    );
  });

  test('platform-specific calls fail clearly on the wrong platform', () async {
    // Unit tests run on the host OS, which is neither Android nor iOS.
    if (Platform.isAndroid || Platform.isIOS) return;
    expect(
      () => AttestKitAndroid.signRequest('k', '{}', 'AA'),
      throwsA(
        isA<AttestKitException>().having(
          (e) => e.code,
          'code',
          'UNSUPPORTED_PLATFORM',
        ),
      ),
    );
    expect(
      () => AttestKitIos.generateKey(),
      throwsA(
        isA<AttestKitException>().having(
          (e) => e.code,
          'code',
          'UNSUPPORTED_PLATFORM',
        ),
      ),
    );
    expect(await AttestKitIos.isAppAttestSupported(), isFalse);
  });
}

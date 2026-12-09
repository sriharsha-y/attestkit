/// AttestKit for Flutter: Google Play Integrity, Android Key Attestation and Apple App Attest.
///
/// Every proof is bound to `body ‖ challenge`, where `challenge` is the base64url string your
/// server issued and `body` is the exact request body string you send. Your server rebuilds the
/// same bytes with `buildClientData(body, challenge)` from @attestkit/verifier.
library;

import 'dart:io' show Platform;

import 'package:flutter/services.dart';

const MethodChannel _channel = MethodChannel('io.github.sriharshay.attestkit');

/// Error with a stable [code]; see docs/flutter.md for the codes on each platform.
class AttestKitException implements Exception {
  AttestKitException(this.code, this.message);

  final String code;
  final String? message;

  @override
  String toString() => 'AttestKitException($code): ${message ?? ''}';
}

Future<T> _invoke<T>(String method, [Map<String, Object?>? args]) async {
  try {
    final result = await _channel.invokeMethod<T>(method, args);
    return result as T;
  } on PlatformException catch (e) {
    throw AttestKitException(e.code, e.message);
  } on MissingPluginException catch (e) {
    throw AttestKitException('UNSUPPORTED_PLATFORM', e.message);
  }
}

void _onlyOn(bool ok, String name) {
  if (!ok) {
    throw AttestKitException(
      'UNSUPPORTED_PLATFORM',
      '$name is not available on this platform',
    );
  }
}

/// Optional rule that makes the chip refuse to sign until the user authenticates.
class UserAuthentication {
  const UserAuthentication({
    this.timeoutSeconds = 0,
    this.allowDeviceCredential = false,
  });

  /// 0 = every signature needs a fresh prompt; N = any authentication in the last N seconds.
  final int timeoutSeconds;

  /// Also accept the device PIN / pattern / password.
  final bool allowDeviceCredential;
}

/// Android: Play Integrity and Key Attestation.
class AttestKitAndroid {
  AttestKitAndroid._();

  /// Warms up Play Integrity. Call once, e.g. at app start.
  static Future<void> preparePlayIntegrity(int cloudProjectNumber) {
    _onlyOn(Platform.isAndroid, 'preparePlayIntegrity');
    return _invoke<void>('preparePlayIntegrity', {
      'cloudProjectNumber': cloudProjectNumber.toString(),
    });
  }

  /// A Play Integrity token whose requestHash binds `body ‖ challenge`.
  static Future<String> requestPlayIntegrityToken(
    String body,
    String challenge,
  ) {
    _onlyOn(Platform.isAndroid, 'requestPlayIntegrityToken');
    return _invoke<String>('requestPlayIntegrityToken', {
      'body': body,
      'challenge': challenge,
    });
  }

  /// Creates a hardware key with the challenge in its attestation.
  /// Returns the base64 DER certificate chain, leaf first.
  static Future<List<String>> generateAttestedKey(
    String alias,
    String challenge, {
    bool preferStrongBox = true,
    UserAuthentication? userAuthentication,
  }) async {
    _onlyOn(Platform.isAndroid, 'generateAttestedKey');
    final chain = await _invoke<List<Object?>>('generateAttestedKey', {
      'alias': alias,
      'challenge': challenge,
      'preferStrongBox': preferStrongBox,
      'userAuthTimeoutSeconds': userAuthentication?.timeoutSeconds ?? -1,
      'allowDeviceCredential':
          userAuthentication?.allowDeviceCredential ?? false,
    });
    return chain.cast<String>();
  }

  /// Signs `body ‖ challenge` with a key that has no per-use user-auth rule. Returns a base64 DER signature.
  static Future<String> signRequest(
    String alias,
    String body,
    String challenge,
  ) {
    _onlyOn(Platform.isAndroid, 'signRequest');
    return _invoke<String>('signRequest', {
      'alias': alias,
      'body': body,
      'challenge': challenge,
    });
  }

  /// Signs `body ‖ challenge` with a user-auth key, showing the system prompt when the key needs it.
  /// Set [allowDeviceCredential] to match the key (every-use keys: Android 11+; time-window keys: every version).
  /// Your MainActivity must extend FlutterFragmentActivity.
  static Future<String> signRequestWithPrompt(
    String alias,
    String body,
    String challenge, {
    required String title,
    String subtitle = '',
    String cancelText = 'Cancel',
    bool allowDeviceCredential = false,
  }) {
    _onlyOn(Platform.isAndroid, 'signRequestWithPrompt');
    return _invoke<String>('signRequestWithPrompt', {
      'alias': alias,
      'body': body,
      'challenge': challenge,
      'title': title,
      'subtitle': subtitle,
      'cancelText': cancelText,
      'allowDeviceCredential': allowDeviceCredential,
    });
  }

  static Future<void> deleteKey(String alias) {
    _onlyOn(Platform.isAndroid, 'deleteKey');
    return _invoke<void>('deleteKey', {'alias': alias});
  }
}

/// Policy for the optional iOS user-auth key.
enum UserAuthPolicy { biometryCurrentSet, userPresence }

/// iOS: App Attest and the optional user-auth Secure Enclave key.
class AttestKitIos {
  AttestKitIos._();

  /// False on the Simulator, unsupported devices and most app extensions.
  static Future<bool> isAppAttestSupported() async {
    if (!Platform.isIOS) return false;
    return _invoke<bool>('isAppAttestSupported');
  }

  /// Creates an App Attest key. Persist the returned key ID.
  static Future<String> generateKey() {
    _onlyOn(Platform.isIOS, 'generateKey');
    return _invoke<String>('appAttestGenerateKey');
  }

  /// Asks Apple to certify the key for this challenge. Returns the base64 attestation object.
  static Future<String> attestKey(String keyId, String challenge) {
    _onlyOn(Platform.isIOS, 'attestKey');
    return _invoke<String>('appAttestAttestKey', {
      'keyId': keyId,
      'challenge': challenge,
    });
  }

  /// Signs `body ‖ challenge` with the attested key (local, no network). Returns the base64 assertion.
  static Future<String> generateAssertion(
    String keyId,
    String body,
    String challenge,
  ) {
    _onlyOn(Platform.isIOS, 'generateAssertion');
    return _invoke<String>('appAttestGenerateAssertion', {
      'keyId': keyId,
      'body': body,
      'challenge': challenge,
    });
  }

  /// Optional Face ID / Touch ID (or passcode) protected key. Returns the base64 SPKI public key.
  static Future<String> createUserAuthKey(
    String tag, {
    UserAuthPolicy policy = UserAuthPolicy.biometryCurrentSet,
  }) {
    _onlyOn(Platform.isIOS, 'createUserAuthKey');
    return _invoke<String>('createUserAuthKey', {
      'tag': tag,
      'policy': policy.name,
    });
  }

  /// Shows the system prompt and signs `body ‖ challenge`. Returns a base64 DER signature.
  static Future<String> signRequestWithUserAuthKey(
    String tag,
    String body,
    String challenge,
    String reason,
  ) {
    _onlyOn(Platform.isIOS, 'signRequestWithUserAuthKey');
    return _invoke<String>('signRequestWithUserAuthKey', {
      'tag': tag,
      'body': body,
      'challenge': challenge,
      'reason': reason,
    });
  }

  static Future<void> deleteUserAuthKey(String tag) {
    _onlyOn(Platform.isIOS, 'deleteUserAuthKey');
    return _invoke<void>('deleteUserAuthKey', {'tag': tag});
  }
}

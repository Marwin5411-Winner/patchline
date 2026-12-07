import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:patchline/patchline.dart';

// The fixture is written by the Go signer (internal/signing/vector_test.go)
// and also checked by the Kotlin test, which covers the ML-DSA-65 half.
void main() {
  final fixture = jsonDecode(
    File('android/src/test/resources/hybrid_vector.json').readAsStringSync(),
  ) as Map<String, Object?>;
  final key = HybridPublicKey.parse(fixture['public_key']! as String);
  final signatures = HybridSignatures.tryParse(fixture['signatures'])!;

  Uint8List payload({int number = 3}) => signingPayload(
    appId: 'app_demo',
    releaseVersion: '1.0.0+1',
    platform: 'android',
    arch: 'arm64',
    number: number,
    sha256Hex: 'ab' * 32,
    size: 1234,
  );

  test('payload layout matches the server', () {
    expect(utf8.decode(payload()), fixture['payload']);
  });

  test('the Ed25519 signature made by the Go signer verifies', () async {
    expect(
      await verifyEd25519(
        publicKey: key.ed25519,
        payload: payload(),
        signature: signatures.ed25519,
      ),
      isTrue,
    );
  });

  test('a signature for a different patch number is rejected', () async {
    expect(
      await verifyEd25519(
        publicKey: key.ed25519,
        payload: payload(number: 4),
        signature: signatures.ed25519,
      ),
      isFalse,
    );
  });

  test('a public key in the wrong format is refused', () {
    expect(
      () => HybridPublicKey.parse('ebVWLo/mVPlAeLES6KmLp5AfhTrmlb7X4OORC60ElmQ='),
      throwsFormatException,
    );
    expect(() => HybridPublicKey.parse('patchline-pub-v1:AAAA:AAAA'), throwsFormatException);
  });

  test('signatures are refused unless both halves are present and well formed', () {
    final good = fixture['signatures']! as Map<String, Object?>;
    expect(HybridSignatures.tryParse({'ed25519': good['ed25519']}), isNull);
    expect(HybridSignatures.tryParse({'mldsa65': good['mldsa65']}), isNull);
    expect(HybridSignatures.tryParse({'ed25519': good['ed25519'], 'mldsa65': 'AAAA'}), isNull);
    expect(
      HybridSignatures.tryParse({'ed25519': 'not base64!', 'mldsa65': good['mldsa65']}),
      isNull,
    );
    expect(HybridSignatures.tryParse(null), isNull);
  });
}

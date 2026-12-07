import 'dart:convert';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';

/// First line of every signed payload. Must match `SignatureDomain` in the
/// server's `internal/protocol`.
const signatureDomain = 'patchline-patch-v1';

const _publicKeyPrefix = 'patchline-pub-v1';
const _ed25519PublicKeySize = 32;
const _ed25519SignatureSize = 64;
const _mldsa65PublicKeySize = 1952;
const _mldsa65SignatureSize = 3309;

/// The exact bytes the patch signing key signs. Must match `SigningPayload`
/// in the server's `internal/protocol`; the fixture
/// `android/src/test/resources/hybrid_vector.json` pins the Go, Dart and
/// Kotlin sides to the same bytes.
Uint8List signingPayload({
  required String appId,
  required String releaseVersion,
  required String platform,
  required String arch,
  required int number,
  required String sha256Hex,
  required int size,
}) {
  return Uint8List.fromList(
    utf8.encode(
      '$signatureDomain\n$appId\n$releaseVersion\n$platform\n$arch\n$number\n$sha256Hex\n$size\n',
    ),
  );
}

/// A hybrid public key: `patchline-pub-v1:<base64 Ed25519>:<base64 ML-DSA-65>`.
class HybridPublicKey {
  HybridPublicKey._(this.ed25519, this.mldsa65);

  final Uint8List ed25519;
  final Uint8List mldsa65;

  /// Throws [FormatException] if [text] is not a well-formed key.
  factory HybridPublicKey.parse(String text) {
    final fields = text.trim().split(':');
    if (fields.length != 3 || fields[0] != _publicKeyPrefix) {
      throw const FormatException('expected $_publicKeyPrefix:<base64>:<base64>');
    }
    final ed = base64.decode(fields[1]);
    final ml = base64.decode(fields[2]);
    if (ed.length != _ed25519PublicKeySize || ml.length != _mldsa65PublicKeySize) {
      throw const FormatException('public key parts have the wrong length');
    }
    return HybridPublicKey._(ed, ml);
  }
}

/// The two signatures carried with every artifact, decoded from base64.
class HybridSignatures {
  HybridSignatures._(this.ed25519, this.mldsa65);

  final Uint8List ed25519;
  final Uint8List mldsa65;

  /// Returns null if either signature is missing or malformed. There is no
  /// single-signature mode.
  static HybridSignatures? tryParse(Object? json) {
    if (json is! Map) return null;
    final ed = json['ed25519'];
    final ml = json['mldsa65'];
    if (ed is! String || ml is! String) return null;
    try {
      final edBytes = base64.decode(ed.trim());
      final mlBytes = base64.decode(ml.trim());
      if (edBytes.length != _ed25519SignatureSize || mlBytes.length != _mldsa65SignatureSize) {
        return null;
      }
      return HybridSignatures._(edBytes, mlBytes);
    } on FormatException {
      return null;
    }
  }
}

/// Verifies the Ed25519 half of a hybrid signature. The ML-DSA-65 half is
/// verified natively; a patch is installed only if both pass.
Future<bool> verifyEd25519({
  required Uint8List publicKey,
  required Uint8List payload,
  required Uint8List signature,
}) {
  return Ed25519().verify(
    payload,
    signature: Signature(
      signature,
      publicKey: SimplePublicKey(publicKey, type: KeyPairType.ed25519),
    ),
  );
}

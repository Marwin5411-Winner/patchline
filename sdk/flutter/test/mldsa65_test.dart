import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:patchline/src/mldsa65.dart';

// Signatures made by Go's crypto/mldsa (internal/signing/mldsa_vector_test.go).
void main() {
  final vectors = (jsonDecode(File('test/mldsa65_vectors.json').readAsStringSync()) as List)
      .cast<Map<String, Object?>>();
  Uint8List field(Map<String, Object?> v, String name) => base64.decode(v[name]! as String);

  test('accepts every signature made by the Go implementation', () {
    expect(vectors.length, greaterThanOrEqualTo(20));
    for (final v in vectors) {
      expect(
        verifyMldsa65(
          publicKey: field(v, 'public_key'),
          message: field(v, 'message'),
          signature: field(v, 'signature'),
        ),
        isTrue,
      );
    }
  });

  test('rejects a signature after any single bit flip', () {
    final v = vectors[5];
    final pk = field(v, 'public_key'), msg = field(v, 'message'), sig = field(v, 'signature');
    // Spread over the challenge, the response and the hint.
    for (var i = 0; i < sig.length; i += 41) {
      final bad = Uint8List.fromList(sig)..[i] ^= 1 << (i % 8);
      expect(
        verifyMldsa65(publicKey: pk, message: msg, signature: bad),
        isFalse,
        reason: 'flipped a bit in signature byte $i',
      );
    }
  });

  test('rejects a changed message, key or length', () {
    final v = vectors[7];
    final pk = field(v, 'public_key'), msg = field(v, 'message'), sig = field(v, 'signature');
    bool ok({Uint8List? k, Uint8List? m, Uint8List? s}) =>
        verifyMldsa65(publicKey: k ?? pk, message: m ?? msg, signature: s ?? sig);

    expect(ok(), isTrue);
    expect(ok(m: Uint8List.fromList(msg)..[0] ^= 1), isFalse);
    expect(ok(m: Uint8List.fromList([...msg, 0])), isFalse);
    expect(ok(k: Uint8List.fromList(pk)..[3] ^= 1), isFalse, reason: 'rho changed');
    expect(ok(k: Uint8List.fromList(pk)..[700] ^= 1), isFalse, reason: 't1 changed');
    expect(ok(k: field(vectors[8], 'public_key')), isFalse, reason: 'another key');
    expect(ok(s: Uint8List.sublistView(sig, 1)), isFalse);
    expect(ok(s: Uint8List(sig.length)), isFalse);
    expect(ok(k: Uint8List(10)), isFalse);
  });

  test('rejects a hint that is not in canonical form', () {
    final v = vectors[3];
    final pk = field(v, 'public_key'), msg = field(v, 'message'), sig = field(v, 'signature');
    // The last omega+k bytes are the hint: positions, then a running count
    // per row. Swapping two positions of one row keeps the same hint set but
    // is not the encoding the signer produces.
    const hintStart = 48 + 5 * 640;
    final rowEnd = sig[hintStart + 55];
    expect(
      rowEnd,
      greaterThanOrEqualTo(2),
      reason: 'vector has too few hints in row 0 for this test',
    );
    final swapped = Uint8List.fromList(sig);
    swapped[hintStart] = sig[hintStart + 1];
    swapped[hintStart + 1] = sig[hintStart];
    expect(verifyMldsa65(publicKey: pk, message: msg, signature: swapped), isFalse);
  });
}

/// ML-DSA-65 signature verification (FIPS 204), in Dart so it runs wherever
/// the app does. Verification only: no secret is handled here, so nothing
/// needs to run in constant time.
///
/// Uses 64-bit integers, so it runs on the Dart VM (Android, iOS, desktop)
/// and not on the web.
library;

import 'dart:typed_data';

const _q = 8380417;
const _n = 256;
const _d = 13;
const _k = 6;
const _l = 5;
const _tau = 49;
const _gamma1 = 1 << 19;
const _gamma2 = (_q - 1) ~/ 32;
const _beta = _tau * 4; // tau * eta
const _omega = 55;
const _cTildeSize = 48;

const mldsa65PublicKeySize = 32 + _k * 320;
const mldsa65SignatureSize = _cTildeSize + _l * 640 + _omega + _k;

/// Whether [signature] is a valid ML-DSA-65 signature of [message] under
/// [publicKey], with an empty context string. Malformed input gives false.
bool verifyMldsa65({
  required Uint8List publicKey,
  required Uint8List message,
  required Uint8List signature,
}) {
  if (publicKey.length != mldsa65PublicKeySize || signature.length != mldsa65SignatureSize) {
    return false;
  }

  // Public key: rho, then t1 as 10-bit coefficients.
  final rho = Uint8List.sublistView(publicKey, 0, 32);
  final t1 = List.generate(_k, (i) => _unpackBits(publicKey, 32 + i * 320, 10));

  // Signature: c~, then z as 20-bit coefficients, then the hint.
  final cTilde = Uint8List.sublistView(signature, 0, _cTildeSize);
  final z = <Int32List>[];
  for (var i = 0; i < _l; i++) {
    final raw = _unpackBits(signature, _cTildeSize + i * 640, 20);
    for (var j = 0; j < _n; j++) {
      final v = _gamma1 - raw[j];
      // The infinity norm of z must stay below gamma1 - beta.
      if (v >= _gamma1 - _beta || v <= -(_gamma1 - _beta)) return false;
      raw[j] = v;
    }
    z.add(raw);
  }
  final h = _unpackHint(Uint8List.sublistView(signature, _cTildeSize + _l * 640));
  if (h == null) return false;

  // mu = H(H(pk) || 0 || len(ctx) = 0 || message)
  final tr = (_Shake(256)..absorb(publicKey)).squeeze(64);
  final mu =
      (_Shake(256)
            ..absorb(tr)
            ..absorb(const [0, 0])
            ..absorb(message))
          .squeeze(64);

  final c = _sampleInBall(cTilde);
  _ntt(c);
  for (final p in z) {
    _ntt(p);
  }

  final w1 = BytesBuilder(copy: false);
  final seed = Uint8List(34)..setRange(0, 32, rho);
  for (var i = 0; i < _k; i++) {
    // w = A z - c * t1 * 2^d, row i.
    final acc = Int32List(_n);
    for (var j = 0; j < _l; j++) {
      seed[32] = j;
      seed[33] = i;
      final a = _rejNttPoly(seed);
      final zj = z[j];
      for (var x = 0; x < _n; x++) {
        acc[x] = (acc[x] + a[x] * zj[x]) % _q;
      }
    }
    final t = t1[i];
    for (var x = 0; x < _n; x++) {
      t[x] = (t[x] << _d) % _q;
    }
    _ntt(t);
    for (var x = 0; x < _n; x++) {
      acc[x] = (acc[x] - c[x] * t[x]) % _q;
    }
    _invNtt(acc);

    // w1 = UseHint(h, w), packed at 4 bits per coefficient.
    final packed = Uint8List(_n ~/ 2);
    final hint = h[i];
    for (var x = 0; x < _n; x++) {
      final v = _useHint(hint[x], acc[x]);
      packed[x >> 1] |= v << ((x & 1) * 4);
    }
    w1.add(packed);
  }

  final expected =
      (_Shake(256)
            ..absorb(mu)
            ..absorb(w1.takeBytes()))
          .squeeze(_cTildeSize);
  var diff = 0;
  for (var i = 0; i < _cTildeSize; i++) {
    diff |= expected[i] ^ cTilde[i];
  }
  return diff == 0;
}

/// Reads 256 little-endian fields of [bits] bits each.
Int32List _unpackBits(Uint8List src, int offset, int bits) {
  final out = Int32List(_n);
  final mask = (1 << bits) - 1;
  var acc = 0;
  var have = 0;
  var p = offset;
  for (var i = 0; i < _n; i++) {
    while (have < bits) {
      acc |= src[p++] << have;
      have += 8;
    }
    out[i] = acc & mask;
    acc >>= bits;
    have -= bits;
  }
  return out;
}

/// HintBitUnpack. Returns null for any encoding the signer would not produce,
/// so each signature has exactly one accepted form.
List<Uint8List>? _unpackHint(Uint8List y) {
  final h = List.generate(_k, (_) => Uint8List(_n));
  var index = 0;
  for (var i = 0; i < _k; i++) {
    final end = y[_omega + i];
    if (end < index || end > _omega) return null;
    final first = index;
    while (index < end) {
      if (index > first && y[index - 1] >= y[index]) return null;
      h[i][y[index]] = 1;
      index++;
    }
  }
  for (var i = index; i < _omega; i++) {
    if (y[i] != 0) return null;
  }
  return h;
}

/// The challenge polynomial: tau coefficients of +-1, the rest 0.
Int32List _sampleInBall(Uint8List seed) {
  final c = Int32List(_n);
  final xof = _Shake(256)..absorb(seed);
  final signBytes = xof.squeeze(8);
  var signs = 0;
  for (var i = 7; i >= 0; i--) {
    signs = (signs << 8) | signBytes[i];
  }
  for (var i = _n - _tau; i < _n; i++) {
    int j;
    do {
      j = xof.squeeze(1)[0];
    } while (j > i);
    c[i] = c[j];
    c[j] = (signs & 1) == 0 ? 1 : _q - 1;
    signs >>>= 1;
  }
  return c;
}

/// One entry of the public matrix, sampled directly in the NTT domain.
Int32List _rejNttPoly(Uint8List seed) {
  final out = Int32List(_n);
  final xof = _Shake(128)..absorb(seed);
  var filled = 0;
  while (filled < _n) {
    final b = xof.squeeze(168);
    for (var p = 0; p + 3 <= b.length && filled < _n; p += 3) {
      final v = b[p] | (b[p + 1] << 8) | ((b[p + 2] & 0x7f) << 16);
      if (v < _q) out[filled++] = v;
    }
  }
  return out;
}

int _useHint(int hint, int r) {
  // Decompose r into r1 * 2*gamma2 + r0 with r0 in (-gamma2, gamma2].
  var r0 = r % (2 * _gamma2);
  if (r0 > _gamma2) r0 -= 2 * _gamma2;
  int r1;
  if (r - r0 == _q - 1) {
    r1 = 0;
    r0 -= 1;
  } else {
    r1 = (r - r0) ~/ (2 * _gamma2);
  }
  if (hint == 0) return r1;
  return r0 > 0 ? (r1 + 1) & 15 : (r1 - 1) & 15;
}

// Powers of the 512th root of unity 1753 in bit-reversed order.
final Int32List _zetas = () {
  final z = Int32List(_n);
  for (var i = 0; i < _n; i++) {
    var rev = 0;
    for (var b = 0; b < 8; b++) {
      rev |= ((i >> b) & 1) << (7 - b);
    }
    var v = 1;
    var base = 1753;
    for (var e = rev; e > 0; e >>= 1) {
      if (e & 1 == 1) v = v * base % _q;
      base = base * base % _q;
    }
    z[i] = v;
  }
  return z;
}();

void _ntt(Int32List w) {
  var m = 0;
  for (var len = 128; len >= 1; len >>= 1) {
    for (var start = 0; start < _n; start += 2 * len) {
      final zeta = _zetas[++m];
      for (var j = start; j < start + len; j++) {
        final t = zeta * w[j + len] % _q;
        w[j + len] = (w[j] - t) % _q;
        w[j] = (w[j] + t) % _q;
      }
    }
  }
}

void _invNtt(Int32List w) {
  var m = _n;
  for (var len = 1; len < _n; len <<= 1) {
    for (var start = 0; start < _n; start += 2 * len) {
      final zeta = _q - _zetas[--m];
      for (var j = start; j < start + len; j++) {
        final t = w[j];
        w[j] = (t + w[j + len]) % _q;
        w[j + len] = zeta * ((t - w[j + len]) % _q) % _q;
      }
    }
  }
  const f = 8347681; // 256^-1 mod q
  for (var i = 0; i < _n; i++) {
    w[i] = w[i] * f % _q;
  }
}

/// SHAKE128 / SHAKE256.
class _Shake {
  _Shake(int strength) : _rate = strength == 128 ? 168 : 136;

  final int _rate;
  final _state = Int64List(25);
  final _buf = Uint8List(200);
  var _pos = 0;
  var _squeezing = false;

  void absorb(List<int> data) {
    assert(!_squeezing);
    for (final byte in data) {
      _buf[_pos++] = byte;
      if (_pos == _rate) _absorbBlock();
    }
  }

  void _absorbBlock() {
    final view = ByteData.sublistView(_buf);
    for (var i = 0; i < _rate ~/ 8; i++) {
      _state[i] ^= view.getInt64(i * 8, Endian.little);
    }
    _keccakF(_state);
    _buf.fillRange(0, _rate, 0);
    _pos = 0;
  }

  Uint8List squeeze(int length) {
    if (!_squeezing) {
      _buf[_pos] ^= 0x1f;
      _buf[_rate - 1] ^= 0x80;
      _absorbBlock();
      _squeezing = true;
      _fill();
    }
    final out = Uint8List(length);
    for (var i = 0; i < length; i++) {
      if (_pos == _rate) {
        _keccakF(_state);
        _fill();
      }
      out[i] = _buf[_pos++];
    }
    return out;
  }

  void _fill() {
    final view = ByteData.sublistView(_buf);
    for (var i = 0; i < _rate ~/ 8; i++) {
      view.setInt64(i * 8, _state[i], Endian.little);
    }
    _pos = 0;
  }
}

const _roundConstants = <int>[
  0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000, //
  0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
  0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
  0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
  0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
  0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
];

const _rotation = <int>[
  1,
  3,
  6,
  10,
  15,
  21,
  28,
  36,
  45,
  55,
  2,
  14,
  27,
  41,
  56,
  8,
  25,
  43,
  62,
  18,
  39,
  61,
  20,
  44,
];
const _pi = <int>[
  10,
  7,
  11,
  17,
  18,
  3,
  5,
  16,
  8,
  21,
  24,
  4,
  15,
  23,
  19,
  13,
  12,
  2,
  20,
  14,
  22,
  9,
  6,
  1,
];

int _rotl(int x, int n) => (x << n) | (x >>> (64 - n));

void _keccakF(Int64List a) {
  final c = Int64List(5);
  for (var round = 0; round < 24; round++) {
    for (var x = 0; x < 5; x++) {
      c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
    }
    for (var x = 0; x < 5; x++) {
      final d = c[(x + 4) % 5] ^ _rotl(c[(x + 1) % 5], 1);
      for (var y = 0; y < 25; y += 5) {
        a[x + y] ^= d;
      }
    }
    var last = a[1];
    for (var i = 0; i < 24; i++) {
      final j = _pi[i];
      final t = a[j];
      a[j] = _rotl(last, _rotation[i]);
      last = t;
    }
    for (var y = 0; y < 25; y += 5) {
      for (var x = 0; x < 5; x++) {
        c[x] = a[y + x];
      }
      for (var x = 0; x < 5; x++) {
        a[y + x] = c[x] ^ (~c[(x + 1) % 5] & c[(x + 2) % 5]);
      }
    }
    a[0] ^= _roundConstants[round];
  }
}

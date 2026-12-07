import 'dart:convert';
import 'dart:typed_data';

/// Reads the string values of the top-level dictionary of an Apple binary
/// property list, which is the form `Info.plist` takes inside a built app.
/// Values of other types are skipped. Returns null if [data] is not a binary
/// plist whose root is a dictionary.
Map<String, String>? readBinaryPlistStrings(Uint8List data) {
  try {
    return _read(data);
  } on RangeError {
    return null;
  } on FormatException {
    return null;
  }
}

Map<String, String>? _read(Uint8List data) {
  if (data.length < 40 || ascii.decode(data.sublist(0, 6), allowInvalid: true) != 'bplist') {
    return null;
  }
  final view = ByteData.sublistView(data);
  final trailer = data.length - 32;
  final offsetSize = data[trailer + 6];
  final refSize = data[trailer + 7];
  final objectCount = view.getUint64(trailer + 8);
  final root = view.getUint64(trailer + 16);
  final tableOffset = view.getUint64(trailer + 24);
  final sizesOk = offsetSize >= 1 && offsetSize <= 8 && refSize >= 1 && refSize <= 8;
  if (!sizesOk || root >= objectCount) return null;

  int uint(int at, int size) {
    var v = 0;
    for (var i = 0; i < size; i++) {
      v = (v << 8) | data[at + i];
    }
    return v;
  }

  int offsetOf(int index) {
    if (index >= objectCount) throw const FormatException('object reference out of range');
    return uint(tableOffset + index * offsetSize, offsetSize);
  }

  // Returns the element count of the object at [at] and where its body starts.
  (int count, int body) header(int at) {
    final low = data[at] & 0x0f;
    if (low != 0x0f) return (low, at + 1);
    // The count follows as an integer object.
    final size = 1 << (data[at + 1] & 0x0f);
    return (uint(at + 2, size), at + 2 + size);
  }

  String? string(int index) {
    final at = offsetOf(index);
    final kind = data[at] >> 4;
    if (kind != 0x5 && kind != 0x6) return null;
    final (count, body) = header(at);
    if (kind == 0x5) return ascii.decode(Uint8List.sublistView(data, body, body + count));
    return String.fromCharCodes([for (var i = 0; i < count; i++) view.getUint16(body + i * 2)]);
  }

  final at = offsetOf(root);
  if (data[at] >> 4 != 0xd) return null;
  final (count, body) = header(at);
  final out = <String, String>{};
  for (var i = 0; i < count; i++) {
    final key = string(uint(body + i * refSize, refSize));
    final value = string(uint(body + (count + i) * refSize, refSize));
    if (key != null && value != null) out[key] = value;
  }
  return out;
}

import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:patchline/src/backend.dart';
import 'package:patchline/src/bplist.dart';

// The plists are written by Python's plistlib, the way Xcode writes them.
void main() {
  test('reads strings from a binary Info.plist', () {
    final plist = readBinaryPlistStrings(File('test/Info.binary.plist').readAsBytesSync())!;
    expect(plist['CFBundleShortVersionString'], '2.3.1');
    expect(plist['CFBundleVersion'], '417');
    expect(plist['CFBundleName'], 'Démo ทดสอบ', reason: 'a UTF-16 string');
    expect(plist.containsKey('LSRequiresIPhoneOS'), isFalse, reason: 'not a string');
  });

  test('truncated or foreign data is not a plist', () {
    final good = File('test/Info.binary.plist').readAsBytesSync();
    expect(readBinaryPlistStrings(Uint8List.sublistView(good, 0, 50)), isNull);
    expect(readBinaryPlistStrings(Uint8List(64)), isNull);
    expect(readBinaryPlistStrings(File('test/Info.xml.plist').readAsBytesSync()), isNull);
  });

  test('the release version comes from the app bundle, binary or XML', () {
    final bundle = Directory.systemTemp.createTempSync('patchline-bundle-');
    addTearDown(() => bundle.deleteSync(recursive: true));
    for (final form in ['binary', 'xml']) {
      File('test/Info.$form.plist').copySync('${bundle.path}/Info.plist');
      expect(iosReleaseVersion(bundle), '2.3.1+417', reason: form);
    }
  });

  test('the app container is found from the temporary directory', () {
    const box = '/private/var/mobile/Containers/Data/Application/6F1C';
    expect(iosHome(temp: '$box/tmp/', environment: {}), box);
    expect(iosHome(temp: '$box/tmp', environment: {}), box);
    expect(iosHome(temp: '/elsewhere', environment: {'HOME': '/h'}), '/h');
    expect(() => iosHome(temp: '/elsewhere', environment: {}), throwsStateError);
  });
}

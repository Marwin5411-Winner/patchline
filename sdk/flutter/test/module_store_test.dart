import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:patchline/src/module_store.dart';

void main() {
  late Directory root;
  ModuleStore open([String version = '1.0.0+1']) => ModuleStore(root, version);

  // What every Dart bytecode file starts with.
  const header = '3CBD0000';

  File staged(ModuleStore store, String content, {bool module = true}) {
    store.tmpDir.createSync(recursive: true);
    return File('${store.tmpDir.path}/dl-${content.hashCode}.bytecode')
      ..writeAsStringSync(module ? '$header$content' : content);
  }

  setUp(() => root = Directory.systemTemp.createTempSync('patchline-store-'));
  tearDown(() => root.deleteSync(recursive: true));

  test('a fresh install runs the compiled code', () {
    expect(open().resolveBoot(), isNull);
    final info = open().info(0);
    expect(info['current'], 0);
    expect(info['client_id'], hasLength(32));
    expect(open().info(0)['client_id'], info['client_id'], reason: 'the client id is kept');
  });

  test('an installed patch is loaded on the next launch', () {
    final store = open();
    store.install(3, staged(store, 'module three'));
    final boot = open().resolveBoot()!;
    expect(boot.number, 3);
    expect(String.fromCharCodes(boot.bytes), '${header}module three');
  });

  test('a patch launched three times without a good launch is removed for good', () {
    final store = open();
    store.install(1, staged(store, 'broken'));
    for (var launch = 1; launch <= ModuleStore.maxBootAttempts; launch++) {
      final boot = open().resolveBoot();
      expect(boot?.number, 1, reason: 'launch $launch still tries the patch');
      open().noteLaunch(1);
    }
    expect(open().resolveBoot(), isNull);
    final info = open().info(0);
    expect(info['current'], 0);
    expect(info['bad'], [1]);
    expect(info['unreported_failure'], 1);
    expect(() => open().install(1, staged(store, 'broken')), throwsStateError);

    // A later patch is still welcome.
    open().install(2, staged(store, 'fixed'));
    expect(open().resolveBoot()!.number, 2);
  });

  test('a good launch clears the count and is reported once', () {
    final store = open();
    store.install(1, staged(store, 'fine'));
    for (var i = 0; i < 10; i++) {
      expect(open().resolveBoot()?.number, 1);
      open().noteLaunch(1);
      open().markLaunchOk(1);
    }
    expect(open().info(1)['unreported_ok'], 1);
    open().ackLaunchOk();
    open().markLaunchOk(1);
    expect(open().info(1)['unreported_ok'], 0);
  });

  test('a patch that cannot be loaded is dropped at once', () {
    final store = open();
    store.install(4, staged(store, 'garbage'));
    open().reject(4);
    expect(open().resolveBoot(), isNull);
    expect(open().info(0)['bad'], [4]);
  });

  test('a file changed after install is not loaded', () {
    final store = open();
    store.install(1, staged(store, 'original'));
    File('${root.path}/patches/1/module.bytecode')
        .writeAsBytesSync(Uint8List.fromList('tampered'.codeUnits));
    expect(open().resolveBoot(), isNull);
    // Not the patch's fault, so it may be installed again.
    expect(open().info(0)['bad'], isEmpty);
  });

  test('a store update discards the old build\'s patch', () {
    final store = open();
    store.install(2, staged(store, 'for 1.0.0'));
    final id = open().info(0)['client_id'];
    final updated = open('1.1.0+2');
    expect(updated.resolveBoot(), isNull);
    expect(updated.info(0)['current'], 0);
    expect(updated.info(0)['client_id'], id);
    expect(Directory('${root.path}/patches').existsSync(), isFalse);
  });

  test('installing a newer patch removes the older file', () {
    final store = open();
    store.install(1, staged(store, 'one'));
    store.install(2, staged(store, 'two'));
    expect(
      Directory('${root.path}/patches')
          .listSync()
          .map((e) => e.uri.pathSegments.lastWhere((s) => s.isNotEmpty)),
      ['2'],
    );
    open().uninstall();
    expect(open().resolveBoot(), isNull);
  });

  test('a file that is not bytecode is never handed to the interpreter', () {
    final store = open();
    store.install(2, staged(store, 'not a module at all', module: false));
    expect(open().resolveBoot(), isNull);
    final info = open().info(0);
    expect(info['current'], 0);
    expect(info['bad'], [2]);
    expect(info['unreported_failure'], 2);
    expect(ModuleStore.isModule('3CBD'.codeUnits), isFalse, reason: 'too short');
  });
}

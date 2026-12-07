import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:ui' as ui;

import 'package:flutter/services.dart';

import 'bplist.dart';
import 'mldsa65.dart' as mldsa;
import 'module_store.dart';

/// Loads a bytecode module and runs its entry point: `loadModuleFromBytes`
/// from `package:dynamic_modules`.
typedef BytecodeLoader = Future<Object?> Function(Uint8List bytes);

/// Where patches are kept and how they are loaded. One implementation per
/// kind of patch.
abstract class PatchBackend {
  /// Extension for a downloaded artifact.
  String get fileSuffix;

  /// Identity and state of this install: `release_version`, `client_id`,
  /// `arch`, `current`, `running`, `bad`, `unreported_ok`,
  /// `unreported_failure`, `tmp_dir`.
  Future<Map<String, Object?>> info();
  Future<void> markLaunchOk();
  Future<void> ackLaunchOk();
  Future<void> ackFailure();
  Future<void> uninstall();
  Future<void> install(int number, File staged);

  /// Why a verified download still cannot be installed, or null if it can.
  String? unusable(File staged);

  Future<bool> verifyMldsa65({
    required Uint8List publicKey,
    required Uint8List message,
    required Uint8List signature,
  });
}

/// Patches that replace the compiled Dart library. The Android half of the
/// plugin stores them and loads them before the engine starts.
class NativeBackend implements PatchBackend {
  static const _channel = MethodChannel('patchline');

  @override
  String get fileSuffix => '.so';

  @override
  String? unusable(File staged) => null;

  @override
  Future<Map<String, Object?>> info() async =>
      (await _channel.invokeMapMethod<String, Object?>('getInfo'))!;
  @override
  Future<void> markLaunchOk() => _channel.invokeMethod<void>('markLaunchOk');
  @override
  Future<void> ackLaunchOk() => _channel.invokeMethod<void>('ackLaunchOk');
  @override
  Future<void> ackFailure() => _channel.invokeMethod<void>('ackFailure');
  @override
  Future<void> uninstall() => _channel.invokeMethod<void>('uninstall');
  @override
  Future<void> install(int number, File staged) =>
      _channel.invokeMethod<void>('install', {'number': number, 'path': staged.path});

  @override
  Future<bool> verifyMldsa65({
    required Uint8List publicKey,
    required Uint8List message,
    required Uint8List signature,
  }) async {
    final ok = await _channel.invokeMethod<bool>('verifyMldsa65', {
      'public_key': publicKey,
      'message': message,
      'signature': signature,
    });
    return ok == true;
  }
}

/// A patch chosen for this launch.
class PendingModule {
  PendingModule(this.number, this.bytes);
  final int number;
  final Uint8List bytes;
}

/// Bytecode patches. Storage, launch counting and signature checks are all in
/// Dart, so iOS needs no native code.
class BytecodeBackend implements PatchBackend {
  /// The architecture name bytecode artifacts are published under. Bytecode
  /// is tied to the app build, not to the CPU.
  static const arch = 'bytecode';

  // One store and one running patch for the process, shared with the
  // Patchline object the patched copy of the app creates.
  static Future<ModuleStore>? _store;
  static int _running = 0;

  static Future<ModuleStore> _open() => _store ??= _locate();

  static Future<ModuleStore> _locate() async {
    if (Platform.isIOS) {
      return ModuleStore(
        Directory('${iosHome()}/Library/Application Support/patchline'),
        iosReleaseVersion(File(Platform.resolvedExecutable).parent),
      );
    }
    // Android: the native half knows the app's directory and version. This
    // runs before the app has set up its bindings, so the message is sent
    // without them.
    final reply = Completer<ByteData?>();
    const codec = StandardMethodCodec();
    ui.PlatformDispatcher.instance.sendPlatformMessage(
      'patchline',
      codec.encodeMethodCall(const MethodCall('getInfo')),
      reply.complete,
    );
    final data = await reply.future.timeout(const Duration(seconds: 5));
    if (data == null) throw StateError('the patchline plugin is not registered');
    final native = (codec.decodeEnvelope(data) as Map).cast<String, Object?>();
    final nativeRoot = Directory(native['tmp_dir']! as String).parent;
    return ModuleStore(
      Directory('${nativeRoot.path}/bytecode'),
      native['release_version']! as String,
    );
  }

  /// The patch to load at this launch, already counted as an attempt, or null
  /// to run the compiled code.
  Future<PendingModule?> resolveBoot() async {
    final store = await _open();
    final boot = store.resolveBoot();
    if (boot == null) return null;
    store.noteLaunch(boot.number);
    _running = boot.number;
    return PendingModule(boot.number, boot.bytes);
  }

  /// The patch could not be loaded: drop it for good.
  Future<void> reject(int number) async {
    _running = 0;
    (await _open()).reject(number);
  }

  @override
  String get fileSuffix => '.bytecode';

  @override
  Future<Map<String, Object?>> info() async => {...(await _open()).info(_running), 'arch': arch};
  @override
  Future<void> markLaunchOk() async => (await _open()).markLaunchOk(_running);
  @override
  Future<void> ackLaunchOk() async => (await _open()).ackLaunchOk();
  @override
  Future<void> ackFailure() async => (await _open()).ackFailure();
  @override
  Future<void> uninstall() async => (await _open()).uninstall();
  @override
  Future<void> install(int number, File staged) async => (await _open()).install(number, staged);

  @override
  String? unusable(File staged) {
    final file = staged.openSync();
    try {
      return ModuleStore.isModule(file.readSync(8)) ? null : 'not a Dart bytecode file';
    } finally {
      file.closeSync();
    }
  }

  @override
  Future<bool> verifyMldsa65({
    required Uint8List publicKey,
    required Uint8List message,
    required Uint8List signature,
  }) async => mldsa.verifyMldsa65(publicKey: publicKey, message: message, signature: signature);
}

/// The app's data container on iOS. Dart has no environment variables on
/// iOS (seen on an iPhone: `HOME` is not there), so this is worked out from
/// the temporary directory, which iOS places at `<container>/tmp`.
String iosHome({String? temp, Map<String, String>? environment}) {
  var tmp = temp ?? Directory.systemTemp.path;
  while (tmp.length > 1 && tmp.endsWith('/')) {
    tmp = tmp.substring(0, tmp.length - 1);
  }
  final cut = tmp.lastIndexOf('/');
  if (cut > 0 && tmp.substring(cut + 1) == 'tmp') return tmp.substring(0, cut);
  final home = (environment ?? Platform.environment)['HOME'];
  if (home != null && home.isNotEmpty) return home;
  throw StateError('cannot find the app container (temporary directory: $tmp)');
}

/// The version of the app in [bundle] as `name+build`, read from its
/// `Info.plist`. Falls back to the version Flutter was told to build, which
/// can differ if Xcode set the version itself.
String iosReleaseVersion(Directory bundle) {
  try {
    final data = File('${bundle.path}/Info.plist').readAsBytesSync();
    var name = '', build = '';
    final binary = readBinaryPlistStrings(data);
    if (binary != null) {
      name = binary['CFBundleShortVersionString'] ?? '';
      build = binary['CFBundleVersion'] ?? '';
    } else {
      final text = utf8.decode(data, allowMalformed: true);
      String value(String key) =>
          RegExp('<key>$key</key>\\s*<string>([^<]*)</string>').firstMatch(text)?.group(1) ?? '';
      name = value('CFBundleShortVersionString');
      build = value('CFBundleVersion');
    }
    if (name.isNotEmpty && build.isNotEmpty) return '$name+$build';
  } on FileSystemException {
    // Fall through to the build-time values.
  }
  return '${const String.fromEnvironment('FLUTTER_BUILD_NAME')}+${const String.fromEnvironment('FLUTTER_BUILD_NUMBER')}';
}

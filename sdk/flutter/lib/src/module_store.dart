import 'dart:convert';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

/// On-device state for bytecode patches, kept in Dart so it is the same on
/// every platform. Everything lives under [root]:
///
///     state.json
///     patches/<number>/module.bytecode
///     tmp/                               downloads in progress
///
/// This mirrors the Android `PatchStore`, which does the same job for
/// patches that replace `libapp.so`.
class ModuleStore {
  ModuleStore(this.root, this.releaseVersion);

  final Directory root;

  /// The store build's version, `name+build`. A patch belongs to exactly one
  /// build, so a different version here discards everything installed.
  final String releaseVersion;

  /// A patch opened this many times without the app reporting a good launch
  /// is treated as broken.
  static const maxBootAttempts = 3;

  File get _stateFile => File('${root.path}/state.json');
  Directory get _patchesDir => Directory('${root.path}/patches');
  Directory get tmpDir => Directory('${root.path}/tmp');
  File _moduleFile(int number) => File('${_patchesDir.path}/$number/module.bytecode');

  _State _load() {
    _State state;
    try {
      state = _State.fromJson(jsonDecode(_stateFile.readAsStringSync()) as Map<String, Object?>);
    } catch (_) {
      return _State(releaseVersion, _newClientId());
    }
    if (state.releaseVersion != releaseVersion) {
      _deleteDir(_patchesDir);
      return _State(releaseVersion, state.clientId);
    }
    return state;
  }

  void _save(_State state) {
    root.createSync(recursive: true);
    final tmp = File('${root.path}/state.json.tmp')
      ..writeAsStringSync(jsonEncode(state.toJson()), flush: true);
    tmp.renameSync(_stateFile.path);
  }

  static void _deleteDir(Directory dir) {
    if (dir.existsSync()) dir.deleteSync(recursive: true);
  }

  static String _newClientId() {
    final r = Random.secure();
    return List.generate(16, (_) => r.nextInt(256).toRadixString(16).padLeft(2, '0')).join();
  }

  /// Decides what this launch runs: the patch to load, or null for the code
  /// compiled into the app. Does not count the launch; [noteLaunch] does.
  ///
  /// A patch that reached [maxBootAttempts], or whose file is missing or does
  /// not match its recorded digest, is removed here.
  ModuleBoot? resolveBoot() {
    final state = _load();
    if (state.current == 0) return null;
    if (state.bootAttempts >= maxBootAttempts) {
      _drop(state, broken: true);
      return null;
    }
    final file = _moduleFile(state.current);
    Uint8List bytes;
    try {
      bytes = file.readAsBytesSync();
    } on FileSystemException {
      _drop(state, broken: false);
      return null;
    }
    if (sha256.convert(bytes).toString() != state.sha256) {
      _drop(state, broken: false);
      return null;
    }
    if (!isModule(bytes)) {
      _drop(state, broken: true);
      return null;
    }
    return ModuleBoot(state.current, bytes);
  }

  /// Whether [header], the first bytes of a file, starts a Dart bytecode
  /// file. The VM stops the whole process when it is given anything else,
  /// so such a file must never reach it.
  static bool isModule(List<int> header) =>
      header.length >= 8 &&
      header[0] == 0x33 &&
      header[1] == 0x43 &&
      header[2] == 0x42 &&
      header[3] == 0x44;

  void _drop(_State state, {required bool broken}) {
    if (broken) {
      state.bad.add(state.current);
      state.unreportedFailure = state.current;
    }
    state.current = 0;
    state.sha256 = '';
    state.bootAttempts = 0;
    _save(state);
    _deleteDir(_patchesDir);
  }

  /// Counts one launch with patch [number] loaded. [markLaunchOk] clears it.
  void noteLaunch(int number) {
    final state = _load();
    if (number == 0 || state.current != number) return;
    state.bootAttempts++;
    _save(state);
  }

  /// Marks patch [number] as broken at once: it could not be loaded at all,
  /// so trying again would not help. It is never installed here again.
  void reject(int number) {
    final state = _load();
    if (number == 0 || state.current != number) return;
    _drop(state, broken: true);
  }

  void markLaunchOk(int running) {
    final state = _load();
    var changed = false;
    if (state.bootAttempts != 0) {
      state.bootAttempts = 0;
      changed = true;
    }
    // The first good launch of each patch is reported to the server once.
    if (running != 0 && running == state.current && state.okSeen != running) {
      state.okSeen = running;
      state.unreportedOk = running;
      changed = true;
    }
    if (changed) _save(state);
  }

  void ackLaunchOk() {
    final state = _load();
    if (state.unreportedOk == 0) return;
    state.unreportedOk = 0;
    _save(state);
  }

  void ackFailure() {
    final state = _load();
    if (state.unreportedFailure == 0) return;
    state.unreportedFailure = 0;
    _save(state);
  }

  /// Makes [staged] the patch to load on the next launch. The caller has
  /// already checked its digest and signatures.
  void install(int number, File staged) {
    final state = _load();
    if (number <= 0) throw ArgumentError('patch number must be positive');
    if (state.bad.contains(number)) throw StateError('patch $number failed on this device before');
    final digest = sha256.convert(staged.readAsBytesSync()).toString();
    final target = _moduleFile(number);
    _deleteDir(target.parent);
    target.parent.createSync(recursive: true);
    staged.renameSync(target.path);
    // Switch to the new patch before removing the old one, so a crash here
    // never leaves the state pointing at a deleted file.
    state.current = number;
    state.sha256 = digest;
    state.bootAttempts = 0;
    _save(state);
    for (final entry in _patchesDir.listSync()) {
      if (entry.uri.pathSegments.lastWhere((s) => s.isNotEmpty) != '$number') {
        entry.deleteSync(recursive: true);
      }
    }
  }

  /// Returns to the compiled code on the next launch.
  void uninstall() {
    final state = _load();
    state.current = 0;
    state.sha256 = '';
    state.bootAttempts = 0;
    _save(state);
    _deleteDir(_patchesDir);
  }

  /// The same map the Android plugin's `getInfo` returns.
  Map<String, Object?> info(int running) {
    final state = _load();
    _save(state); // persists a newly generated client id
    tmpDir.createSync(recursive: true);
    return {
      'release_version': state.releaseVersion,
      'client_id': state.clientId,
      'current': state.current,
      'running': running,
      'unreported_ok': state.unreportedOk,
      'bad': state.bad.toList()..sort(),
      'unreported_failure': state.unreportedFailure,
      'tmp_dir': tmpDir.path,
    };
  }
}

class ModuleBoot {
  ModuleBoot(this.number, this.bytes);
  final int number;
  final Uint8List bytes;
}

class _State {
  _State(this.releaseVersion, this.clientId);

  factory _State.fromJson(Map<String, Object?> json) {
    return _State(json['release_version']! as String, json['client_id']! as String)
      ..current = (json['current'] as int?) ?? 0
      ..sha256 = (json['sha256'] as String?) ?? ''
      ..bootAttempts = (json['boot_attempts'] as int?) ?? 0
      ..bad.addAll(((json['bad'] as List?) ?? const []).cast<int>())
      ..unreportedFailure = (json['unreported_failure'] as int?) ?? 0
      ..okSeen = (json['ok_seen'] as int?) ?? 0
      ..unreportedOk = (json['unreported_ok'] as int?) ?? 0;
  }

  final String releaseVersion;
  final String clientId;
  int current = 0;
  String sha256 = '';
  int bootAttempts = 0;
  final Set<int> bad = {};
  int unreportedFailure = 0;
  int okSeen = 0;
  int unreportedOk = 0;

  Map<String, Object?> toJson() => {
    'release_version': releaseVersion,
    'client_id': clientId,
    'current': current,
    'sha256': sha256,
    'boot_attempts': bootAttempts,
    'bad': bad.toList()..sort(),
    'unreported_failure': unreportedFailure,
    'ok_seen': okSeen,
    'unreported_ok': unreportedOk,
  };
}

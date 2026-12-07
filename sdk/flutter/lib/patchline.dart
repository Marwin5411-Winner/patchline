/// Device side of patchline: checks for a patch, downloads and verifies it,
/// and arranges for it to load on the next launch.
///
/// There are two kinds of patch. On Android a patch normally replaces the
/// compiled Dart library, and the native half of this plugin loads it. Where
/// an app may not load new machine code (iOS), a patch is Dart bytecode run by
/// the interpreter of a Flutter engine built with dynamic modules; that kind
/// is handled entirely in Dart. See [Patchline.bytecodeLoader].
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart';
import 'package:flutter/foundation.dart';
import 'package:http/http.dart' as http;

import 'src/backend.dart';
import 'src/protocol.dart';

export 'src/backend.dart' show BytecodeLoader;
export 'src/protocol.dart' show HybridPublicKey, HybridSignatures, signingPayload, verifyEd25519;

enum UpdateStatus {
  /// Nothing newer is available for this device.
  upToDate,

  /// A patch was downloaded and verified; it loads on the next launch.
  installed,

  /// The running patch was withdrawn; the store build loads on the next launch.
  rolledBack,

  /// Patching does not apply here: a debug build, a platform other than
  /// Android and iOS, or iOS without a [Patchline.bytecodeLoader].
  unsupported,
}

/// Thrown when a downloaded patch fails verification. The patch is discarded.
class PatchRejected implements Exception {
  PatchRejected(this.reason);
  final String reason;
  @override
  String toString() => 'PatchRejected: $reason';
}

class Patchline {
  /// [publicKey] is the contents of `patchline_public.key` from
  /// `patchline keygen`. Compile it into the app; never fetch it from the
  /// server. Throws [FormatException] if it is not a well-formed key.
  Patchline({
    required String serverUrl,
    required this.appId,
    required String publicKey,
    this.bytecodeLoader,
    http.Client? httpClient,
  }) : _server = serverUrl.replaceAll(RegExp(r'/+$'), ''),
       _publicKey = HybridPublicKey.parse(publicKey),
       _http = httpClient ?? http.Client();

  final String appId;
  final HybridPublicKey _publicKey;
  final String _server;
  final http.Client _http;

  /// Turns on bytecode patches. Pass `loadModuleFromBytes` from
  /// `package:dynamic_modules`; the app must be built with a Flutter engine
  /// that includes the Dart bytecode interpreter, and must start through
  /// [boot]. Required on iOS. On Android leave it null unless the app is
  /// built that way too.
  final BytecodeLoader? bytecodeLoader;

  static const _requestTimeout = Duration(seconds: 30);

  bool get _bytecode => bytecodeLoader != null;
  String get _platform => Platform.isIOS ? 'ios' : 'android';
  bool get _supported =>
      kReleaseMode && !kIsWeb && (Platform.isAndroid || (Platform.isIOS && _bytecode));

  late final PatchBackend _backend = _bytecode ? BytecodeBackend() : NativeBackend();

  // Shared by every Patchline object, including the one the patched copy of
  // the app creates: this package is part of the compiled app, never of a
  // patch.
  static bool _booted = false;
  static bool _patchStarted = false;

  /// Starts the app. Use it as the whole of `main`:
  ///
  /// ```dart
  /// void main() => patchline.boot(() => runApp(const MyApp()));
  /// ```
  ///
  /// With bytecode patches, an installed patch holds a new copy of the app's
  /// own code. [boot] loads it and that copy's `main` runs instead of
  /// [appMain]; anything that goes wrong before the copy starts falls back to
  /// [appMain]. Without bytecode patches this just calls [appMain].
  Future<void> boot(FutureOr<void> Function() appMain) async {
    if (_booted) {
      // The patched copy's main() got here: run its code, not load again.
      _patchStarted = true;
      return await appMain();
    }
    _booted = true;
    final backend = _backend;
    if (!_supported || backend is! BytecodeBackend) return await appMain();

    PendingModule? pending;
    try {
      pending = await backend.resolveBoot();
    } catch (_) {
      // Trouble with storage must never stop the app from starting.
    }
    if (pending == null) return await appMain();
    try {
      await bytecodeLoader!(pending.bytes);
      return;
    } catch (_) {
      // If the copy had started, the error is the app's own and is not ours
      // to swallow. Otherwise the patch could not be loaded at all.
      if (_patchStarted) rethrow;
      await backend.reject(pending.number);
    }
    return await appMain();
  }

  /// Tell the SDK the app started and is usable. Call once the first screen
  /// is up. A patch that is launched twice without this call is treated as
  /// crashing and removed.
  Future<void> markLaunchOk() async {
    if (!_supported) return;
    await _backend.markLaunchOk();
    // The first good launch of each patch is reported once, best effort.
    final info = await _backend.info();
    final unreported = info['unreported_ok']! as int;
    if (unreported != 0 &&
        await _report(info['release_version']! as String, unreported, 'launch_ok')) {
      await _backend.ackLaunchOk();
    }
  }

  /// The patch whose code is running now, or 0 for the store build. A patch
  /// installed during this run only counts after the app restarts.
  Future<int> runningPatchNumber() async {
    if (!_supported) return 0;
    return (await _backend.info())['running']! as int;
  }

  /// Asks the server for a patch and installs it if one is offered. Throws
  /// [PatchRejected] if the download fails verification, and the usual
  /// network exceptions if the server cannot be reached.
  ///
  /// Calls that overlap share one check.
  Future<UpdateStatus> checkAndInstall() {
    if (!_supported) return Future.value(UpdateStatus.unsupported);
    return _inFlight ??= _checkAndInstall().whenComplete(() => _inFlight = null);
  }

  Future<UpdateStatus>? _inFlight;

  Future<UpdateStatus> _checkAndInstall() async {
    final info = await _backend.info();
    final releaseVersion = info['release_version']! as String;
    final arch = info['arch']! as String;
    final current = info['current']! as int;
    final bad = (info['bad']! as List).cast<int>();

    final failed = info['unreported_failure']! as int;
    if (failed != 0 && await _report(releaseVersion, failed, 'launch_fail')) {
      await _backend.ackFailure();
    }

    final response = await _http
        .post(
          Uri.parse('$_server/v1/patches/check'),
          headers: {'Content-Type': 'application/json'},
          body: jsonEncode({
            'app_id': appId,
            'release_version': releaseVersion,
            'platform': _platform,
            'arch': arch,
            'patch_number': current,
            'client_id': info['client_id'],
          }),
        )
        .timeout(_requestTimeout);
    if (response.statusCode != 200) {
      throw HttpException('patch check failed: HTTP ${response.statusCode}');
    }
    final body = jsonDecode(response.body) as Map<String, Object?>;
    final rolledBack = ((body['rolled_back_patch_numbers'] as List?) ?? const []).cast<int>();
    final withdrawn = current != 0 && rolledBack.contains(current);
    if (withdrawn) {
      await _backend.uninstall();
      await _report(releaseVersion, current, 'rollback');
    }

    final patch = body['patch'] as Map<String, Object?>?;
    if (body['patch_available'] != true || patch == null) {
      return withdrawn ? UpdateStatus.rolledBack : UpdateStatus.upToDate;
    }
    final number = patch['number']! as int;
    // Only move forward, unless the patch we were on was withdrawn.
    if (bad.contains(number) || (!withdrawn && number <= current)) {
      return withdrawn ? UpdateStatus.rolledBack : UpdateStatus.upToDate;
    }

    final staged = await _download(
      url: patch['download_url']! as String,
      sha256Hex: patch['sha256']! as String,
      size: patch['size']! as int,
      file:
          '${info['tmp_dir']}/download-${DateTime.now().microsecondsSinceEpoch}${_backend.fileSuffix}',
    );
    try {
      final signatures = HybridSignatures.tryParse(patch['signatures']);
      if (signatures == null) throw PatchRejected('missing or malformed signatures');
      // The payload is built from this device's own identity, not from what
      // the server claims, so a patch signed for another app, release or
      // architecture cannot pass.
      final payload = signingPayload(
        appId: appId,
        releaseVersion: releaseVersion,
        platform: _platform,
        arch: arch,
        number: number,
        sha256Hex: patch['sha256']! as String,
        size: patch['size']! as int,
      );
      // Both halves must verify.
      final edOk = await verifyEd25519(
        publicKey: _publicKey.ed25519,
        payload: payload,
        signature: signatures.ed25519,
      );
      if (!edOk) throw PatchRejected('Ed25519 signature does not verify');
      final mlOk = await _backend.verifyMldsa65(
        publicKey: _publicKey.mldsa65,
        message: payload,
        signature: signatures.mldsa65,
      );
      if (!mlOk) throw PatchRejected('ML-DSA-65 signature does not verify');
      final unusable = _backend.unusable(staged);
      if (unusable != null) throw PatchRejected(unusable);
      await _backend.install(number, staged);
    } finally {
      if (staged.existsSync()) staged.deleteSync();
    }
    await _report(releaseVersion, number, 'install');
    return UpdateStatus.installed;
  }

  /// Streams the artifact to a temporary file, refusing anything whose size
  /// or digest differs from what was advertised.
  Future<File> _download({
    required String url,
    required String sha256Hex,
    required int size,
    required String file,
  }) async {
    final response = await _http.send(http.Request('GET', Uri.parse(url))).timeout(_requestTimeout);
    if (response.statusCode != 200) {
      throw HttpException('patch download failed: HTTP ${response.statusCode}');
    }
    final out = File(file);
    final sink = out.openWrite();
    final digestSink = _DigestSink();
    final hasher = sha256.startChunkedConversion(digestSink);
    var received = 0;
    var failed = true;
    try {
      // A download that stalls is abandoned rather than left hanging.
      await for (final chunk in response.stream.timeout(_requestTimeout)) {
        received += chunk.length;
        if (received > size) throw PatchRejected('download is larger than advertised');
        hasher.add(chunk);
        sink.add(chunk);
      }
      hasher.close();
      if (received != size) throw PatchRejected('download is smaller than advertised');
      if (digestSink.value.toString() != sha256Hex) throw PatchRejected('digest mismatch');
      failed = false;
    } finally {
      await sink.close();
      if (failed && out.existsSync()) out.deleteSync();
    }
    return out;
  }

  /// Telemetry is best effort: a failed report never affects patching.
  /// Returns whether the server took it.
  Future<bool> _report(String releaseVersion, int number, String type) async {
    try {
      final response = await _http
          .post(
            Uri.parse('$_server/v1/events'),
            headers: {'Content-Type': 'application/json'},
            body: jsonEncode({
              'app_id': appId,
              'release_version': releaseVersion,
              'platform': _platform,
              'patch_number': number,
              'type': type,
            }),
          )
          .timeout(_requestTimeout);
      // 4xx means the server will never want this report; stop retrying it.
      return response.statusCode < 500;
    } catch (_) {
      return false;
    }
  }
}

class _DigestSink implements Sink<Digest> {
  late Digest value;
  @override
  void add(Digest data) => value = data;
  @override
  void close() {}
}

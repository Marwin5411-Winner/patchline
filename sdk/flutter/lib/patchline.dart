/// Device side of patchline: checks for a patch, downloads and verifies it,
/// and hands it to the native side to load on the next launch.
library;

import 'dart:convert';
import 'dart:io';

import 'package:crypto/crypto.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:http/http.dart' as http;

import 'src/protocol.dart';

export 'src/protocol.dart' show HybridPublicKey, HybridSignatures, signingPayload, verifyEd25519;

enum UpdateStatus {
  /// Nothing newer is available for this device.
  upToDate,

  /// A patch was downloaded and verified; it loads on the next launch.
  installed,

  /// The running patch was withdrawn; the store build loads on the next launch.
  rolledBack,

  /// Patching does not apply here (debug build, or not Android).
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
    http.Client? httpClient,
  })  : _server = serverUrl.replaceAll(RegExp(r'/+$'), ''),
        _publicKey = HybridPublicKey.parse(publicKey),
        _http = httpClient ?? http.Client();

  final String appId;
  final HybridPublicKey _publicKey;
  final String _server;
  final http.Client _http;

  static const _channel = MethodChannel('patchline');
  static const _platform = 'android';

  bool get _supported => kReleaseMode && !kIsWeb && Platform.isAndroid;

  /// Tell the SDK the app started and is usable. Call once the first screen
  /// is up. A patch that is launched twice without this call is treated as
  /// crashing and removed.
  Future<void> markLaunchOk() async {
    if (!_supported) return;
    await _channel.invokeMethod<void>('markLaunchOk');
  }

  /// Asks the server for a patch and installs it if one is offered. Throws
  /// [PatchRejected] if the download fails verification, and the usual
  /// network exceptions if the server cannot be reached.
  Future<UpdateStatus> checkAndInstall() async {
    if (!_supported) return UpdateStatus.unsupported;
    final info = (await _channel.invokeMapMethod<String, Object?>('getInfo'))!;
    final releaseVersion = info['release_version']! as String;
    final arch = info['arch']! as String;
    final current = info['current']! as int;
    final bad = (info['bad']! as List).cast<int>();

    final failed = info['unreported_failure']! as int;
    if (failed != 0) {
      await _report(releaseVersion, failed, 'launch_fail');
      await _channel.invokeMethod<void>('ackFailure');
    }

    final response = await _http.post(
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
    );
    if (response.statusCode != 200) {
      throw HttpException('patch check failed: HTTP ${response.statusCode}');
    }
    final body = jsonDecode(response.body) as Map<String, Object?>;
    final rolledBack = ((body['rolled_back_patch_numbers'] as List?) ?? const []).cast<int>();
    final withdrawn = current != 0 && rolledBack.contains(current);
    if (withdrawn) {
      await _channel.invokeMethod<void>('uninstall');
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
      tmpDir: info['tmp_dir']! as String,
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
      // Both halves must verify: Ed25519 here, ML-DSA-65 natively.
      final edOk = await verifyEd25519(
          publicKey: _publicKey.ed25519, payload: payload, signature: signatures.ed25519);
      if (!edOk) throw PatchRejected('Ed25519 signature does not verify');
      final mlOk = await _channel.invokeMethod<bool>('verifyMldsa65', {
        'public_key': _publicKey.mldsa65,
        'message': payload,
        'signature': signatures.mldsa65,
      });
      if (mlOk != true) throw PatchRejected('ML-DSA-65 signature does not verify');
      await _channel.invokeMethod<void>('install', {'number': number, 'path': staged.path});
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
    required String tmpDir,
  }) async {
    final response = await _http.send(http.Request('GET', Uri.parse(url)));
    if (response.statusCode != 200) {
      throw HttpException('patch download failed: HTTP ${response.statusCode}');
    }
    final file = File('$tmpDir/download-${DateTime.now().microsecondsSinceEpoch}.so');
    final sink = file.openWrite();
    final digestSink = _DigestSink();
    final hasher = sha256.startChunkedConversion(digestSink);
    var received = 0;
    var failed = true;
    try {
      await for (final chunk in response.stream) {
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
      if (failed && file.existsSync()) file.deleteSync();
    }
    return file;
  }

  /// Telemetry is best effort: a failed report never affects patching.
  Future<void> _report(String releaseVersion, int number, String type) async {
    try {
      await _http.post(
        Uri.parse('$_server/v1/events'),
        headers: {'Content-Type': 'application/json'},
        body: jsonEncode({
          'app_id': appId,
          'release_version': releaseVersion,
          'platform': _platform,
          'patch_number': number,
          'type': type,
        }),
      );
    } catch (_) {}
  }
}

class _DigestSink implements Sink<Digest> {
  late Digest value;
  @override
  void add(Digest data) => value = data;
  @override
  void close() {}
}

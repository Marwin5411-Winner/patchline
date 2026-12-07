// Example app for the patchline SDK, and the app the device test drives
// (cmd/patchline-devicetest). Everything it needs comes from --dart-define,
// so two builds differ only in their Dart code:
//
//   PL_SERVER      patch server address
//   PL_APP_ID      app id from `patchline app create`
//   PL_PUBLIC_KEY  contents of patchline_public.key
//   PL_LABEL       text shown on screen; change it to make a patch
//   PL_BROKEN      "true" builds a patch that never reports a good launch
//   PL_BYTECODE    "true" for a build that takes bytecode patches (iOS, or
//                  Android with the interpreter engine); see docs/ios.md
import 'dart:convert';

import 'package:dynamic_modules/dynamic_modules.dart';
import 'package:flutter/material.dart';
import 'package:patchline/patchline.dart';

const server = String.fromEnvironment('PL_SERVER');
const appId = String.fromEnvironment('PL_APP_ID');
const publicKey = String.fromEnvironment('PL_PUBLIC_KEY');
const label = String.fromEnvironment('PL_LABEL', defaultValue: 'store build');
const broken = bool.fromEnvironment('PL_BROKEN');
const bytecode = bool.fromEnvironment('PL_BYTECODE');

final patchline = Patchline(
  serverUrl: server,
  appId: appId,
  publicKey: publicKey,
  bytecodeLoader: bytecode ? loadModuleFromBytes : null,
);

// boot() runs an installed bytecode patch in place of the code below. With
// ordinary Android patches it only calls the function.
void main() => patchline.boot(() => runApp(const MaterialApp(home: Home())));

class Home extends StatefulWidget {
  const Home({super.key});
  @override
  State<Home> createState() => _HomeState();
}

class _HomeState extends State<Home> {
  String status = 'checking…';
  int running = 0;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) => _update());
  }

  Future<void> _update() async {
    String result;
    String? error;
    try {
      running = await patchline.runningPatchNumber();
      if (broken) {
        result = 'broken';
      } else {
        // The first screen is up: this launch is good.
        await patchline.markLaunchOk();
        result = (await patchline.checkAndInstall()).name;
      }
    } on PatchRejected catch (e) {
      result = 'rejected';
      error = e.reason;
    } catch (e) {
      result = 'error';
      error = '$e';
    }
    // One line the device test reads from logcat.
    // ignore: avoid_print
    print(
      'PLTEST ${jsonEncode({'label': label, 'running': running, 'status': result, 'error': error})}',
    );
    if (mounted) setState(() => status = error == null ? result : '$result: $error');
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      body: Center(
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              Text(label, style: const TextStyle(fontSize: 30, fontWeight: FontWeight.bold)),
              const SizedBox(height: 12),
              Text(
                running == 0 ? 'store build' : 'patch $running',
                style: const TextStyle(fontSize: 20),
              ),
              const SizedBox(height: 24),
              Text(status, style: const TextStyle(fontSize: 18), textAlign: TextAlign.center),
            ],
          ),
        ),
      ),
    );
  }
}

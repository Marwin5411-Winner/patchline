# iOS

**State: patches run on an iPhone.** On an iPhone 15 Pro Max (iOS 27.2.1) the example app installed a patch, ran it on the next launch, went back to the compiled code after a rollback, and then took a second patch. The fuller test (forged and damaged patches, store updates) has only run on Android, on the same engine and Dart code. Nothing has been through App Store review.

## Why iOS is different

On Android a patch is a new `libapp.so`, which the stock Flutter engine loads. iOS does not let an app load machine code Apple did not sign. A patch has to arrive as data and be run by an interpreter inside the app.

The Dart VM has one. Google calls the feature "dynamic modules": code compiled to Dart bytecode, loaded into an app whose own code is compiled ahead of time. Google builds Flutter engines that include the interpreter and publishes them next to the ordinary ones, with `-ddm` in the name, for Android, iOS and desktop. So no engine has to be built by us.

Two limits come with it:

- **Master channel only.** The `-ddm` engines are published for commits on Flutter's master channel. There are none for stable releases (checked for 3.47.9). An app that wants iOS patches must be built with a master-channel Flutter, pinned to one commit.
- **Experimental.** Google does not document this for app developers and can change or remove it.

## How a patch replaces code

A dynamic module can add code to an app. It cannot replace a function that is already compiled in. Patchline gets "change any line" this way:

1. The app is built so that everything outside the app's own package (Flutter, plugins, the Dart core libraries) can be called from a module. This is the *host* build.
2. A patch is a new copy of the app's whole `lib/`, compiled to bytecode under the package name `<app>_patch`.
3. At start-up `Patchline.boot()` loads the patch and runs its `main()`. The app's compiled `main()` is not run.

So with a patch installed, all of the app's own Dart code is interpreted, and everything it calls in Flutter and in packages is still compiled code. A patch may change anything under `lib/`. It cannot change package versions, native code, or assets; those need a store release, as on Android.

Google's own notes on dynamic modules say that replacing a whole app like this is not what the feature was designed for. It is the only way to patch arbitrary code with it.

## What it costs

Measured on an Android x86_64 emulator, release mode, Flutter master `9655a9692e` (3.51.0-1.0.pre-606). iOS numbers will differ.

| | Ordinary build | Host build |
|---|---|---|
| Engine (`libflutter.so`, stripped) | 12.26 MB | 12.44 MB |
| Compiled Dart code, example app | 3.6 MB | 38.7 MB |

The compiled code is about ten times larger because nothing a patch might call can be removed as unused. This is the main cost, and every user pays it in download size whether or not a patch is ever sent.

| | |
|---|---|
| Patch for the example app | 7 to 10 KB |
| Loading a patch at start-up | about 50 ms |
| CPU-bound Dart code (`fib(27)`) | 1 ms compiled, 45 ms interpreted |

Interpreted code is much slower where the app's own Dart code does heavy computing. Layout, painting, JSON decoding, HTTP and everything else inside Flutter and packages still runs compiled. Without a patch installed the app runs fully compiled.

## What is tested

`go run ./cmd/patchline-devicetest -bytecode` runs the full life cycle on an Android device with the interpreter engine: 35 checks, all passing on the x86_64 emulator. It builds the example app as a host, signs and serves patches from its own server, and checks that the device refuses eight kinds of forged or damaged patch; installs a genuine one and runs it on the next launch; returns to the compiled code after a rollback; gives up on a patch that never reports a good launch; refuses a signed file that is not bytecode; recovers from a damaged patch; and drops patches after a store update.

The same was done by hand with the CLI against a server on another machine (a Raspberry Pi): `bytecode host`, `release create -bytecode-host`, `bytecode module`, `patch push -bytecode`, then two launches of the app.

**A damaged patch stops the app.** The Dart VM does not report a bytecode file it cannot read; it ends the process. The SDK refuses a file that does not start like bytecode, but half of a real patch gets through, and the app then dies at start-up three times before the launch counter removes the patch. In practice this needs a file that is signed with your key and yet broken, so it means a bug in the build, not an attack. `patch push` refuses a patch compiled against another build for this reason. Try every patch on a device before raising its rollout.

Everything the device does in that test is Dart, and is the code an iPhone would run: storage, the launch counter, download, SHA-256, Ed25519, ML-DSA-65 verification (`lib/src/mldsa65.dart`, checked against 24 vectors from Go's implementation), and loading. The iOS-only parts are small and have unit tests but have not run on a device:

- where files are kept (`Library/Application Support/patchline`);
- reading the app's version from `Info.plist` in the app bundle.

### On an iPhone

Done once by hand, with a development-signed build made by `tools/ios-build.sh` on an Intel Mac (Xcode 26.0) and the server on the same network. What the server counted after each launch:

| Launch | Before it | Server saw |
|---|---|---|
| 1 | nothing published | a check from the store build |
| 2 | patch 1 pushed (9,844 bytes) | `install` for patch 1 |
| 3 | | a check from a device running patch 1, `launch_ok` |
| 4 | patch 1 rolled back | `rollback` for patch 1 |
| 5 | | a check from the store build |
| 6 | patch 2 pushed | `install` for patch 2 |
| 7 | | a check from a device running patch 2, `launch_ok` |

The screen showed the patched text after launch 3. The app was 51 MB: 41 MB of compiled Dart code and a 10 MB engine.

The first try failed with "no HOME directory": Dart has no environment variables on iOS. The SDK now finds the app's container from the temporary directory.

Not tested on an iPhone: forged or damaged patches, a patch that fails to start, a store update, a distribution-signed build. Not tested anywhere: App Store review.

## Use it in an app

```yaml
# pubspec.yaml
dependencies:
  patchline: …
  dynamic_modules:
    path: <patchline>/sdk/dynamic_modules
```

```dart
import 'package:dynamic_modules/dynamic_modules.dart';
import 'package:patchline/patchline.dart';

final patchline = Patchline(
  serverUrl: 'https://patches.example.com',
  appId: 'app_…',
  publicKey: '…',
  bytecodeLoader: loadModuleFromBytes,
);

void main() => patchline.boot(() => runApp(const MyApp()));
```

`markLaunchOk()` and `checkAndInstall()` are used as on Android. No Swift or Objective-C is involved.

Keep everything the app does at start-up inside the function given to `boot()`, or in code it calls. Code that runs before `boot()` runs compiled, and a patch cannot change it.

## On a Mac

`tools/ios-build.sh` does these steps:

1. Get a master-channel Flutter and note its commit. `PATCHLINE_FLUTTER` points at it.
2. Replace the iOS release engine in Flutter's cache (`bin/cache/artifacts/engine/ios-release`: `Flutter.xcframework` and `gen_snapshot_arm64`) with the ones from `…/flutter_infra_release/flutter/<engine>/ios-release-ddm/artifacts.zip`.
3. `patchline bytecode host -source . -out host/` writes `interface.yaml` (what patches may call) and `host.dill` (what they are compiled against). Keep the directory with the release.
4. `flutter build ipa --release --extra-front-end-options=--dynamic-interface=<host>/interface.yaml`, with the same `--dart-define` values as step 3. Set `PATCHLINE_IOS_TARGET=ios` to build a `Runner.app` for a device in place of an archive.
5. `patchline release create -app … -platform ios -bytecode-host host/`.

Then for each patch, from the changed source, on any machine (not only a Mac):

```sh
patchline bytecode module -source . -host host/ -out patch.bytecode
patchline patch push -app … -platform ios -version 1.4.0+12 -bytecode patch.bytecode -key patchline_private.key
```

Notes from the first run:

- Flutter passes `--dynamic-interface` through unchanged and the Xcode build keeps the replaced engine.
- The replaced `Flutter.xcframework` signs like the stock one.
- Over SSH the login keychain is locked, and signing fails with `errSecInternalComponent`. Build in the Mac's desktop session, or with `--no-codesign` and sign afterwards.
- The provisioning profile must include the device. Without an account in Xcode it cannot add one itself.
- An app that reaches a server on the local network needs `NSLocalNetworkUsageDescription` in `Info.plist`.

## Open questions

- **App Store review.** Apple's rules allow downloaded interpreted code that does not change what the app is for; other code-push products rely on the same rule. This is a policy risk that testing cannot remove.
- **Size.** A tenfold increase in compiled code is too much for a large app. The way down is to expose only what the app uses plus a margin, at the price that a patch cannot call anything outside that list. Not built.
- **Speed.** Interpreting the whole app is the simple design. Running only the changed functions in the interpreter needs support the Dart VM does not have today.
- **Stable Flutter.** Until Google publishes `-ddm` engines for stable, or we build them, iOS patching means shipping on master.

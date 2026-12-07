# patchline (Flutter SDK)

Device side of Patchline. The repository README has the Android setup, `docs/ios.md` the iOS one, and `docs/protocol.md` says what the SDK does and why.

- `lib/patchline.dart`: check, download, verify, install; `boot()` for bytecode patches.
- `lib/src/backend.dart`: the two kinds of patch. `NativeBackend` hands a new `libapp.so` to the Android half. `BytecodeBackend` does everything in Dart and is what iOS uses.
- `lib/src/module_store.dart`: where bytecode patches are kept, and the launch counter.
- `lib/src/mldsa65.dart`: ML-DSA-65 verification in Dart.
- `android/`: where `libapp.so` patches are kept, the launch counter, the hook into Flutter's start-up, ML-DSA-65 verification.
- `example/`: a small app that uses all of it. `cmd/patchline-devicetest` drives it on a real device.

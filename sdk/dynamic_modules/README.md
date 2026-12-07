# dynamic_modules

`lib/dynamic_modules.dart` is copied unchanged from the Dart SDK
(`pkg/dynamic_modules/lib/dynamic_modules.dart`, BSD licence, see `LICENSE`).
The SDK does not publish that package, and only a package with this exact name
may call the loader in `dart:_internal`, so it is vendored here.

It only does something in an app built with a Flutter engine that includes the
Dart bytecode interpreter. See `docs/ios.md`.

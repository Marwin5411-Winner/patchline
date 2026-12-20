# Patchline

Self-hosted code push for Flutter apps. "Patchline" is a working name.

You run the server in your own infrastructure and hold the signing key yourself. Devices install only what that key signed. Patches carry a hybrid signature, Ed25519 plus post-quantum ML-DSA-65, and both must verify.

## Status

| Part | State |
|---|---|
| Server (`cmd/patchline-server`) | Works. Many apps, a token per app with roles, audit log. One process, state in memory and on disk; see [Limits](#limits) |
| CLI (`cmd/patchline`) | Works; publishes straight from an APK or App Bundle |
| Android SDK (`sdk/flutter`) | Works on an x86_64 emulator (Android 15). Not yet run on an ARM phone |
| iOS | Patches for iOS are Dart bytecode run by an interpreter. **Run on an iPhone**: install, run, rollback and a second patch; the fuller test has only run on Android with the same engine and Dart code. Needs a Mac and Flutter's master channel. See [docs/ios.md](docs/ios.md) |
| Device test (`cmd/patchline-devicetest`) | One command against any attached Android device, for both kinds of patch |
| Web dashboard | Not built. The API it would use is in [docs/api.md](docs/api.md) |

## Layout

```
cmd/patchline-server      HTTP API
cmd/patchline             publishing CLI
cmd/patchline-devicetest  end-to-end test on a real device
internal/protocol         wire format and signed payload
internal/signing          hybrid signatures (Ed25519 + ML-DSA-65)
internal/apk              reads libapp.so, version and fingerprint from an APK/AAB
internal/bytecode         builds bytecode patches and the apps that take them
internal/rollout          staged rollout bucketing
internal/store            metadata and blobs
internal/server           handlers
sdk/flutter               Flutter plugin (Dart + Kotlin)
sdk/dynamic_modules       the loader for bytecode patches, as a package an app can import
sdk/flutter/example       example app; also what the device test drives
tools/ios-build.sh        builds an iOS app that takes patches (not yet run)
docs/protocol.md          what devices and the server say to each other
docs/api.md               the admin API, tokens and roles
docs/ios.md               iOS: how it works, what it costs, what is tested
```

## Run the server

Needs Go 1.27 or later (for `crypto/mldsa`).

```sh
go build -o bin/ ./cmd/...
PATCHLINE_ADMIN_TOKEN=<at least 16 characters> ./bin/patchline-server
```

Or with Docker (data lives in the `/data` volume):

```sh
docker build -t patchline-server .
docker run -p 8080:8080 -v patchline-data:/data -e PATCHLINE_ADMIN_TOKEN=<token> patchline-server
```

Settings: `PATCHLINE_ADDR` (default `:8080`), `PATCHLINE_DATA_DIR` (default `./data`), `PATCHLINE_PUBLIC_URL` (the address devices download from, for example a CDN).

Put it behind a reverse proxy that terminates TLS. The device endpoints take no authentication, so rate limiting belongs in the proxy too.

## Publish

```sh
export PATCHLINE_SERVER=https://patches.example.com PATCHLINE_TOKEN=<the admin token>

patchline keygen -out keys
patchline app create -name "My App" -public-key keys/patchline_public.key
# -> prints the app id
```

One server holds any number of apps. Each has its own signing key, releases and patches, and nothing is shared between them. Give each app's team or CI job a token that works for that app only:

```sh
patchline token create -app <id> -name ci -role publish
# -> prints the token once; use it as PATCHLINE_TOKEN
patchline token list   -app <id>
patchline token revoke -app <id> -id tok_…
patchline app show     -app <id>     # releases, patches, installs, checks per day
patchline audit        -app <id>     # who did what
```

Roles are `read`, `publish` and `admin` ([docs/api.md](docs/api.md)). Creating and deleting apps needs the server's own token.

For every build you ship to the store, register it. Keep the APK or bundle you registered.

```sh
flutter build apk --release
patchline release create -app <id> -apk build/app/outputs/flutter-apk/app-release.apk
```

To patch it, change Dart code only, build again with the same version and the same Flutter, and push:

```sh
flutter build apk --release
patchline patch push -app <id> -apk build/app/outputs/flutter-apk/app-release.apk \
    -key keys/patchline_private.key -rollout 5

patchline patch rollout  -app <id> -platform android -version 1.0.0+1 -number 1 -percent 100
patchline patch rollback -app <id> -platform android -version 1.0.0+1 -number 1
patchline patch list     -app <id> -platform android -version 1.0.0+1
```

A patch replaces only the compiled Dart code (`libapp.so`). `patch push` compares the new build with the release and refuses if anything else changed:

| Changed | Result |
|---|---|
| Flutter engine | Refused. The patch could not load |
| Native libraries, Kotlin/Java code, assets | Refused unless `-allow-changes`. The device keeps the old ones, so the new Dart code must not depend on the change |

An icon the release never used counts as an asset change: Flutter strips unused icons from the font, so a patch that shows a new icon shows an empty box.

The version is read from an APK. An App Bundle needs `-version NAME+CODE`. Builds made with `--split-per-abi` have a different version code per architecture, so each APK is its own release.

iOS builds, and bytecode patches in general, are published with other commands: see [docs/ios.md](docs/ios.md).

## Use it in an app (Android)

`AndroidManifest.xml`:

```xml
<application android:name="dev.patchline.patchline.PatchlineApplication" …>
```

If the app has its own `Application` class, call `PatchlineBoot.init(this)` first thing in `onCreate` instead.

Dart:

```dart
final patchline = Patchline(
  serverUrl: 'https://patches.example.com',
  appId: 'app_…',
  publicKey: '<contents of patchline_public.key>',
);

await patchline.markLaunchOk();     // once the first screen is up
await patchline.checkAndInstall();  // applies on the next launch
```

`markLaunchOk()` matters: a patch that is opened three times without it is treated as broken, removed, and never installed on that device again. Call it as soon as the app is usable.

## Tests

```sh
go test ./...
cd sdk/flutter && flutter test
cd sdk/flutter/example/android && ./gradlew :patchline:testDebugUnitTest
```

### On a device

With one Android device or emulator attached (`adb devices`), from the repository root:

```sh
go run ./cmd/patchline-devicetest
```

It builds the example app four times, runs its own server, and takes a few minutes (31 checks; 35 with `-bytecode`). It checks, in order: a clean start; that a rebuild matches the release fingerprint; eight kinds of forged or damaged patch are refused; install; rollback; automatic recovery from a broken patch; a later fix; a patch at 0% rollout; and that a store update discards old patches. It prints PASS or FAIL per check and exits non-zero on a failure. `-serial` picks a device, `-keep` leaves the app and builds in place.

The phone reaches the server through `adb reverse`, so USB is enough; no shared network is needed.

`-bytecode` runs the same life cycle with bytecode patches, the kind iOS takes, on the interpreter engine. It needs a master-channel Flutter in `PATCHLINE_FLUTTER`, and Docker unless it runs on Linux x64.

## Limits

- **One server process.** State is held in memory and written to one file. That is enough for the request rate of millions of devices checking a few times a day, but there is no failover. Running several needs a database-backed store, which is not built.
- **Full files.** A patch is the whole `libapp.so` (a few MB to tens of MB). Binary diffs are not built.
- **Tokens, not users.** There is no sign-in and no dashboard yet.
- **Rollout and rollback are not signed.** See `docs/protocol.md`.

## License

Apache License 2.0, see [LICENSE](LICENSE). `sdk/dynamic_modules` comes from the Dart SDK and keeps its own BSD licence ([sdk/dynamic_modules/LICENSE](sdk/dynamic_modules/LICENSE)).

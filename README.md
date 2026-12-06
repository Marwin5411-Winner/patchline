# Patchline

Self-hosted code push for Flutter apps. "Patchline" is a working name.

You run the server in your own infrastructure and hold the signing key yourself. Devices install only what that key signed. Patches carry a hybrid signature, Ed25519 plus post-quantum ML-DSA-65, and both must verify.

## Status

| Part | State |
|---|---|
| Server (`cmd/patchline-server`) | Works; file-backed store meant for development |
| CLI (`cmd/patchline`) | Works |
| Android SDK (`sdk/flutter`) | Written; builds; not yet run on a device |
| iOS | Not started. Needs an engine fork with an interpreter |

Not built yet: binary diffs (patches are full files), a database store, a dashboard, multi-user access, on-prem installer.

## Layout

```
cmd/patchline-server   HTTP API
cmd/patchline          publishing CLI
internal/protocol      wire format and signed payload
internal/signing       hybrid signatures (Ed25519 + ML-DSA-65)
internal/rollout       staged rollout bucketing
internal/store         metadata and blobs
internal/server        handlers
sdk/flutter            Flutter plugin (Dart + Kotlin)
docs/protocol.md       the protocol
```

## Run it

Needs Go 1.27 or later (for `crypto/mldsa`).

```sh
go build -o bin/ ./cmd/...

PATCHLINE_ADMIN_TOKEN=<at least 16 characters> ./bin/patchline-server
```

In another shell:

```sh
export PATCHLINE_SERVER=http://localhost:8080 PATCHLINE_TOKEN=<the same token>

patchline keygen -out keys
patchline app create -name "My App" -public-key keys/patchline_public.key
# -> prints the app id

patchline release create -app <id> -platform android -version 1.0.0+1 \
    -base arm64=path/to/shipped/libapp.so

patchline patch push -app <id> -platform android -version 1.0.0+1 \
    -key keys/patchline_private.key -artifact arm64=path/to/new/libapp.so -rollout 5

patchline patch rollout  -app <id> -platform android -version 1.0.0+1 -number 1 -percent 100
patchline patch rollback -app <id> -platform android -version 1.0.0+1 -number 1
patchline patch list     -app <id> -platform android -version 1.0.0+1
```

Server settings: `PATCHLINE_ADDR` (default `:8080`), `PATCHLINE_DATA_DIR` (default `./data`), `PATCHLINE_PUBLIC_URL` (the address devices download from, for example a CDN).

## Use it in an app (Android)

`MainActivity.kt`:

```kotlin
class MainActivity : FlutterActivity() {
    override fun getFlutterShellArgs(): FlutterShellArgs =
        PatchlineBoot.apply(this, super.getFlutterShellArgs())
}
```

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

The patched `libapp.so` must come from a build with the same Flutter version and the same native code as the release it patches.

The release version is `versionName+versionCode` as installed. Builds made with `--split-per-abi` get a different version code per architecture, so register each as its own release.

## Tests

```sh
go test ./...
cd sdk/flutter && flutter test
```

The Kotlin tests run from an app that depends on the plugin: `./gradlew :patchline:testDebugUnitTest` in that app's `android` folder.

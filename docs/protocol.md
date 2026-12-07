# Patchline protocol

This is the contract between the server, the CLI and the device SDKs. The Go
types are in `internal/protocol`; the Dart side is `sdk/flutter/lib/src/protocol.dart`.

## Model

- **App**: an id (`app_…`) and the hybrid public key that its patches must be signed with.
- **Release**: one store build, identified by app, platform and version (`1.4.2+57`). It records the SHA-256 of the shipped artifact for each architecture, and a fingerprint of the rest of the build.
- **Patch**: a numbered replacement for a release. It has one artifact per architecture, a rollout percentage, and a rolled-back flag.

A patch belongs to exactly one release. When the app is updated from the store, the device deletes every patch it holds.

## Signing

Every artifact carries two signatures over the same message: **Ed25519** and **ML-DSA-65** (FIPS 204, post-quantum). It is accepted only if both verify. There is no single-signature mode, so forging a patch means breaking both schemes.

The signing key never touches the server. The CLI signs on the publisher's machine; the server holds only the public key and uses it to refuse uploads that are not signed. Devices carry the public key compiled into the app and verify again before installing.

Keys are one line of text:

```
patchline-pub-v1:<base64 Ed25519 public key, 32 bytes>:<base64 ML-DSA-65 public key, 1952 bytes>
patchline-priv-v1:<base64 Ed25519 seed, 32 bytes>:<base64 ML-DSA-65 seed, 32 bytes>
```

Signatures travel as `{"ed25519": "<base64, 64 bytes>", "mldsa65": "<base64, 3309 bytes>"}`. ML-DSA is used in its pure form with an empty context string.

The signed message is eight newline-terminated lines:

```
patchline-patch-v1
<app id>
<release version>
<platform>
<arch>
<patch number>
<sha256 of the artifact, lowercase hex>
<size in bytes>
```

A device builds this message from its own app id, release version, platform and architecture, so a patch signed for anything else does not verify. The first line is a version: a change to the layout gets a new string.

One fixture, `sdk/flutter/android/src/test/resources/hybrid_vector.json`, is written by the Go signer and checked by all three implementations: Go (`TestSharedVector`), Dart (`test/protocol_test.dart`, the Ed25519 half) and Kotlin (`MldsaVerifierTest`, the ML-DSA half, using the Bouncy Castle library the app ships). They cannot drift apart unnoticed.

### What the signature does not cover

Rollout percentage and rollback are decided by the server and are not signed. Someone who controls the server can withhold patches, withdraw them, or offer an older signed patch of the same release. They cannot make a device run code the signing key did not sign.

## Device API (no authentication)

### `POST /v1/patches/check`

```json
{"app_id": "app_…", "release_version": "1.4.2+57", "platform": "android",
 "arch": "arm64", "patch_number": 0, "client_id": "…"}
```

`patch_number` is what the device has installed (0 for none). `client_id` is a random per-install id used only for rollout bucketing.

```json
{"patch_available": true,
 "patch": {"number": 3, "download_url": "…/v1/blobs/<sha256>", "sha256": "…",
           "size": 8123456, "signatures": {"ed25519": "…", "mldsa65": "…"},
           "format": "full"},
 "rolled_back_patch_numbers": [2]}
```

The server offers the highest-numbered patch that is not rolled back, has an artifact for the architecture, and whose rollout includes the device. A device already on a newer patch is offered nothing unless its patch was rolled back.

A device must:

1. Return to the store build if its installed patch is in `rolled_back_patch_numbers`.
2. Ignore an offer that is not newer than what it has, unless step 1 applied.
3. Check the download's size and SHA-256, then both signatures, before installing.

### `GET /v1/blobs/{sha256}`

The artifact. Content-addressed and immutable, so it can sit behind a CDN.

### `POST /v1/events`

```json
{"app_id": "app_…", "release_version": "1.4.2+57", "platform": "android",
 "patch_number": 3, "type": "install"}
```

`type` is one of `download`, `install`, `launch_ok`, `launch_fail`, `rollback`. The server keeps a count per patch. A device sends `launch_ok` once per patch, the first time the app reports a good launch with it, and `launch_fail` once when it gives up on a patch. Comparing the two with `install` shows whether a rollout is healthy.

Counts are held in memory and written to disk every few seconds, so a crash of the server can lose the most recent ones.

## Admin API

The calls, tokens and roles are in [api.md](api.md).

A patch is published by setting its rollout above 0. After that its artifacts cannot be replaced; a fix is a new patch. Patch numbers are never reused, even after a draft is deleted, because signatures name the number.

### Fingerprint

A patch replaces one file, so the build it comes from must match the release in everything else. The fingerprint is a map of digests the CLI computes from the APK or bundle:

| Key | Covers |
|---|---|
| `engine/<arch>` | `libflutter.so` |
| `native/<arch>` | every other native library |
| `dex` | `classes*.dex` |
| `assets` | `assets/flutter_assets/**` |

Each digest is SHA-256 over the sorted lines `<name>\0<sha256 of the file>\n`. The server stores the map and does not interpret it. `patch push` fetches it and refuses a build that differs (an engine difference always; the others unless `-allow-changes`).

## Rollout bucketing

`bucket = first 4 bytes of SHA-256(app \0 version \0 platform \0 patch number \0 client id) mod 100`. A device is included when `bucket < rollout_percent`, so raising the percentage only adds devices.

## On-device layout (Android)

```
<filesDir>/patchline/state.json
<filesDir>/patchline/patches/<number>/libapp.so
<filesDir>/patchline/tmp/
```

At start-up the SDK passes `--aot-shared-library-name=<path>` to the Flutter loader, which loads that file ahead of the bundled `libapp.so` and falls back to the bundled one if it cannot be loaded. The loader only accepts a `.so` under the app's `filesDir`. The SDK does this from `Application.onCreate` (`PatchlineApplication` or `PatchlineBoot.init`), so every engine in the process runs the same code; `PatchlineBoot.apply` in the activity is the fallback for apps that cannot change their Application.

What a process loads is decided once, when it starts. Each start of the app's UI with a patch loaded counts as a launch; the app clears the count by calling `markLaunchOk()`. A patch launched three times without that call is deleted and never installed again on that device. Processes started in the background without UI are not counted.

## Bytecode patches

iOS does not let an app load machine code, so a patch for iOS is Dart bytecode that an interpreter inside the app runs ([ios.md](ios.md)). The protocol is the same, with these values:

- `arch` is `bytecode`. The file is the same for every device of a release.
- The release's `base["bytecode"]` is the SHA-256 of the kernel file the build's patches are compiled against (`host.dill`). The CLI refuses to push a patch compiled against another one.
- There is no fingerprint: the patch does not come from a rebuilt app package.

On the device everything is done in Dart and is the same on iOS and Android:

```
<root>/state.json
<root>/patches/<number>/module.bytecode
<root>/tmp/
```

`<root>` is `Library/Application Support/patchline` on iOS and `<filesDir>/patchline/bytecode` on Android. `Patchline.boot()` reads the installed patch at start-up, checks it against the SHA-256 recorded when it was installed, and loads it; the patch's copy of the app's `main()` then runs instead of the compiled one. The launch counter works as above. A patch the interpreter cannot load is removed on that launch and reported as a failure, and the compiled code runs.

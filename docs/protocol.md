# Patchline protocol

This is the contract between the server, the CLI and the device SDKs. The Go
types are in `internal/protocol`; the Dart side is `sdk/flutter/lib/src/protocol.dart`.

## Model

- **App**: an id (`app_…`) and the hybrid public key that its patches must be signed with.
- **Release**: one store build, identified by app, platform and version (`1.4.2+57`). It records the SHA-256 of the shipped artifact for each architecture.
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

`type` is one of `download`, `install`, `launch_ok`, `launch_fail`, `rollback`. The server keeps a count per patch.

## Admin API (`Authorization: Bearer <admin token>`)

| Request | Purpose |
|---|---|
| `POST /v1/admin/apps` | Create an app: `{"name", "public_key"}` |
| `GET /v1/admin/apps` | List apps |
| `POST /v1/admin/apps/{app}/releases` | Create a release: `{"version", "platform", "flutter_version", "base": {"arm64": "<sha256>"}}` |
| `POST …/releases/{platform}/{version}/patches` | Reserve the next patch number (unpublished) |
| `PUT …/patches/{n}/artifacts/{arch}` | Upload an artifact; signatures in `X-Patchline-Signature-Ed25519` and `X-Patchline-Signature-Mldsa65` |
| `PATCH …/patches/{n}` | `{"rollout_percent": 0-100}` and/or `{"rolled_back": true}` |
| `GET …/patches` | List patches with event counts |

A patch is published by setting its rollout above 0. After that its artifacts cannot be replaced; a fix is a new patch.

## Rollout bucketing

`bucket = first 4 bytes of SHA-256(app \0 version \0 platform \0 patch number \0 client id) mod 100`. A device is included when `bucket < rollout_percent`, so raising the percentage only adds devices.

## On-device layout (Android)

```
<filesDir>/patchline/state.json
<filesDir>/patchline/patches/<number>/libapp.so
<filesDir>/patchline/tmp/
```

At start-up the host activity passes `--aot-shared-library-name=<path>` to the Flutter loader, which loads that file ahead of the bundled `libapp.so` and falls back to the bundled one if it cannot be loaded. The loader only accepts a `.so` under the app's `filesDir`.

Each start with a patch counts as a boot attempt; the app clears the count by calling `markLaunchOk()`. A patch started twice without that call is deleted and never installed again on that device.

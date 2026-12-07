# Admin API

Everything the CLI does goes through this API, and a web dashboard would use the same calls. What devices call is in [protocol.md](protocol.md).

All requests and responses are JSON. An error is `{"error": "<message>"}` with a 4xx or 5xx status. Times are RFC 3339 in UTC.

## Tokens and roles

Every request carries `Authorization: Bearer <token>`. There are two kinds of token.

- **The root token** is the server's `PATCHLINE_ADMIN_TOKEN`. It can do everything, on every app.
- **An app token** belongs to one app and starts with `plt_`. A request for any other app is answered 403. The server stores only its SHA-256, so the token is shown once, when it is created.

An app token has one role. Each role includes the ones before it.

| Role | Allows |
|---|---|
| `read` | See the app, its releases, patches, counts and audit log |
| `publish` | Also create releases and patches, upload, change rollout, roll back |
| `admin` | Also rename the app and manage its tokens |
| root token only | Create and delete apps |

Give a CI job a `publish` token for its own app. Keep the root token for setting up apps.

A token cannot publish a patch on its own: a device only installs a patch signed by the app's private key, which the server never has.

## Calls

`{app}` is an app id such as `app_3f9c2a1b5d7e8f01`. The role is the lowest one that may make the call.

### Who am I

| Request | Role | |
|---|---|---|
| `GET /v1/admin/whoami` | read | `{"root": false, "app": "app_…", "role": "publish", "name": "ci"}` |

### Apps

| Request | Role | |
|---|---|---|
| `POST /v1/admin/apps` | root | Body `{"name", "public_key"}`. Returns `{"id", "name"}` |
| `GET /v1/admin/apps` | read | List of app summaries. An app token sees only its own app |
| `GET /v1/admin/apps/{app}` | read | App detail, below |
| `PATCH /v1/admin/apps/{app}` | admin | Body `{"name"}` |
| `DELETE /v1/admin/apps/{app}?name=<exact name>` | root | Deletes the app with its releases, patches and tokens. Without the matching `name` the answer is 409 |

App summary:

```json
{"id": "app_…", "name": "Shop", "created_at": "…", "releases": 2, "patches": 5, "last_patch_at": "…"}
```

App detail is the summary plus `public_key`, `tokens` (a count) and `releases`, a list of:

```json
{
  "platform": "android", "version": "1.4.0+12", "flutter_version": "3.47.9",
  "archs": ["arm64"], "created_at": "…",
  "patches": [
    {"number": 1, "rollout_percent": 100, "rolled_back": false, "archs": ["arm64"],
     "note": "fix checkout crash", "created_by": "ci", "created_at": "…",
     "events": {"install": 950, "launch_ok": 940, "launch_fail": 2}}
  ],
  "checks": {"2026-12-07": {"0": 120, "1": 4300}}
}
```

`checks` counts update checks for each UTC day, by the patch number the device was running (`"0"` is the store build; `"other"` is a number the server does not know). The last 30 days are kept. One device checks about once per launch, so this is activity, not a count of devices.

### Tokens

| Request | Role | |
|---|---|---|
| `POST /v1/admin/apps/{app}/tokens` | admin | Body `{"name", "role"}`. Returns `{"id", "name", "role", "token"}`; the token is not shown again |
| `GET /v1/admin/apps/{app}/tokens` | admin | List of `{"id", "name", "role", "created_at", "last_used_at"}` |
| `DELETE /v1/admin/apps/{app}/tokens/{id}` | admin | Revoke. Takes effect at once |

An app has at most 50 tokens, and their names are unique within the app. `last_used_at` is updated at most once a minute.

### Releases and patches

`{rel}` is `/v1/admin/apps/{app}/releases/{platform}/{version}`, with the version URL-escaped (`1.4.0%2B12`).

| Request | Role | |
|---|---|---|
| `GET /v1/admin/apps/{app}/releases` | read | List of releases, as in the app detail |
| `POST /v1/admin/apps/{app}/releases` | publish | Body `{"version", "platform", "flutter_version", "base": {"<arch>": "<sha256>"}, "fingerprint": {…}}` |
| `GET {rel}` | read | The release's base digests and fingerprint |
| `GET {rel}/patches` | read | List of patches with event counts |
| `POST {rel}/patches` | publish | Reserve the next patch number. Optional body `{"note"}`, at most 500 characters |
| `PUT {rel}/patches/{n}/artifacts/{arch}` | publish | Upload the file as the body; signatures in `X-Patchline-Signature-Ed25519` and `X-Patchline-Signature-Mldsa65` |
| `PATCH {rel}/patches/{n}` | publish | `{"rollout_percent": 0-100}` and/or `{"rolled_back": true}` |
| `DELETE {rel}/patches/{n}` | publish | Remove a patch that was never published |

`platform` is `android` or `ios`. `arch` is an Android architecture (`arm64`, `arm`, `x64`), or `bytecode` for a patch the interpreter runs, which is the same file for every device ([ios.md](ios.md)).

A patch is published by setting its rollout above 0. After that its files cannot be replaced; a fix is a new patch. Numbers are never reused.

### Audit log

| Request | Role | |
|---|---|---|
| `GET /v1/admin/apps/{app}/audit` | read | Newest first: `{"at", "actor", "action", "detail"}` |

`actor` is the token's name, or `root`. The server keeps the last 500 entries for each app. Actions: `app.create`, `app.rename`, `token.create`, `token.revoke`, `release.create`, `patch.create`, `patch.upload`, `patch.rollout`, `patch.rollback`, `patch.restore`, `patch.delete`.

## What a dashboard needs that is not here yet

- **Users.** There are tokens, not people: no sign-in, no passwords, no sessions. A dashboard needs its own login in front of this API, or the API needs user accounts.
- **Paging.** Lists are returned whole. That is fine for hundreds of patches per release, not for more.
- **Device counts.** The server counts checks and events, not distinct devices.

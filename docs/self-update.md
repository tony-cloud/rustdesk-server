# Server self-updates

`hbbs` and co-located `hbbr` / `rustdesk-utils` binaries support signed, atomic self-updates with a built-in watchdog supervisor, durable rollback journal, mirror fallback, and an administrator Web Console panel (modeled on DaliMaster's server updater).

## Release bundle format & cryptographic verification

Every update bundle is a platform-specific ZIP (`rustdesk-server-update-<target>.zip`) accompanied on GitHub Releases by `VERSION`, `<zip>.manifest.json`, and `<zip>.sig`.

Inside the ZIP are exactly six top-level regular files:
- `hbbs` (or `hbbs.exe` on Windows)
- `hbbr` (or `hbbr.exe` on Windows)
- `rustdesk-utils` (or `rustdesk-utils.exe` on Windows)
- `VERSION`
- `manifest.json`
- `manifest.sig`

`manifest.json` binds the canonical version, release channel (`stable` or `dev`), platform target, and the exact byte size and SHA-256 of every binary. `manifest.sig` is a base64 Ed25519 signature over `"rustdesk-server/update/v1\n"` concatenated with the exact `manifest.json` bytes, verified against the public key compiled into `crates/self-update/src/trust.rs`.

The private signing seed lives offline in `signing/update.key` (gitignored, mode `0600`) and in the GitHub Actions `UPDATE_SIGNING_KEY` secret. Never commit private signing seeds or ship `server-sign` in server release archives.

## Administrator API & Web Console

The embedded Web Console exposes the update panel under **Settings > Server update** (administrators only).

All endpoints require an authenticated administrator Bearer token and return `Cache-Control: no-store`:

- `GET /api/admin/server/update` — settings, versions, status (`idle`, `checking`, `installing`, `restarting`, `error`), managed binaries, writability, rollback info, and last error code.
- `PUT /api/admin/server/update` — atomically updates `auto_update`, `check_interval_seconds` (60–604800, default 86400), `channel` (`stable` or `dev`), and `use_mirror` in `server-update.json`.
- `POST /api/admin/server/update/check` — triggers a manual check independent of the schedule (`202 Accepted`).
- `POST /api/admin/server/update/install` — body `{"version":"v1.1.16-tony.2"}`; installs the checked version (`202 Accepted`). Downgrades and quarantined versions are refused.
- `POST /api/admin/server/update/upload` — raw `application/zip` body up to 256 MiB (`dev` channel only; `409 dev_channel_required` on `stable`). Verifies the Ed25519 signature, platform target, version, and binary hashes before staging and installing (`202 Accepted`).
- `POST /api/admin/server/update/rollback` — body `{"current_password":"...", "current_version":"...", "rollback_version":"..."}`. Verifies the acting administrator's password, restores every hash-verified `.previous-*` binary in the transaction journal, quarantines the rolled-back version, and restarts (`202 Accepted`).

## Watchdog supervision, co-located `hbbr`, and rollback

- `hbbs` runs under a built-in watchdog supervisor (unless `RUSTDESK_NO_SUPERVISOR=1` is set). The child probes its own `GET http://127.0.0.1:<api-port>/readyz` endpoint and posts authenticated loopback heartbeats to the supervisor.
- During a trial, the first heartbeat from `hbbs` after its own `/readyz` check commits the `<hbbs>.update.json` journal to `healthy`.
- If a trial fails to start, exits before it is healthy, or fails to acknowledge within 120 seconds, the supervisor restores every managed binary (`hbbs`, `hbbr`, `rustdesk-utils`) from its SHA-256-verified `.previous-*` backup, quarantines the version, and relaunches the previous release. The journal records `rolling_back` before restoration and `rolled_back` after it completes.
- Co-located `hbbr` is probed with `--version` before installation. Its own supervisor waits while the journal is `prepared` or `rolling_back`, then restarts the relay when its executable changes. Administrators can trigger manual rollback if relay behavior regresses after `hbbs` commits the update.
- Service managers (systemd, Windows SCM) should launch `hbbs` and `hbbr` normally. Under Windows Services (`--windows-service`), the supervisor holds the SCM session and spawns the child without `--windows-service`, forwarding service stop and shutdown. Windows Services require the supervisor for installation and rollback.
- Immutable container deployments should set `SERVER_UPDATE_DISABLED=Y` (and optionally `RUSTDESK_NO_SUPERVISOR=1`).

## Environment variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `SERVER_UPDATE_CONFIG_FILE` | `server-update.json` | Path to persisted update settings |
| `SERVER_UPDATE_REPOSITORY` | `tony-cloud/rustdesk-server` | GitHub repository (`owner/repo`) |
| `SERVER_UPDATE_MIRROR_URL` | `https://mirrors.tonycloud.cn/` | Mirror prefix (`use_mirror` controls try order; empty disables) |
| `SERVER_UPDATE_GITHUB_TOKEN` | unset | Optional GitHub API token (never sent to the mirror or redirects) |
| `SERVER_UPDATE_DISABLED` | unset | Set to `Y`/`1`/`true` to disable self-update API & scheduler |
| `RUSTDESK_NO_SUPERVISOR` | unset | Set to `Y`/`1`/`true` to run `hbbs`/`hbbr` without the parent watchdog |

## Building a signed update ZIP locally

Release builds and local builds by this script include the `transport-v1` feature. The listeners
are opt-in through `HBBS_TRANSPORT_V1_CONFIG` and `HBBR_TRANSPORT_V1_CONFIG` on the respective services.
Before upgrading from a build without the feature, unset unused variables and verify that any
configured profile is valid and readable by its service. An invalid configured profile prevents
that service from starting. The `--bin-dir` option packages the supplied binaries as-is.

```sh
# Build and sign a dev ZIP for a target (from repository root):
python3 scripts/build_update_zip.py --out ../temp/rustdesk-update --target linux-amd64

# Or package already-compiled binaries:
python3 scripts/build_update_zip.py --out ../temp/rustdesk-update --target linux-amd64 \
  --bin-dir target/x86_64-unknown-linux-musl/release
```

Upload the resulting ZIP from **Settings > Server update > Upload signed update ZIP** (after switching the channel to **Development**), or with `curl`:

```sh
curl -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/zip" \
  --data-binary @rustdesk-server-update-linux-amd64.zip \
  https://HOST/api/admin/server/update/upload
```

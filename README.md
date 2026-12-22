<p align="center">
  <a href="#install">Install</a> •
  <a href="#first-run">First run</a> •
  <a href="#configuration">Configuration</a> •
  <a href="#clients">Clients</a> •
  <a href="#build-it-yourself">Build</a> •
  <a href="docs/introduction.md">Manual</a><br>
  Upstream translations [<a href="README-FR.md">French</a>] | [<a href="README-DE.md">Deutsch</a>] | [<a href="README-NL.md">Nederlands</a>] | [<a href="README-TW.md">繁體中文</a>] | [<a href="README-ZH.md">简体中文</a>] | [<a href="README-RU.md">Русский</a>]<br>
</p>

# RustDesk server fork

[![CI](https://github.com/tony-cloud/rustdesk-server/actions/workflows/ci.yml/badge.svg)](https://github.com/tony-cloud/rustdesk-server/actions/workflows/ci.yml)

This fork builds on [SCTGDesk Server](https://github.com/sctg-development/sctgdesk-server) and
[RustDesk](https://github.com/rustdesk/rustdesk). It includes the ID and relay servers, the embedded API, and the
web console under the AGPL-3.0 license. The companion client lives in [tony-cloud/rustdesk](https://github.com/tony-cloud/rustdesk).

## What you get

* The RustDesk server: `hbbs` (ID and rendezvous server) and `hbbr` (relay), plus `rustdesk-utils` (key pairs,
  connectivity check). Compatible with the official RustDesk clients.
* The server side of the **encrypted TCP and WebSocket connection** (key exchange versions 0 and 1), which the
  open-source upstream server does not implement. This is what makes the **web client** work.
* A **REST API** embedded in `hbbs`, compatible with the clients: login (password, OpenID Connect / OAuth2:
  GitHub, Dex or any standard OAuth2 provider), sessions that survive a restart, personal and shared address books (per user and
  per group, read-only / read-write / admin), users and groups, software-update endpoints.
* A **web console** to manage all of that, and interactive API documentation.
* A **connection history** with a note on each connection (what was done), searchable and exportable to CSV, filled by the RustDesk clients.
* An option to refuse unauthenticated control (`--logged-in-only`).
* A **client** (`client/`): upstream RustDesk plus a small overlay, branded at build time with your name, servers and
  key; and a **web client**.

## One server, every platform

The same server runs on a data-centre machine, a Windows server, a Mac, a Raspberry Pi or a router, from the same
release, with the formats each platform expects:

| Platform | Architectures | How to get it |
|---|---|---|
| **Linux** | amd64, arm64, armv7 (armhf) | `deb` and `rpm` packages, static tar archives |
| **OpenWrt** 25.12+ | x86_64, aarch64, armv7, **MIPS big endian** (ath79) and **MIPS little endian** (ramips) | `apk` packages, with a `procd` service and UCI configuration |
| **Windows** | amd64, arm64 | zip archives and native Windows services (`sc.exe`) |
| **macOS** | Intel, Apple Silicon | zip |

Every Linux and OpenWrt binary is **static** (musl): no library to install, the same file on any distribution.

Compatibility comes first: the server must keep working with official RustDesk clients, and our changes to upstream
files are kept small so that new upstream releases can be merged.

## Install

Get the archive or package for your operating system and architecture from the
[server releases](https://github.com/tony-cloud/rustdesk-server/releases). Compare its SHA-256 with the matching
`SHA256SUMS-*` file before installing it.

- Debian and Ubuntu ship separate `.deb` packages for `hbbs`, `hbbr`, and `rustdesk-utils`. Fedora and compatible
  systems can use the matching `.rpm` packages. The packages retain the existing `sctgdesk-server-*` names,
  systemd units, and data path. See the [migration instructions](docs/deployment.md#migrating-from-the-former-rustdesk-server--packages).
- On Linux, Windows and macOS, unpack the platform archive and run `hbbs` and `hbbr` from the data directory.
- On OpenWrt, download the APK packages for your target and install them using the local package manager.
- To run containers, build the local image with `docker compose up --build -d`. Set the public relay address in
  `docker-compose.yml` and keep the shared data directory across upgrades. To provision the administrator,
  place the password file in the mounted data directory and set `RUSTDESK_ADMIN_PASSWORD_FILE` to its path
  inside the container.

### Ports

| Port | Protocol | Used by | Purpose |
|---|---|---|---|
| 21114 | TCP | `hbbs` | REST API, web console, API documentation (`--api-port`) |
| 21115 | TCP | `hbbs` | NAT type test |
| 21116 | TCP + **UDP** | `hbbs` | ID / rendezvous |
| 21117 | TCP | `hbbr` | relay |
| 21118 | TCP | `hbbs` | WebSocket (web client) |
| 21119 | TCP | `hbbr` | WebSocket (web client) |

Open them on your firewall. The API and WebSocket ports should be behind a TLS reverse proxy on the Internet: see
the [deployment guide](docs/deployment.md).

## First run

`hbbs` and `hbbr` keep their data (key pair, SQLite database) in the **current directory**.

```bash
mkdir -p /var/lib/sctgdesk && cd /var/lib/sctgdesk
hbbr &
hbbs -r relay.example.com &
```

On the first start `hbbs` creates `id_ed25519` (secret) and `id_ed25519.pub` (the **public key**, which you give to
your clients). To make a key pair yourself, or to check one:

```bash
rustdesk-utils genkeypair
rustdesk-utils validatekeypair <public key> <secret key>
```

To refuse clients that do not have the key, start both servers with `-k <key>` (or `KEY=<key>`). Check that a
server answers on all its ports with `rustdesk-utils doctor <server>`.

The web console is at `http://<server>:21114/` and the API reference at `/api/doc/`. Supply
`RUSTDESK_ADMIN_PASSWORD_FILE` with the path to a service-readable file, or provide `RUSTDESK_ADMIN_PASSWORD`
through the service environment, to provision the initial `admin` account. Use a unique password of at least
12 characters and at most 72 bytes. The server starts without an administrator until you supply a password.
Remove the bootstrap secret after a successful sign-in. Existing administrators keep their changed passwords.
An unchanged legacy default password and its active sessions are revoked on upgrade.

## Configuration

`hbbs` and `hbbr` take options on the command line (`hbbs --help`) and from environment variables, or an `.env`
file.

| variable | binary | description |
| --- | --- | --- |
| ALWAYS_USE_RELAY | hbbs | if set to **"Y"** disallows direct peer connection |
| DB_URL | hbbs | path of the SQLite database (default `./db_v2.sqlite3`) |
| RUSTDESK_ADMIN_PASSWORD_FILE | hbbs | first-run administrator password file (prefer this over an environment variable) |
| RUSTDESK_ADMIN_PASSWORD | hbbs | first-run administrator password when no password file is set |
| LOGGED_IN_ONLY | hbbs | if set to **"Y"** only logged-in users can control a peer (same as `--logged-in-only`) |
| POLICY_AUTHORITY | hbbs | public HTTPS origin for [managed settings enrollment](docs/deployment.md#managed-settings) |
| ALLOW_REMOTE_BACKUP | hbbs | if set to **"Y"**, an administrator can download a backup (database, key pair, configuration) with `GET /api/backup` or from the console (same as `--allow-remote-backup`); off by default, see [the deployment guide](docs/deployment.md#download-a-backup) |
| REQUIRE_KX_V1 | hbbs | if set to **"Y"** refuses clients that use the legacy (version 0) TCP key exchange (same as `--require-kx-v1`) |
| DOWNGRADE_START_CHECK | hbbr | delay (in seconds) before downgrade check |
| DOWNGRADE_THRESHOLD | hbbr | threshold of downgrade check (bit/ms) |
| KEY | hbbs/hbbr | if set force the use of a specific key, if set to **"_"** force the use of any key |
| LIMIT_SPEED | hbbr | speed limit (in Mb/s) |
| OAUTH2_CONFIG_FILE | hbbs | path of the OAuth2 / OpenID Connect providers file (`oauth2.toml`) |
| OAUTH2_CREATE_USER | hbbs | if set to **"1"** create a user at the first login with a provider |
| PORT | hbbs/hbbr | listening port (21116 for hbbs - 21117 for hbbr) |
| HEALTH_PORT | hbbr | if set, hbbr answers `GET /livez` and `GET /readyz` (HTTP) on this port; off by default |
| RELAY | hbbs | IP address/DNS name of the machines running hbbr (separated by comma) |
| LOG_FORMAT | hbbs, hbbr | **"json"**: one JSON object per log line (`time`, `level`, `target`, `file`, `line`, `msg`); default: text |
| RUST_LOG | all | set debug level (error\|warn\|info\|debug\|trace) |
| ROCKET_SECRET_KEY | hbbs | key that signs the cookies of the API server (base64, 64 bytes). Default: generated at the first start in `secret_key.txt` next to the database |
| S3CONFIG_FILE | hbbs | path of the software-update file (`s3config.toml`) |
| SINGLE_BANDWIDTH | hbbr | max bandwidth for a single connection (in Mb/s) |
| TOTAL_BANDWIDTH | hbbr | max total bandwidth (in Mb/s) |

### Only logged-in users can control

`--logged-in-only` (or `LOGGED_IN_ONLY=Y`) makes `hbbs` ask the API server whether the token of the client is a live
session before it connects two peers. Anyone can still register their device, but nobody can control a device
without logging in. A client that is not logged in sees "The connection is not allowed. You have not logged in."; one
whose session ended sees "Your session expired."

### Login with GitHub, Dex or another OAuth2 provider

Copy `oauth2.toml` and fill in the providers you use (each needs an application registered with the provider, whose
callback is your API server). The provider types that can sign in are `Github`, `Dex` and the generic `Oauth2` (any
standard OAuth2 / OpenID Connect provider: you give its addresses). The web console checks a file against the real
provider before you save it. Then set `OAUTH2_CONFIG_FILE=oauth2.toml`, and `OAUTH2_CREATE_USER=1` to create the
user at the first login. See the [deployment guide](docs/deployment.md#login-with-openid-connect-and-oauth2).

### Updates of the client

The server provides the native client update response at `POST /api/software/version/latest` and the legacy redirect
at `GET /api/software/releases/latest`. This server release advertises the companion client version 1.5.10.
Downloads open the [client releases](https://github.com/tony-cloud/rustdesk/releases). An operator can configure
`S3CONFIG_FILE` to serve their own signed platform downloads.

## Clients

- Download the [companion client](https://github.com/tony-cloud/rustdesk/releases) and configure your ID server,
  relay server, API server and public key.
- Official RustDesk clients can use the server's compatible transport. The companion client adds fork-specific
  capabilities that depend on both sides being updated.

## Build it yourself

You need a Rust toolchain and, for the web console, Node.js 24.

```bash
git clone --recurse-submodules https://github.com/tony-cloud/rustdesk-server
cd rustdesk-server
export DATABASE_URL=sqlite://$(pwd)/db_v2.sqlite3     # the sqlx macros check queries at compile time
cargo build --release --locked                         # hbbs, hbbr, rustdesk-utils in target/release
```

Set `SCTGDESK_SKIP_WEB_BUILD=1` to build without Node.js (the console is then a placeholder). The
[developer manual](docs/introduction.md) covers building, testing, custom server and
client builds, packaging, releases and syncing with upstream.

## Screenshots

### Webconsole

<img width="1085" alt="login" src="https://github.com/sctg-development/sctgdesk-server/assets/165936401/fe72a374-8a98-4606-8632-3d919f9317c9">

<img width="1285" alt="dashboard" src="https://github.com/sctg-development/sctgdesk-api-server/assets/165936401/0bb148d6-8723-491f-88c5-b98331d64f61">

<img width="1085" alt="devices" src="https://github.com/sctg-development/sctgdesk-server/assets/165936401/6ae55861-f65c-4950-a068-f22eef3ad81a">

<img width="1084" alt="users" src="https://github.com/sctg-development/sctgdesk-server/assets/165936401/8d225841-43f5-44f4-8d41-5b6ca3324096">

<img width="1087" alt="groups" src="https://github.com/sctg-development/sctgdesk-server/assets/165936401/d84ce3d3-1d19-4765-883f-001f313a4a1e">

<img width="1089" alt="address books" src="https://github.com/sctg-development/sctgdesk-server/assets/165936401/db13010b-077a-4e14-943b-9d8de3266f82">

<img width="730" alt="rues" src="https://github.com/sctg-development/sctgdesk-api-server/assets/165936401/3a990deb-d8bb-4725-a47d-435ec3667fee">

<img width="621" alt="add rules" src="https://github.com/sctg-development/sctgdesk-api-server/assets/165936401/355f3903-2b54-4b08-abd0-e33c84a260ed">


### Api documentation

<img width="1502" alt="apidoc" src="https://github.com/sctg-development/sctgdesk-server/assets/165936401/88fe7910-fe62-43e5-a16c-70dc1201e040">

### In the client

<img width="913" alt="Capture d’écran 2024-05-24 à 12 14 34" src="https://github.com/sctg-development/sctgdesk-server/assets/165936401/1b253577-dce2-4163-9a49-ba4b3da37812">

<img width="923" alt="Capture d’écran 2024-05-24 à 12 07 21" src="https://github.com/sctg-development/sctgdesk-server/assets/165936401/c49b3aba-b13f-4b15-a69c-d492a90e774a">

<img width="927" alt="Capture d’écran 2024-05-24 à 12 07 32" src="https://github.com/sctg-development/sctgdesk-server/assets/165936401/f447f5fa-bc77-4bc6-858a-c6cadf9b7f6c">

## Security

* The embedded API server is not protected against abuse: put a TLS reverse proxy (HAProxy, NGINX, Caddy...) in front
  of it, and of the WebSocket ports. A HAProxy example is in the [deployment guide](docs/deployment.md#tls-reverse-proxy).
* Provision the administrator with a unique password. Keep `id_ed25519` secret and back it up: changing it makes every client reject
  your server.
* Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## License and source code

SCTGDesk is distributed under the [GNU Affero General Public License v3](LICENSE). The source code of every release
is in this repository, at the tag of that release. If you modify this software and let other people use it over a
network, section 13 of the license requires you to offer them the corresponding source code of your modified version.

Check the SHA-256 sums published with each release before running a downloaded binary.

## Contributing

[Developer manual](docs/introduction.md) · [CONTRIBUTING.md](CONTRIBUTING.md) ·
[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) · [SECURITY.md](SECURITY.md). For general self-hosting questions, the
[RustDesk documentation](https://rustdesk.com/docs/en/self-host/) also applies.

If you like this work, consider giving it a star, or
[sponsoring it](https://github.com/sponsors/sctg-development).

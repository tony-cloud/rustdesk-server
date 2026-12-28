# Deploying a server

This guide takes a server from nothing to a production setup: install, key, ports, TLS, login, updates, backup and
rollback. The [README](https://github.com/sctg-development/sctgdesk-server#readme) has the short version.

## What runs where

| Binary | Role | Ports |
|---|---|---|
| `hbbs` | ID / rendezvous server, with the REST API and the web console | 21116 TCP+UDP, 21115, 21118 (WebSocket), 21114 (API) |
| `hbbr` | relay | 21117, 21119 (WebSocket) |

One `hbbs` and one `hbbr` are enough for a team. `hbbs` is told where the relay is with `-r <host[:port]>` (or
`RELAY`). Both keep their files in the **working directory**: the key pair `id_ed25519` / `id_ed25519.pub`, and for
`hbbs` the SQLite database `db_v2.sqlite3` (or the file of `DB_URL`).

## Install

### Packages (Linux, amd64 and arm64)

```sh
sudo apt install ./sctgdesk-server-hbbs_*.deb ./sctgdesk-server-hbbr_*.deb ./sctgdesk-server-utils_*.deb
# Fedora, RHEL: sudo dnf install ./sctgdesk-server-*.rpm
```

The packages contain static musl binaries (`/usr/bin/hbbs`, `hbbr`, `rustdesk-utils`) and the systemd units
`rustdesk-hbbs.service` and `rustdesk-hbbr.service`. They replace the former `rustdesk-server-*` packages, and use the
same directories: `/var/lib/rustdesk-server` (data, mode 700) and `/var/log/rustdesk-server` (logs).

- **A first install on an empty data directory works at once**: the services are enabled and started with the
  defaults, and `hbbs` creates a random key pair (`id_ed25519`, see [the key pair](#the-key-pair)). `hbbr` is started
  with `-k _`, which makes it use the same key.
- **An install that finds data starts nothing** (a migration from `rustdesk-server-*`, or a reinstall): the options of
  the old unit are not carried over, and a default `hbbs` takes the API port 21114, which a reverse proxy may hold.
  Set the options, then `systemctl enable --now rustdesk-hbbs rustdesk-hbbr`.
- An upgrade restarts the services that run; a removal stops and disables them and keeps the data.
- **Before every install, upgrade or migration the packages copy the data directory** to
  `/var/backups/sctgdesk-server/<date>/` (mode 700, the 3 latest are kept; the database with SQLite's backup).

#### Migrating from the former `rustdesk-server-*` packages

Installing `sctgdesk-server-*` removes the former packages. **Do not purge them** (`dpkg -P`, `apt purge`): their
`postrm` deletes the whole `/var/lib/rustdesk-server`, the database and the key pair included. If you do, restore from
`/var/backups/sctgdesk-server/`. A removal without purge leaves the data and the old units' drop-ins in place, and
`apt` keeps a `rc` entry for them, which is harmless.

### Options

The units read `/etc/default/sctgdesk-hbbs` and `/etc/default/sctgdesk-hbbr` (mode 600, kept by the package when you
edit them). `HBBS_ARGS` and `HBBR_ARGS` replace the arguments of the program; the other lines are environment
variables:

```sh
# /etc/default/sctgdesk-hbbs
HBBS_ARGS=-r relay.example.com -k <your-key> --logged-in-only --api-port=21113
OAUTH2_CREATE_USER=1
```

then `sudo systemctl restart rustdesk-hbbs`. The key is in this file, not in the unit, so keep it at mode 600: the
units and their drop-ins in `/etc/systemd/system` are readable by every user of the machine. For more than options
(a dedicated user, other limits) use `sudo systemctl edit rustdesk-hbbs`, which survives upgrades. The units run as
root, like the former packages; to run as a dedicated user, create it, give it the two directories and set `User=`
and `Group=`. The configuration files named in `Environment=` (`oauth2.toml`, `s3config.toml`) are relative to
`WorkingDirectory=/var/lib/rustdesk-server/`.

### Archives (Windows, macOS, Linux)

Download your platform archive from the [server releases](https://github.com/tony-cloud/rustdesk-server/releases), check it against `SHA256SUMS-*`, unpack it in the directory that
will hold the data and run `hbbr` and `hbbs -r <relay>` from there. On Windows, the programs run as services
themselves (`--windows-service`, created with `sc.exe`): see [On Windows](windows.md); open the ports in the Windows firewall. The macOS binaries are not signed
or notarized: Gatekeeper asks for confirmation (`xattr -d com.apple.quarantine <file>`).

### Docker and Kubernetes

Build the local image with `docker compose up --build -d`. The image keeps its data in `/usr/local/share/sctgdesk`: mount a volume there or
the key pair is lost with the container. `kubernetes/example.yaml` and `deploy/helm/sctgdesk` are starting points,
not tested recipes.

## The key pair

Clients encrypt their traffic to the key of `hbbs`. On the first start, `hbbs` creates `id_ed25519` and
`id_ed25519.pub` if they are missing; the content of the `.pub` file is the key you give to clients. To prepare a
pair yourself:

```sh
rustdesk-utils genkeypair
rustdesk-utils validatekeypair <public key> <secret key>
```

Write the two lines in `id_ed25519.pub` and `id_ed25519` (mode 600) in the data directory of **both** `hbbs` and
`hbbr`, or pass `-k <public key>` to both. **Back up `id_ed25519`**: if it changes, every client has to be configured
again. Never publish it, nor put it in a repository or an image.

## Ports and firewall

Open 21114-21119 (TCP) and 21116 (UDP) towards the Internet, or only 21115-21117 and 21116/UDP if you serve the
console and the web client through a reverse proxy on 443 (next section). Direct peer-to-peer connections need UDP;
`ALWAYS_USE_RELAY=Y` disables them if you prefer every session to go through your relay.

Check from another machine: `rustdesk-utils doctor <your server>`.

## TLS reverse proxy

The embedded API server speaks plain HTTP and has no protection against abuse. Browsers need **TLS** for the web
console and for the web client's WebSockets. Put a reverse proxy in front: it terminates TLS and forwards to
`hbbs` (API, 21114 or the `--api-port` you chose), 21118 (rendezvous WebSocket) and 21119 (relay WebSocket).

The web client (built by [custom builds](custom-builds.md#the-web-client)) talks to `wss://<rendezvous>:21120`
and `wss://<rendezvous>:21121`, so the proxy listens there. This HAProxy configuration is the one used in production,
as an example; adapt names, certificates and addresses:

```haproxy
global
    log /dev/log    local0
    chroot /var/lib/haproxy
    stats socket /run/haproxy/admin.sock mode 660 level admin expose-fd listeners
    user haproxy
    group haproxy
    daemon

defaults
    log global
    retries 2
    timeout connect 3000ms
    timeout server 5000ms
    timeout client 5000ms

frontend hbbs_wss
    bind 0.0.0.0:21120 ssl crt /etc/haproxy/hbb.pem
    default_backend hbbs_wss_backend

frontend hbbs_api_443
    mode http
    option forwardfor
    bind 0.0.0.0:443 ssl crt /etc/haproxy/api.pem
    http-request set-header X-Forwarded-Proto https
    filter compression
    compression algo gzip
    compression type text/css text/html text/javascript application/javascript text/plain text/xml application/json
    compression offload
    default_backend hbbs_api_backend

frontend hbbr_wss
    bind 0.0.0.0:21121 ssl crt /etc/haproxy/hbb.pem
    default_backend hbbr_wss_backend

backend hbbs_api_backend
    mode http
    server srv_main 127.0.0.1:21113     # hbbs --api-port=21113

backend hbbs_wss_backend
    server srv_main 127.0.0.1:21118

backend hbbr_wss_backend
    server srv_main 127.0.0.1:21119
```

Here `hbbs` is started with `--api-port=21113` so that the proxy can own 21114 and 443; the API is then not reachable
without TLS from outside, as long as the firewall does not open 21113. The timeouts above are short: raise
`timeout client` and `timeout server` if WebSocket sessions are cut. `hbbs` does not log the WebSocket rendezvous
requests, so look at the proxy's log when a web client cannot connect.

OIDC login builds its callback from the host the client used (`<host>/api/oidc/callback`), so the proxy has to pass
the `Host` header and `X-Forwarded-Proto` unchanged.

## Only logged-in users can control

`--logged-in-only` (`LOGGED_IN_ONLY=Y`) makes `hbbs` call `POST /api/currentUser` of its own API with the token the
client sends in its connection request. Without a token the client gets "The connection is not allowed. You have not
logged in."; with a token the API refuses, "Your session expired."; and "login server is unreachable" if the API does
not answer. The API must therefore be reachable by `hbbs` on the `--api-port` it was given.

The server stores a token hash for each session for 90 days and checks it on each request. Restarting `hbbs`
preserves valid sessions. Disabling or deleting an account, changing its password or privileges, or selecting
**Sign out all devices** revokes its sessions.

## Users, groups and the console

Set `RUSTDESK_ADMIN_PASSWORD_FILE` or `RUSTDESK_ADMIN_PASSWORD` before first sign-in. The file takes precedence.
Choose a password with at least 12 characters and at most 72 bytes and make the file readable only by the
service account. Open `http://<server>:21114/` or your TLS address and sign in as `admin`. Remove the bootstrap
secret once the account is provisioned. An existing changed administrator password stays valid across upgrades.
If the legacy default password was still set, the server revokes it and its sessions. Restart with the bootstrap
secret to recover access to that account.

The console manages users, groups, devices and address books with per-user or per-group access.
See [REST API](api.md) for the service contract.

The native connect button uses `tcdesk://`. To add a web client button, set `WEB_CLIENT_URL` to a trusted HTTPS
web client. The browser client signs in separately. The console can pass a device ID through `{id}` or the
`id` query parameter. HTTP is available for loopback development.

The API permits browser requests from the configured web client's origin. Set `API_CORS_ALLOWED_ORIGINS` to a
comma-separated list of additional trusted origins when needed. The built-in console uses the API on its own origin.

## Managed settings

Set `POLICY_AUTHORITY=https://api.example.com` on `hbbs` and forward `/api/policy/v1/` through the HTTPS
reverse proxy. Use an HTTPS origin with an optional port. Serve the console over HTTPS and keep the internal
API port reachable only by the reverse proxy and internal services.

In **Managed settings**, choose Global, Device policy group or Device. Select **Inherit** to remove a
setting at the selected scope. **Publish settings** saves the policy revision and makes it available
to enrolled devices. The preview shows the source for each default and enforced value. To assign a device
to a policy group, add or load its GUID under **Devices and groups**.

### Approve automatic enrollment

The installed Windows, macOS or Linux service in a managed build requests enrollment from its built-in
HTTPS authority (`TCDESK_POLICY_AUTHORITY`). This must match `POLICY_AUTHORITY`. Let the service start
before running `--policy identity`. A pre-existing local identity can require manual enrollment.

Update the API and console together. To request a fleet password at enrollment, the device
administrator must authorize this authority before the service first starts.

Automatic approval is off by default. Only a system administrator signed in interactively can enable
**Settings > Enrollment > Automatically approve verified devices** and select **Save**. Clients can
register themselves. Enable this only if you trust newly registered clients to receive managed settings.

Saving leaves pending requests unchanged. On the next request, the server can approve a first
enrollment when the registered host and policy keys sign a fresh challenge. The server uses the
requesting host's verified TcDesk ID even if other IDs, including a legacy RustDesk ID, share the
same computer. The ID must be enabled and meet any policy group tenant restrictions. Competing
verified requests require manual review. Legacy requests without host proof still need manual
approval but do not block a verified request. Automatic approval never reactivates a revoked enrollment.

For either approval method, a fleet password at enrollment requires explicit signed authorization
from the host. Enrollment grants no tenant access. An active tenant or group policy that allows
[managed passwords v2](#roll-out-managed-password-v2) can issue a password on a later signed sync.

To review requests manually, select **IDs pending approval** in **Devices** or **Devices pending
approval** in **Managed settings > Devices and groups**.

1. As a system administrator, open **Managed settings > Device assignment and enrollment**, choose
   the device and select **Load status**. Check that the host is registered and enabled.
2. Check the platform and compare the **TcDesk ID** with **Settings > About** on the desktop or a
   trusted record. A verified request already shows the proven ID. Select **Approve enrollment**
   and review any confirmation granting system administrators access to a separate device password.
3. For a legacy request without host proof, select the ID before approving. Compare both fingerprint
   excerpts in the confirmation with **Settings > About** and **Settings > General > Managed settings**
   on the same desktop. Cancel if you cannot verify all three values.

After manual approval the service enrolls and applies signed settings on its next successful poll. Use
**Load status** to check the received revision and last sync. The desktop keeps the last verified
settings offline. Permission changes apply to new connections. Startup settings require a restart.

The server accepts up to four requests per device GUID. A pending request expires 24 hours after
the last proof from that key. An approval is valid for 24 hours. Use **Cancel approval** before
enrollment or **Revoke enrollment** afterwards. If the enrollment reply is lost, the same key can recover
it until the first successful sync or revocation if the request still matches the approval.

If the device administrator withdraws password authorization before the service redeems an approval,
a settings-only request cannot use that approval. Cancel it or wait for it to expire and approve the
new request. If the server already enrolled the device but the reply was lost, revoke that enrollment
before approving a replacement. A device that completed enrollment keeps its managed settings.

### Recover an enrollment or resolve a VM conflict

Update `hbbs`, the policy API and the console together before enabling recovery on clients. Use the
same persistent registration and policy database, HTTPS authority and signing key. Forward the full
`/api/policy/v1/` path, including `/recover` and device recovery decisions. Back up the database and
[both policy keys](#check-delivery-and-protect-signing-keys) together before upgrading.

For a move, shut down the original and prevent it from restarting. Start the installed service and
desktop on the destination. Ordinary enrollment and sync require no recovery command. An OS
administrator can queue `TcDesk --policy recover` if needed and check `TcDesk --policy status`.
The host and policy keys must sign a fresh challenge. Recovery requires an active enrollment on the
same platform, a matching GUID and an enabled registration with compatible team assignments.
The server can restore a trusted host automatically or rotate its missing policy key. A change of
host key or a legacy enrollment without a verified host binding can require review.

Each participating service renews a 90-second lease through automatic sync. A restart can briefly
look like a second instance. Allow the lease to expire and the service to poll again. Manual sync
and older clients without an instance ID cannot establish ownership. A **Pending** request expires
after 24 hours. If the original checks in again during the overlap, the resulting **Conflict** stays
open until an administrator resolves it. A lease cannot distinguish two offline disk copies.

Sign in interactively as an active system administrator. In **Device assignment and enrollment**,
load the device status and review **Enrollment recovery**. On the requesting VM, use the copy button
beside **Recovery request ID** in **Managed settings**. Compare it with the ID under **Requesting device**
in the console. No typing is required. Verify the platform, TcDesk ID and both fingerprints through
a trusted channel. Full clones can share identical keys, so check both VMs' power states in the
hypervisor before deciding. Reload status if the
revision or registration changed, the request expired or the requesting service restarted.

* Choose **Replace existing device** only if the original will remain offline. Wait for any other
  instance's lease to expire and reload status. Replacement keeps the device policy assignment,
  authorizes the requesting host and revokes the old enrollment and associated password grants.
  Confirm the new service syncs and reports the expected revision before granting access again.
* Choose **Register as new device** to keep the original enrollment. This decision does not reset
  the copy remotely. On the isolated copy only, an OS administrator must back up all profiles and
  machine state securely, stop the installed service and close every TcDesk process before running
  `TcDesk --register-as-new` alone. It erases local host and policy keys, IDs, saved credentials,
  cached policy and profile data. Start the service first, verify the new ID and GUID and approve
  its separate enrollment. For templates use the same precautions with `TcDesk --prepare-image`,
  then shut down and capture before the service starts. Use standard local profiles and a build
  without a preset remote password.
* Choose **Reject** for an unexpected request. Keep the suspect VM isolated. Rejection leaves the
  original enrollment active. Rejection and independent registration decisions last 24 hours for
  the requesting instance. Neither prevents a new request from a restarted service.

Review the recovery audit entries and record the old and new enrollment references, policy revision,
component versions and backup time in the rollout log. No decision wipes an offline VM. Before
rollback, isolate old snapshots and reconcile replacements, revocations and password changes since
the backup. Restoring an older database can undo those decisions. A client with a newer verified
policy can reject the older revision. Keep retired machines offline even after a successful restore.

### Enroll manually with a ticket

Use this procedure for a build without a built-in authority or an existing manual identity. Cancel any
outstanding approval first. Issuing a ticket removes all unapproved requests for this device.

1. On the installed device, the local administrator runs the elevated `--policy identity` command and
   checks the GUID, policy public key and fingerprint. Obtain these values directly from that administrator.
2. In **Devices and groups**, load the GUID and enter the verified policy public key and fingerprint.
   Issue a ticket and give it to the local administrator through a protected channel. The ticket expires
   after ten minutes.
3. The local administrator runs the elevated `--policy enroll https://api.example.com` command and
   supplies the ticket at the prompt. Reload the device status in the console to see its received revision.

### Check delivery and protect signing keys

The device policy preview shows sources reported for that revision, including settings the device build
cannot apply. The delivery status shows partial support when the device acknowledges such a revision.
The desktop sends one source label per observed setting. An acknowledgement without source
observations clears the displayed report.
A revoked device can still retrieve and acknowledge its signed revocation while the original HTTPS
origin and signing key remain available.

On Unix the API generates the signing key `policy_ed25519` and a separate `policy_device_password_key`
next to its SQLite database, each with mode `0600`. Keep both keys and the database on the API's persistent,
service-protected volume. Back them up together through the host or volume backup and restore their original
permissions. The console's backup download omits both keys. On a non-Unix API host, provision a different
32-byte random seed in each file and restrict access to the API account.
The API keeps existing enrollment authority pinned to its original signing key and origin. A change to either
requires local administrator re-enrollment. A missing key on a server with enrollment history disables delivery
until the original key is restored or a new key is provisioned by the server operator.

The database pins the SHA-256 fingerprint of the device password key. A missing or mismatched key
prevents password issuance, renewal and reveal until the original key is restored. Other policy delivery
continues with the signing key.

### Managed device passwords

#### Troubleshoot managed passwords in the console

Sign in as a system administrator over HTTPS and check the device list. A successful settings
sync alone does not confirm password delivery.

* **No verified host ID**. An older enrollment can lack a verified binding, especially when several
  registered IDs share a GUID. In **Managed settings** > **Devices and groups**, select the device
  and choose **Verify host**. Select the exact **Registered host ID** and check its fingerprint
  against a trusted record. If either is uncertain, stop. Choose **Request verification** and
  confirm. The installed TcDesk 1.5.11 service automatically signs a challenge with both the host
  and enrollment keys. After the next sync, choose **Load status** and check for **Host verified**.
  This keeps the existing enrollment and requires no command on the host. Verification alone grants
  no access.
* **Password not issued**. After binding, open **Managed settings** > **Managed passwords** and
  check the host's effective policy. An active policy group or tenant must explicitly **Allow**
  managed passwords. **Deny** in either active scope takes precedence. If authorized to change
  the policy, select the intended scope, choose **Allow** and **Activate this scope**, then use
  **Preview changes**. Verify the affected hosts, deadlines and revocations before choosing
  **Apply active policy**.
* **Awaiting host confirmation**. Wait for the first acknowledgment before using **Show password**.
  When available, **Show unconfirmed password** displays a separate candidate. The host may
  still be using the previous password.
* **Rotation pending**. Compare **Rotation due**, last contact and the last confirmed password version.
  **Rotate password** preserves remembered access and open sessions. The host switches when it applies
  the signed replacement. If the acknowledgment is delayed, the console can still show the previous
  password after it stops working. Refresh after the next sync.

#### Roll out managed password v2

Upgrade the API and console together, then the installed hosts and controllers. The migration preserves
the current password if its delivery was acknowledged. If an older server already replaced it without
confirmation, wait for the host to sync. Older hosts can still enforce their previous expiry rules.
Use manual password entry with older controllers. The v1 consent requirements below still apply to
legacy grants.

The rotation date schedules replacement. The online lease lasts seven days minus five minutes and
renews during sync when at most one day remains. An upgraded v2 host can still check the installed
password locally after both dates pass. While policy allows, a signed-in system administrator or
administrator of the approved matching tenant can still reveal the last confirmed version over HTTPS.
The console masks the password by default. Use **Copy** while masked or **Show** and **Hide** to
control visibility. The console hides it after at most 30 seconds. A copied password stays on the
clipboard until overwritten. A verified owner has no additional reveal rights.

**Rotate and revoke access** revokes managed tokens, blocks renewal of existing online managed
sessions and clears the previous confirmation. It leaves personal passwords and personal tokens
alone. To prevent new managed grants, activate **Deny**. A disconnected host can keep accepting
its installed password until it applies a replacement or disable order. To block it immediately,
an OS administrator can run `tcdesk --policy disable-device-password` on that host while offline.
Check the host’s status and sync after reconnecting.

#### Authorize automatic account login

For a verified host with a confirmed password, enabled access and a valid online lease, supported
clients can connect by ID using a signed-in account. System administrators and administrators of the
approved matching tenant qualify. To authorize the host’s assigned same-tenant account, sign in as
a system administrator, open **Managed settings** > **Managed passwords**, independently check
the account holder and device ownership, then choose **Verify owner**. Use **Revoke owner access**
to withdraw this permission. Assignment or address-book membership alone does not qualify.

The server issues a grant for one login attempt, valid for at most 30 seconds. It checks the sign-in
and permissions again on renewal. Sessions request renewal every minute and end on denial or within
five minutes of the last authorization during an outage. Host approval and MFA still apply. This
flow creates no remembered token. Revoking remembered tokens alone leaves account eligibility intact.

Upgrade the server, host and controller together to tolerate a clock difference of up to 10 minutes
in either direction between each device and the server. Managed access checks allow another 30 seconds
for transit. Grant and renewal deadlines stay the same. Keep clocks synchronized for TLS certificate
checks. Desktop 1.5.12 can report a generic rejection if an online check fails after a local password
match. Check connectivity and clocks before rotating the password.

#### Legacy password setup and manual grants

Serve the API and console over HTTPS. Automatic password setup is off by default. Before the first
automatic enrollment attempt, the device administrator can set `ManagedDevicePasswordAuthority` to
the exact HTTPS origin in `POLICY_AUTHORITY`, without a trailing slash. Use a 64-bit Windows
`REG_SZ` under `HKLM\Software\Policies\TonyCloud\TcDesk`, a forced macOS string in
`org.tonycloud.tcdesk`, or a root-owned Linux file `/etc/tcdesk/managed-device-password-authority`
containing the origin. On Linux only root may write the file and its parent directories.

Only verified requests with this authorization can include password setup in the approval.
The service requests a separate password after enrollment. Only system administrators can view it.
Removing the machine policy stops fleet password logins and the service clears the grant at the next
sync. Adding the policy to an existing enrollment does not grant access.

For a manual grant after enrollment, start the installed desktop host and run
`--policy enable-device-password` as a local administrator. This gives system administrators access
to the password. To include administrators of the device's current tenant, supply its UUID as
`--policy enable-device-password <tenant-guid>`. Signing in or assigning a device alone grants no access.
An interactive administrator can reveal the password in the console's device list. The API audits each
successful reveal. API keys cannot reveal passwords.

Each enable rotates the password. The enrolled desktop renews it during policy sync and can use the
last signed password offline for seven days minus five minutes. The five-minute margin allows for
clock differences within the client's seven-day limit. Run `--policy disable-device-password` on the host
to remove it locally and request removal at the API. Revoking enrollment or changing the registered
device ID, key, machine identity or tenant stops server renewal and reveal. An offline host may accept
the prior password until it syncs or the signed lease expires.

## Login with OpenID Connect and OAuth2

Providers are listed in a TOML file (`oauth2.toml` is a commented example) named by `OAUTH2_CONFIG_FILE`:

```toml
[[provider]]
provider = "Github"                       # Github, Gitlab, Google, Facebook, or Custom for any OIDC server (Dex...)
authorization_url = "https://github.com/login/oauth/authorize"
token_exchange_url = "https://github.com/login/oauth/access_token"
app_id = "<client id>"
app_secret = "<client secret>"
scope = "read:user"
op_auth_string = "oidc/github"            # what the client shows and sends
op = "github"
```

Register an application with the provider; its **redirect (callback) URL** is
`https://<your API host>/api/oidc/callback`. The server binds a new federated account to the provider and subject. Set `OAUTH2_CREATE_USER=1` to
enable these accounts at their first sign-in. Otherwise an administrator enables the account after it appears.
If the proposed name matches an existing account, ask an administrator to rename the existing account before
signing in with the provider. Older deployments did not record a stable binding. Their existing users can sign
in with local credentials if configured, and a provider sign-in creates a separate account under an available
name. Keep the provider file readable only by the service account.

## Software updates of your clients

The server reports the companion client version paired with this release. Its download page is the
[client releases](https://github.com/tony-cloud/rustdesk/releases). Optionally set `S3CONFIG_FILE` for
operator-owned signed platform download links. The configuration contains bucket credentials.

### Health probes

- `hbbs`: `GET /livez` (the process answers) and `GET /readyz` (200 when the database answers, 503 otherwise) on the API
  port (21114), without authentication.
- `hbbr`: set `HEALTH_PORT` to a free port; `GET /livez` and `GET /readyz` (200 when the relay port accepts a TCP
  connection) are then answered there. Off by default.

In Kubernetes: `livenessProbe` on `/livez`, `readinessProbe` on `/readyz`. The Helm chart sets them with
`--set probes.enabled=true` (off by default: they exist in the images of this repository, not in the upstream image the
chart still defaults to). Keep `HEALTH_PORT` and the API port off the
internet.

## Backup, upgrade, rollback

Browsers that cached the previous console may need one hard refresh after the upgrade. Subsequent console
loads revalidate the HTML entry point against the server.

The API and rendezvous server share one database. When upgrading a deployment that used a separate peer database,
keep backups of both files. Set `DB_URL` to the database holding your API accounts and address books, or keep it at
`db_v2.sqlite3` in the data directory. Devices repopulate their registration when they reconnect.


Back up `id_ed25519`, `id_ed25519.pub`, `secret_key.txt`, `oauth2.toml`, `s3config.toml` and the database (the packages also copy them to `/var/backups/sctgdesk-server/` at each install, but that is on the same disk). Use SQLite's own backup, which
is safe while `hbbs` runs:

```sh
sqlite3 /var/lib/rustdesk-server/db_v2.sqlite3 ".backup '/root/backup/db_v2.sqlite3'"
cp -p /usr/bin/hbbs /usr/bin/hbbr /root/backup/
```

### Download a backup

With `--allow-remote-backup` (or `ALLOW_REMOTE_BACKUP=Y`, in `/etc/default/sctgdesk-hbbs` for the packages) `hbbs`
lets an **administrator** download a backup, from the console (page **Backup**) or with the API:

```sh
TOKEN=$(curl -s https://api.example.com/api/login -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"...","id":"","uuid":""}' | jq -r .access_token)
curl -fo backup.tar.gz -H "Authorization: Bearer $TOKEN" https://api.example.com/api/backup
```

The archive holds a consistent copy of the database (taken while `hbbs` runs, no `-wal` file to add), `oauth2.toml`,
`s3config.toml`, `id_ed25519`, `id_ed25519.pub`, `secret_key.txt` (the files that exist) and a `MANIFEST.txt`. To
restore, stop `hbbs` and `hbbr`, unpack the files in the data directory (mode 600, and no old `db_v2.sqlite3-wal`
or `-shm` next to the database) and start them.

- It is **off by default**: without the flag the endpoint answers 404, even to an administrator. A plain user, or
  no token, gets 401.
- **The archive holds the private key and the secrets of the server**: an administrator who downloads it can
  impersonate the server. Only enable it if you trust every administrator, serve the API over TLS (a reverse proxy),
  and keep the archives encrypted. Each download is logged at warning level with the name of the administrator.
- The files are those of the working directory of `hbbs` (`OAUTH2_CONFIG_FILE` and `S3CONFIG_FILE` are followed).
  With `ROCKET_SECRET_KEY` set there is no `secret_key.txt`. It does not include `hbbr`'s own files.

Upgrade with the packages, or replace the binaries and restart:

```sh
install -m755 hbbs-new /usr/bin/hbbs && systemctl restart rustdesk-hbbs
```

The schema changes of the database are migrations applied by `hbbs` at start; a new table stays in place if you go
back, so **rolling back the binary is enough** unless a release note says otherwise:

```sh
install -m755 /root/backup/hbbs /usr/bin/hbbs && systemctl restart rustdesk-hbbs
```

After an upgrade: `hbbs --version`, the console loads, an official client connects, and with `--logged-in-only` a
logged-in client connects and a logged-out one is refused. The [key exchange check](testing.md) lists what to try
with a released official client.

## Troubleshooting

| Symptom | Look at |
|---|---|
| clients say "key mismatch" or never connect | the key in the client is not the content of `id_ed25519.pub`; `hbbs` and `hbbr` use different keys or `-k` values |
| only the relayed connection works | UDP 21116 is not open, or `ALWAYS_USE_RELAY=Y` |
| "You have not logged in." | the client has no token: it must log in (a web client needs the account of the API server of its own build) |
| "Your session expired." | the token is unknown to the API server: log in again; check that `--api-port` matches the API |
| web client cannot connect | the proxy's log; certificates; 21120 and 21121 open; the `Host` header |
| nothing in `hbbs`'s log | set `RUST_LOG=debug`; the WebSocket rendezvous requests are not logged by `hbbs` |

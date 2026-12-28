# Server releases

The fork version in the root `Cargo.toml` matches the GitHub release tag with a leading `v`. Version
`1.1.16-tony.1` incorporates upstream SCTGDesk Server `sctg-v1.1.16-sctg.11`. The companion client has its
own [release history](https://github.com/tony-cloud/rustdesk/releases).

Version `1.1.16-tony.2` adds per-device passwords with signed enrollment consent and audited
administrator access. The update panel shows the server architecture and matching ZIP.

Version `1.1.16-tony.3` adds automatic enrollment by host ID, one-time managed connections and
tenant branding. The client update endpoint advertises TcDesk `1.5.15`.

## Build and publish

Dispatch **Server release** from the reviewed branch in `tony-cloud/rustdesk-server` with **publish** disabled
to check the build matrices. Once they pass, create the matching Git tag at the tested commit. Dispatch the
workflow again from that tag with **publish** enabled. It verifies the tag, builds its commit and uploads
the artifacts to a draft GitHub release. Review the release notes, checksums and asset inventory before
publishing the draft.

The workflow produces static Linux tar archives and deb, rpm and OpenWrt packages, plus Windows and macOS
archives. Each release build compiles the web console and API documentation from the committed npm locks
and embeds them in the server binary. Each platform bundle includes the server, relay and command-line
utilities. When the `UPDATE_SIGNING_KEY` secret is configured, the publish job also produces signed
self-update ZIP bundles (`rustdesk-server-update-<target>.zip`, `.manifest.json`, `.sig`, and `VERSION`).
Otherwise, sign the six release archives offline with `scripts/build_update_zip.py --from-release-dir`
and attach the resulting bundles and metadata to the draft before publishing.
See [deployment](deployment.md) and [self-updates](self-update.md) for the install and in-place upgrade behavior.

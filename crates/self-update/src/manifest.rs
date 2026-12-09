//! Signed release manifest, platform target mapping, and verified bundle extraction.

use crate::{trust, version::ServerVersion, zip::ZipEntries};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub const MAX_BINARY_BYTES: u64 = 128 * 1024 * 1024;
pub const MAX_ZIP_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_MANIFEST_BYTES: u64 = 16 * 1024;
pub const MAX_SIGNATURE_BYTES: u64 = 1024;
pub const MAX_VERSION_BYTES: u64 = 128;

pub const MANAGED_BINARY_NAMES: &[&str] = &["hbbs", "hbbr", "rustdesk-utils"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BinarySpec {
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub version: String,
    pub channel: String,
    pub target: String,
    pub binaries: BTreeMap<String, BinarySpec>,
}

#[derive(Debug, Clone)]
pub struct Release {
    pub version: String,
    pub channel: String,
    pub target: String,
    pub asset_name: String,
    pub asset_id: Option<i64>,
    pub asset_size: Option<u64>,
    pub binaries: BTreeMap<String, BinarySpec>,
    pub manifest: Vec<u8>,
    pub signature: Vec<u8>,
    pub public_key: String,
}

#[derive(Debug, Clone)]
pub struct VerifiedBundle {
    pub release: Release,
    /// Map from platform binary filename (e.g. `hbbs` or `hbbs.exe`) to verified raw bytes.
    pub binaries: BTreeMap<String, Vec<u8>>,
}

/// Maps `(os, arch)` to the canonical update target label.
pub fn target_for_platform(os: &str, arch: &str) -> Result<&'static str, &'static str> {
    match (os, arch) {
        ("linux", "x86_64") => Ok("linux-amd64"),
        ("linux", "aarch64") => Ok("linux-arm64"),
        ("linux", "arm") => Ok("linux-armv7"),
        ("windows", "x86_64") => Ok("windows-x86_64"),
        ("windows", "aarch64") => Ok("windows-aarch64"),
        ("macos", "x86_64") => Ok("macos-x86_64"),
        ("macos", "aarch64") => Ok("macos-aarch64"),
        _ => Err("unsupported_target"),
    }
}

pub fn current_target() -> Result<&'static str, &'static str> {
    target_for_platform(std::env::consts::OS, std::env::consts::ARCH)
}

pub fn bundle_asset_name(target: &str) -> String {
    format!("rustdesk-server-update-{target}.zip")
}

pub fn binary_filename(base: &str, target: &str) -> String {
    if target.starts_with("windows-") {
        format!("{base}.exe")
    } else {
        base.to_string()
    }
}

pub fn expected_binary_filenames(target: &str) -> Vec<String> {
    MANAGED_BINARY_NAMES
        .iter()
        .map(|name| binary_filename(name, target))
        .collect()
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    hex::encode(digest)
}

pub fn verify_manifest(
    manifest_bytes: &[u8],
    signature_bytes: &[u8],
    expected_target: &str,
) -> Result<Release, &'static str> {
    verify_manifest_with_key(
        trust::UPDATE_PUBLIC_KEY,
        manifest_bytes,
        signature_bytes,
        expected_target,
    )
}

pub fn verify_manifest_with_key(
    public_key: &str,
    manifest_bytes: &[u8],
    signature_bytes: &[u8],
    expected_target: &str,
) -> Result<Release, &'static str> {
    if manifest_bytes.len() as u64 > MAX_MANIFEST_BYTES
        || signature_bytes.len() as u64 > MAX_SIGNATURE_BYTES
    {
        return Err("manifest_invalid");
    }
    trust::verify_with_key(public_key, manifest_bytes, signature_bytes)?;

    let m: Manifest = serde_json::from_slice(manifest_bytes).map_err(|_| "manifest_invalid")?;
    let parsed_ver = ServerVersion::parse(&m.version).ok_or("manifest_invalid")?;
    if m.version != parsed_ver.canonical() {
        return Err("manifest_invalid");
    }
    if m.channel != "stable" && m.channel != "dev" {
        return Err("manifest_invalid");
    }
    if m.channel == "stable" && parsed_ver.is_dev() {
        return Err("manifest_invalid");
    }
    if m.target != expected_target {
        return Err("target_mismatch");
    }

    let expected_names = expected_binary_filenames(expected_target);
    if m.binaries.len() != expected_names.len() {
        return Err("manifest_invalid");
    }
    for name in &expected_names {
        let Some(spec) = m.binaries.get(name) else {
            return Err("manifest_invalid");
        };
        if spec.size == 0
            || spec.size > MAX_BINARY_BYTES
            || spec.sha256.len() != 64
            || !spec.sha256.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err("manifest_invalid");
        }
    }

    let mut normalized_bins = BTreeMap::new();
    for (k, v) in m.binaries {
        normalized_bins.insert(
            k,
            BinarySpec {
                sha256: v.sha256.to_ascii_lowercase(),
                size: v.size,
            },
        );
    }

    Ok(Release {
        version: m.version,
        channel: m.channel,
        target: m.target.clone(),
        asset_name: bundle_asset_name(&m.target),
        asset_id: None,
        asset_size: None,
        binaries: normalized_bins,
        manifest: manifest_bytes.to_vec(),
        signature: signature_bytes.to_vec(),
        public_key: public_key.to_string(),
    })
}

pub fn verify_release(release: &Release) -> Result<(), &'static str> {
    let checked = verify_manifest_with_key(
        &release.public_key,
        &release.manifest,
        &release.signature,
        &release.target,
    )?;
    if checked.version != release.version
        || checked.channel != release.channel
        || checked.target != release.target
        || checked.binaries != release.binaries
    {
        return Err("invalid_release");
    }
    Ok(())
}

/// Parses and cryptographically verifies a signed update ZIP bundle.
///
/// If `expected_release` is provided (from a prior GitHub manifest check), the ZIP's
/// embedded manifest and signature must match it byte-for-byte.
pub fn parse_and_verify_zip(
    zip_bytes: &[u8],
    expected_target: &str,
    public_key: &str,
    expected_release: Option<&Release>,
) -> Result<VerifiedBundle, &'static str> {
    verify_zip(
        zip_bytes,
        expected_target,
        public_key,
        expected_release,
        None,
    )
}

pub(crate) fn verify_dev_upload(
    zip_bytes: &[u8],
    expected_target: &str,
    public_key: &str,
) -> Result<VerifiedBundle, &'static str> {
    verify_zip(zip_bytes, expected_target, public_key, None, Some("dev"))
}

fn verify_zip(
    zip_bytes: &[u8],
    expected_target: &str,
    public_key: &str,
    expected_release: Option<&Release>,
    required_channel: Option<&str>,
) -> Result<VerifiedBundle, &'static str> {
    if zip_bytes.len() as u64 > MAX_ZIP_BYTES {
        return Err("payload_too_large");
    }
    let entries = ZipEntries::parse(zip_bytes, MANAGED_BINARY_NAMES.len() + 3)?;
    let manifest_bytes = entries.extract("manifest.json", MAX_MANIFEST_BYTES)?;
    let sig_bytes = entries.extract("manifest.sig", MAX_SIGNATURE_BYTES)?;
    let version_bytes = entries.extract("VERSION", MAX_VERSION_BYTES)?;

    let release =
        verify_manifest_with_key(public_key, &manifest_bytes, &sig_bytes, expected_target)?;

    if required_channel.is_some_and(|channel| release.channel != channel) {
        return Err("dev_channel_required");
    }
    if let Some(expected) = expected_release {
        if expected.manifest != manifest_bytes || expected.signature != sig_bytes {
            return Err("checksum_mismatch");
        }
    }

    let version_text = std::str::from_utf8(&version_bytes)
        .map_err(|_| "version_mismatch")?
        .trim();
    if version_text != release.version {
        return Err("version_mismatch");
    }

    for (name, spec) in &release.binaries {
        if entries.size(name)? != spec.size {
            return Err("hash_mismatch");
        }
    }
    let mut binaries = BTreeMap::new();
    for (name, spec) in &release.binaries {
        let data = entries.extract(name, spec.size)?;
        if sha256_hex(&data) != spec.sha256 {
            return Err("hash_mismatch");
        }
        binaries.insert(name.clone(), data);
    }

    Ok(VerifiedBundle { release, binaries })
}

#[cfg(test)]
pub(crate) fn build_signed_test_bundle(
    seed: &sodiumoxide::crypto::sign::Seed,
    version: &str,
    channel: &str,
    target: &str,
    hbbs: &[u8],
    hbbr: &[u8],
    utils: &[u8],
) -> (String, Vec<u8>, Vec<u8>, Vec<u8>) {
    let hbbs_name = binary_filename("hbbs", target);
    let hbbr_name = binary_filename("hbbr", target);
    let utils_name = binary_filename("rustdesk-utils", target);

    let mut binaries = BTreeMap::new();
    binaries.insert(
        hbbs_name.clone(),
        BinarySpec {
            sha256: sha256_hex(hbbs),
            size: hbbs.len() as u64,
        },
    );
    binaries.insert(
        hbbr_name.clone(),
        BinarySpec {
            sha256: sha256_hex(hbbr),
            size: hbbr.len() as u64,
        },
    );
    binaries.insert(
        utils_name.clone(),
        BinarySpec {
            sha256: sha256_hex(utils),
            size: utils.len() as u64,
        },
    );
    let manifest = Manifest {
        version: version.to_string(),
        channel: channel.to_string(),
        target: target.to_string(),
        binaries,
    };
    let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
    let (pk_b64, sig_bytes) = trust::sign_for_test(seed, &manifest_bytes);
    let version_bytes = format!("{version}\n").into_bytes();
    let zip = crate::zip::build_zip(&[
        (&hbbs_name, hbbs),
        (&hbbr_name, hbbr),
        (&utils_name, utils),
        ("VERSION", &version_bytes),
        ("manifest.json", &manifest_bytes),
        ("manifest.sig", &sig_bytes),
    ]);
    (pk_b64, manifest_bytes, sig_bytes, zip)
}

#[cfg(test)]
mod tests {
    use super::*;
    use sodiumoxide::crypto::sign::Seed;

    #[test]
    fn verifies_signed_zip_and_rejects_mismatch() {
        let seed = Seed([11u8; 32]);
        let (pk, manifest, sig, zip) = build_signed_test_bundle(
            &seed,
            "v1.1.16-tony.2-dev.20261207120000.gabcdef012345",
            "dev",
            "linux-amd64",
            b"hbbs-bin",
            b"hbbr-bin",
            b"utils-bin",
        );

        let checked = verify_manifest_with_key(&pk, &manifest, &sig, "linux-amd64").unwrap();
        let bundle = parse_and_verify_zip(&zip, "linux-amd64", &pk, Some(&checked)).unwrap();
        assert_eq!(bundle.release.version, checked.version);
        assert_eq!(bundle.binaries["hbbs"], b"hbbs-bin");
        assert_eq!(bundle.binaries["hbbr"], b"hbbr-bin");
        assert_eq!(bundle.binaries["rustdesk-utils"], b"utils-bin");

        // Wrong target rejected
        assert_eq!(
            parse_and_verify_zip(&zip, "linux-arm64", &pk, None).unwrap_err(),
            "target_mismatch"
        );
        // Wrong key rejected
        assert_eq!(
            parse_and_verify_zip(&zip, "linux-amd64", trust::UPDATE_PUBLIC_KEY, None).unwrap_err(),
            "signature_invalid"
        );
    }

    #[test]
    fn rejects_dev_version_on_stable_manifest() {
        let seed = Seed([12u8; 32]);
        let (pk, manifest, sig, _zip) = build_signed_test_bundle(
            &seed,
            "v1.1.16-tony.2-dev.20261207120000.gabcdef012345",
            "stable",
            "linux-amd64",
            b"a",
            b"b",
            b"c",
        );
        assert_eq!(
            verify_manifest_with_key(&pk, &manifest, &sig, "linux-amd64").unwrap_err(),
            "manifest_invalid"
        );
    }

    #[test]
    fn rejects_signature_schema_and_upload_channel_before_extracting_binaries() {
        let seed = Seed([13; 32]);
        let (pk, manifest, sig, _) = build_signed_test_bundle(
            &seed,
            "v1.1.16-tony.2",
            "stable",
            "linux-amd64",
            b"a",
            b"b",
            b"c",
        );
        let zip_with_bad_binary = |manifest: &[u8], signature: &[u8]| {
            let mut zip = crate::zip::build_zip(&[
                ("hbbs", b"a"),
                ("hbbr", b"b"),
                ("rustdesk-utils", b"c"),
                ("VERSION", b"v1.1.16-tony.2\n"),
                ("manifest.json", manifest),
                ("manifest.sig", signature),
            ]);
            // A wrong central-directory CRC makes hbbs extraction fail, but leaves metadata readable.
            let central_offset =
                u32::from_le_bytes(zip[zip.len() - 6..zip.len() - 2].try_into().unwrap()) as usize;
            zip[central_offset + 16] ^= 1;
            zip
        };
        let bad_zip = zip_with_bad_binary(&manifest, &sig);
        assert_eq!(
            parse_and_verify_zip(&bad_zip, "linux-amd64", &pk, None).unwrap_err(),
            "invalid_zip"
        );
        assert_eq!(
            verify_dev_upload(&bad_zip, "linux-amd64", &pk).unwrap_err(),
            "dev_channel_required"
        );
        assert_eq!(
            parse_and_verify_zip(&bad_zip, "linux-amd64", trust::UPDATE_PUBLIC_KEY, None)
                .unwrap_err(),
            "signature_invalid"
        );
        let invalid_manifest = b"{}";
        let (_, invalid_manifest_sig) = trust::sign_for_test(&seed, invalid_manifest);
        let bad_zip = zip_with_bad_binary(invalid_manifest, &invalid_manifest_sig);
        assert_eq!(
            parse_and_verify_zip(&bad_zip, "linux-amd64", &pk, None).unwrap_err(),
            "manifest_invalid"
        );
    }
}

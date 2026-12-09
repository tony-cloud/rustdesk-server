//! Atomic multi-binary file installer, `--version` probe, and hash-verified rollback.

use crate::{
    manifest::{
        binary_filename, current_target, sha256_hex, verify_release, VerifiedBundle,
        MANAGED_BINARY_NAMES,
    },
    transaction::{
        file_hash, load_transaction, lock_transaction, save_transaction, start_rollback,
        version_file_for, write_version_file, BinaryTransaction, Transaction,
    },
    version::{normalize_version, ServerVersion},
};
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const PROBE_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone)]
pub struct FileInstaller {
    pub executable: PathBuf,
    pub current_version: String,
    pub probe_binaries: bool,
}

impl FileInstaller {
    pub fn new(executable: PathBuf, current_version: impl Into<String>) -> Self {
        Self {
            executable,
            current_version: normalize_version(&current_version.into()),
            probe_binaries: true,
        }
    }

    pub fn dir(&self) -> &Path {
        self.executable
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
    }

    /// Lists the platform filenames in `self.dir()` that this installer manages.
    /// Always includes `hbbs` (the primary executable), plus sibling `hbbr` and `rustdesk-utils`
    /// when present as regular files in the same directory.
    pub fn managed_binaries(&self) -> Vec<String> {
        let target = current_target().unwrap_or(if cfg!(windows) {
            "windows-x86_64"
        } else {
            "linux-amd64"
        });
        let primary = self
            .executable
            .file_name()
            .and_then(|n| n.to_str())
            .map(ToString::to_string)
            .unwrap_or_else(|| binary_filename("hbbs", target));
        let mut out = vec![primary.clone()];
        let dir = self.dir();
        for base in MANAGED_BINARY_NAMES {
            let name = binary_filename(base, target);
            if name == primary {
                continue;
            }
            let path = dir.join(&name);
            if fs::metadata(&path).is_ok_and(|m| m.is_file()) {
                out.push(name);
            }
        }
        out
    }

    /// Probes whether the executable directory is writable by this process.
    pub fn is_writable(&self) -> bool {
        let probe = self.dir().join(format!(
            ".server-write-probe-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&probe)
        {
            Ok(_) => {
                let _ = fs::remove_file(&probe);
                true
            }
            Err(_) => false,
        }
    }

    pub fn load_transaction(&self) -> Result<Option<Transaction>, &'static str> {
        load_transaction(&self.executable)
    }

    /// Stages, probes, and atomically replaces `hbbs` and any co-located sibling binaries.
    pub fn install(&self, bundle: &VerifiedBundle) -> Result<(), &'static str> {
        verify_release(&bundle.release)?;

        let _lock = lock_transaction(&self.executable)?;
        let mut prior = self.load_transaction()?;
        if prior
            .as_ref()
            .is_some_and(|txn| matches!(txn.state.as_str(), "prepared" | "rolling_back"))
        {
            return Err("update_busy");
        }
        if prior
            .as_ref()
            .is_some_and(|txn| txn.is_quarantined(&bundle.release.version))
        {
            return Err("version_quarantined");
        }
        if let Some(txn) = prior.as_mut().filter(|txn| txn.state == "rolled_back") {
            txn.quarantine_new_version();
        }

        let dir = self.dir();
        let managed = self.managed_binaries();
        let mut staged_paths: Vec<(String, PathBuf, String)> = Vec::with_capacity(managed.len());

        // Stage every binary onto the same filesystem and verify exact size + SHA-256.
        let stage_result = (|| -> Result<(), &'static str> {
            for name in &managed {
                let bytes = bundle.binaries.get(name).ok_or("missing_release_asset")?;
                let spec = bundle
                    .release
                    .binaries
                    .get(name)
                    .ok_or("missing_release_asset")?;
                if bytes.len() as u64 != spec.size || sha256_hex(bytes) != spec.sha256 {
                    return Err("checksum_mismatch");
                }
                let ext = if cfg!(windows) { ".exe" } else { "" };
                let staged = dir.join(format!(
                    ".server-download-{}-{}-{}{}",
                    name,
                    std::process::id(),
                    rand::random::<u64>(),
                    ext
                ));
                let mut opts = fs::OpenOptions::new();
                opts.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    opts.mode(0o755);
                }
                let mut file = opts
                    .open(&staged)
                    .map_err(|_| "install_permission_denied")?;
                if file.write_all(bytes).is_err() || file.sync_all().is_err() {
                    let _ = fs::remove_file(&staged);
                    return Err("download_failed");
                }
                drop(file);
                if file_hash(&staged).ok().as_deref() != Some(spec.sha256.as_str()) {
                    let _ = fs::remove_file(&staged);
                    return Err("checksum_mismatch");
                }
                staged_paths.push((name.clone(), staged, spec.sha256.clone()));
            }
            Ok(())
        })();

        if let Err(err) = stage_result {
            cleanup_staged(&staged_paths);
            return Err(err);
        }

        // Probe `--version` on staged hbbs and hbbr before replacing any live binary.
        if self.probe_binaries {
            for (name, staged, _) in &staged_paths {
                let stem = name.strip_suffix(".exe").unwrap_or(name);
                if stem == "hbbs" || stem == "hbbr" {
                    if let Err(err) = probe_binary_version(staged, stem, &bundle.release.version) {
                        cleanup_staged(&staged_paths);
                        return Err(err);
                    }
                }
            }
        }

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);

        let mut bin_txns = Vec::with_capacity(staged_paths.len());
        for (name, _, new_hash) in &staged_paths {
            let live = dir.join(name);
            let old_hash = match file_hash(&live) {
                Ok(h) => h,
                Err(_) => {
                    cleanup_staged(&staged_paths);
                    return Err("install_failed");
                }
            };
            bin_txns.push(BinaryTransaction {
                name: name.clone(),
                previous: format!("{name}.previous-{nanos}"),
                old_hash,
                new_hash: new_hash.clone(),
            });
        }

        let mut txn = Transaction {
            state: "prepared".to_string(),
            old_version: self.current_version.clone(),
            new_version: bundle.release.version.clone(),
            manual: false,
            binaries: bin_txns,
            quarantined_versions: prior
                .as_ref()
                .map_or_else(Vec::new, |txn| txn.quarantined_versions.clone()),
        };
        if save_transaction(&self.executable, &txn).is_err() {
            cleanup_staged(&staged_paths);
            return Err("install_failed");
        }

        for ((name, staged, _), btxn) in staged_paths.iter().zip(txn.binaries.iter()) {
            let live = dir.join(name);
            let backup = dir.join(&btxn.previous);
            if swap_binary(dir, staged, &live, &backup).is_err() {
                cleanup_staged(&staged_paths);
                start_rollback(&self.executable, dir, &mut txn, false)
                    .map_err(|_| "rollback_failed")?;
                return Err("install_failed");
            }
        }

        if write_version_file(&version_file_for(&self.executable), &bundle.release.version).is_err()
        {
            start_rollback(&self.executable, dir, &mut txn, false)
                .map_err(|_| "rollback_failed")?;
            return Err("version_write_failed");
        }

        txn.state = "trial".to_string();
        if save_transaction(&self.executable, &txn).is_err() {
            start_rollback(&self.executable, dir, &mut txn, false)
                .map_err(|_| "rollback_failed")?;
            return Err("install_failed");
        }

        // Best-effort cleanup of previous backups from an older journal (may be locked on Windows).
        if let Some(prev) = &prior {
            for old_bin in &prev.binaries {
                if !txn.binaries.iter().any(|b| b.previous == old_bin.previous) {
                    let _ = fs::remove_file(dir.join(&old_bin.previous));
                }
            }
        }

        Ok(())
    }

    /// Reports the previous version available for manual rollback if the journal and all
    /// backup images are present.
    pub fn rollback_info(&self) -> Option<String> {
        let txn = self.load_transaction().ok()??;
        if !self.manual_rollback_journal(&txn) {
            return None;
        }
        let dir = self.dir();
        for bin in &txn.binaries {
            let backup = dir.join(&bin.previous);
            if !fs::metadata(&backup).is_ok_and(|m| m.is_file()) {
                return None;
            }
        }
        Some(txn.old_version)
    }

    /// Operator-requested manual rollback. Verifies live and backup hashes before touching disk.
    pub fn manual_rollback(&self) -> Result<(), &'static str> {
        let _lock = lock_transaction(&self.executable)?;
        let mut txn = self
            .load_transaction()?
            .filter(|t| self.manual_rollback_journal(t))
            .ok_or("rollback_unavailable")?;
        let dir = self.dir();
        for bin in &txn.binaries {
            let live = dir.join(&bin.name);
            if file_hash(&live).ok().as_deref() != Some(bin.new_hash.as_str()) {
                return Err("rollback_unavailable");
            }
        }
        txn.manual = true;
        start_rollback(&self.executable, dir, &mut txn, true).map_err(|_| "rollback_failed")
    }

    /// Restores the previous release if the failed child is still on trial.
    pub fn watchdog_rollback(&self) -> Result<bool, &'static str> {
        let _lock = lock_transaction(&self.executable)?;
        let mut txn = self.load_transaction()?.ok_or("rollback_failed")?;
        if txn.state != "trial" {
            return Ok(false);
        }
        txn.manual = false;
        start_rollback(&self.executable, self.dir(), &mut txn, true)
            .map_err(|_| "rollback_failed")?;
        Ok(true)
    }

    fn manual_rollback_journal(&self, txn: &Transaction) -> bool {
        (txn.state == "trial" || txn.state == "healthy")
            && !self.current_version.is_empty()
            && txn.new_version == self.current_version
            && !txn.old_version.is_empty()
    }
}

fn cleanup_staged(staged: &[(String, PathBuf, String)]) {
    for (_, path, _) in staged {
        let _ = fs::remove_file(path);
    }
}

#[cfg(not(windows))]
fn swap_binary(dir: &Path, staged: &Path, live: &Path, backup: &Path) -> io::Result<()> {
    crate::transaction::copy_synced(live, backup, false)?;
    fs::File::open(dir)?.sync_all()?;
    crate::settings::replace_file(staged, live)
}

#[cfg(windows)]
fn swap_binary(_dir: &Path, staged: &Path, live: &Path, backup: &Path) -> io::Result<()> {
    fs::rename(live, backup)?;
    if let Err(err) = fs::rename(staged, live) {
        let _ = fs::rename(backup, live);
        return Err(err);
    }
    Ok(())
}

pub fn version_output_matches(output: &str, bin_stem: &str, expected_version: &str) -> bool {
    let trimmed = output.trim();
    if trimmed.is_empty() {
        return false;
    }
    let Some(expected) = ServerVersion::parse(expected_version) else {
        return false;
    };
    let canonical = expected.canonical();
    let bare = expected.bare();
    trimmed == canonical
        || trimmed == bare
        || trimmed == format!("{bin_stem} {canonical}")
        || trimmed == format!("{bin_stem} {bare}")
}

fn probe_binary_version(
    binary: &Path,
    bin_stem: &str,
    expected_version: &str,
) -> Result<(), &'static str> {
    let mut cmd = Command::new(binary);
    cmd.arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = cmd.spawn().map_err(|_| "binary_version_mismatch")?;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if !status.success() {
                    return Err("binary_version_mismatch");
                }
                let mut buf = Vec::new();
                if let Some(mut stdout) = child.stdout.take() {
                    use std::io::Read;
                    let _ = stdout.by_ref().take(256).read_to_end(&mut buf);
                }
                let text = String::from_utf8_lossy(&buf);
                if !version_output_matches(&text, bin_stem, expected_version) {
                    return Err("binary_version_mismatch");
                }
                return Ok(());
            }
            Ok(None) => {
                if start.elapsed() > PROBE_TIMEOUT {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("binary_version_mismatch");
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("binary_version_mismatch");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{build_signed_test_bundle, parse_and_verify_zip};
    use sodiumoxide::crypto::sign::Seed;
    #[cfg(unix)]
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use tempfile::tempdir;

    #[test]
    fn matches_clap_and_plain_version_outputs() {
        assert!(version_output_matches(
            "hbbs 1.1.16-tony.2\n",
            "hbbs",
            "v1.1.16-tony.2"
        ));
        assert!(version_output_matches(
            "v1.1.16-tony.2\n",
            "hbbs",
            "v1.1.16-tony.2"
        ));
        assert!(!version_output_matches(
            "hbbs 1.1.16-tony.1\n",
            "hbbs",
            "v1.1.16-tony.2"
        ));
    }

    #[test]
    fn manual_rollback_quarantine_survives_next_install() {
        let dir = tempdir().unwrap();
        let target = current_target().unwrap();
        let hbbs_name = binary_filename("hbbs", target);
        let hbbr_name = binary_filename("hbbr", target);
        let utils_name = binary_filename("rustdesk-utils", target);

        let hbbs_path = dir.path().join(&hbbs_name);
        let hbbr_path = dir.path().join(&hbbr_name);
        let utils_path = dir.path().join(&utils_name);
        fs::write(&hbbs_path, b"old-hbbs").unwrap();
        fs::write(&hbbr_path, b"old-hbbr").unwrap();
        fs::write(&utils_path, b"old-utils").unwrap();
        #[cfg(unix)]
        let original_inode = {
            fs::set_permissions(&hbbs_path, fs::Permissions::from_mode(0o751)).unwrap();
            fs::metadata(&hbbs_path).unwrap().ino()
        };

        let seed = Seed([33u8; 32]);
        let (pk, _, _, zip) = build_signed_test_bundle(
            &seed,
            "v1.1.16-tony.3",
            "stable",
            target,
            b"new-hbbs",
            b"new-hbbr",
            b"new-utils",
        );
        let bundle = parse_and_verify_zip(&zip, target, &pk, None).unwrap();

        let mut installer = FileInstaller::new(hbbs_path.clone(), "v1.1.16-tony.1");
        installer.probe_binaries = false;
        assert_eq!(installer.managed_binaries().len(), 3);

        installer.install(&bundle).unwrap();
        #[cfg(unix)]
        {
            let txn = installer.load_transaction().unwrap().unwrap();
            let backup = dir.path().join(&txn.primary().unwrap().previous);
            let metadata = fs::metadata(backup).unwrap();
            assert_ne!(metadata.ino(), original_inode);
            assert_eq!(metadata.mode() & 0o777, 0o751);
        }
        assert_eq!(fs::read(&hbbs_path).unwrap(), b"new-hbbs");
        assert_eq!(fs::read(&hbbr_path).unwrap(), b"new-hbbr");
        assert_eq!(fs::read(&utils_path).unwrap(), b"new-utils");
        assert_eq!(
            fs::read_to_string(dir.path().join("VERSION"))
                .unwrap()
                .trim(),
            "v1.1.16-tony.3"
        );

        let running_new = FileInstaller::new(hbbs_path.clone(), "v1.1.16-tony.3");
        assert_eq!(
            running_new.rollback_info().as_deref(),
            Some("v1.1.16-tony.1")
        );

        running_new.manual_rollback().unwrap();
        assert_eq!(fs::read(&hbbs_path).unwrap(), b"old-hbbs");
        #[cfg(unix)]
        assert_eq!(fs::metadata(&hbbs_path).unwrap().mode() & 0o777, 0o751);
        assert_eq!(fs::read(&hbbr_path).unwrap(), b"old-hbbr");
        assert_eq!(fs::read(&utils_path).unwrap(), b"old-utils");

        // Re-installing the rolled-back version is quarantined.
        assert_eq!(installer.install(&bundle), Err("version_quarantined"));

        let (pk, _, _, zip) = build_signed_test_bundle(
            &seed,
            "v1.1.16-tony.2",
            "stable",
            target,
            b"v2-hbbs",
            b"v2-hbbr",
            b"v2-utils",
        );
        let v2 = parse_and_verify_zip(&zip, target, &pk, None).unwrap();
        installer.install(&v2).unwrap();
        let journal = installer.load_transaction().unwrap().unwrap();
        assert_eq!(journal.new_version, "v1.1.16-tony.2");
        assert!(journal.is_quarantined("v1.1.16-tony.3"));
        assert_eq!(installer.install(&bundle), Err("version_quarantined"));
    }

    #[cfg(unix)]
    #[test]
    fn probes_real_version_script_before_swapping() {
        let dir = tempdir().unwrap();
        let target = current_target().unwrap();
        let hbbs_path = dir.path().join("hbbs");
        let hbbr_path = dir.path().join("hbbr");
        fs::write(&hbbs_path, b"#!/bin/sh\necho 'hbbs 1.1.16-tony.1'\n").unwrap();
        fs::write(&hbbr_path, b"#!/bin/sh\necho 'hbbr 1.1.16-tony.1'\n").unwrap();

        let seed = Seed([44u8; 32]);
        let bad_script = b"#!/bin/sh\necho 'hbbs 1.1.16-tony.99'\n";
        let good_hbbs = b"#!/bin/sh\necho 'hbbs 1.1.16-tony.2'\n";
        let good_hbbr = b"#!/bin/sh\necho 'hbbr 1.1.16-tony.2'\n";

        let (pk, _, _, bad_zip) = build_signed_test_bundle(
            &seed,
            "v1.1.16-tony.2",
            "stable",
            target,
            bad_script,
            good_hbbr,
            b"utils",
        );
        let bad_bundle = parse_and_verify_zip(&bad_zip, target, &pk, None).unwrap();
        let installer = FileInstaller::new(hbbs_path.clone(), "v1.1.16-tony.1");
        assert_eq!(
            installer.install(&bad_bundle),
            Err("binary_version_mismatch")
        );
        // Live binary must remain untouched.
        assert_eq!(
            fs::read(&hbbs_path).unwrap(),
            b"#!/bin/sh\necho 'hbbs 1.1.16-tony.1'\n"
        );

        let (pk2, _, _, good_zip) = build_signed_test_bundle(
            &seed,
            "v1.1.16-tony.2",
            "stable",
            target,
            good_hbbs,
            good_hbbr,
            b"utils",
        );
        let good_bundle = parse_and_verify_zip(&good_zip, target, &pk2, None).unwrap();
        installer.install(&good_bundle).unwrap();
        assert_eq!(fs::read(&hbbs_path).unwrap(), good_hbbs);
        assert_eq!(fs::read(&hbbr_path).unwrap(), good_hbbr);
    }
}

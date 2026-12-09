//! Durable update transaction journal (`<hbbs>.update.json`) and crash recovery.

use crate::settings::write_atomic;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

const MAX_JOURNAL_BYTES: u64 = 32 * 1024;
const MAX_QUARANTINED_VERSIONS: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryTransaction {
    /// Platform filename in the executable directory (e.g. `hbbs` or `hbbs.exe`).
    pub name: String,
    /// Unique backup filename in the same directory (`<name>.previous-<nanos>`).
    pub previous: String,
    pub old_hash: String,
    pub new_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transaction {
    /// One of `"prepared"`, `"trial"`, `"healthy"`, `"rolling_back"`, `"rolled_back"`.
    pub state: String,
    pub old_version: String,
    pub new_version: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub manual: bool,
    pub binaries: Vec<BinaryTransaction>,
    #[serde(default)]
    pub quarantined_versions: Vec<String>,
}

impl Transaction {
    pub fn primary(&self) -> Option<&BinaryTransaction> {
        self.binaries.first()
    }

    pub fn is_quarantined(&self, version: &str) -> bool {
        self.quarantined_versions.iter().any(|v| v == version)
            || (self.state == "rolled_back" && self.new_version == version)
    }

    pub(crate) fn quarantine_new_version(&mut self) {
        self.quarantined_versions.retain(|v| v != &self.new_version);
        self.quarantined_versions.push(self.new_version.clone());
        let excess = self
            .quarantined_versions
            .len()
            .saturating_sub(MAX_QUARANTINED_VERSIONS);
        self.quarantined_versions.drain(..excess);
    }
}

pub fn file_hash(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

pub fn journal_path_for(executable: &Path) -> PathBuf {
    let mut os = executable.as_os_str().to_os_string();
    os.push(".update.json");
    PathBuf::from(os)
}

/// Serializes journal changes made by the supervisor and its child.
pub(crate) fn lock_transaction(executable: &Path) -> Result<File, &'static str> {
    let mut path = executable.as_os_str().to_os_string();
    path.push(".update.lock");
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .map_err(|_| "install_permission_denied")?;
    lock.lock().map_err(|_| "install_failed")?;
    Ok(lock)
}

pub fn version_file_for(executable: &Path) -> PathBuf {
    executable
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("VERSION")
}

pub fn write_version_file(path: &Path, version: &str) -> io::Result<()> {
    let content = format!("{version}\n");
    write_atomic(path, content.as_bytes(), ".server-version-")
}

fn valid_hex_sha256(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn plain_filename(s: &str) -> bool {
    !s.is_empty() && !s.contains('/') && !s.contains('\\') && s != "." && s != ".."
}

pub fn load_transaction(executable: &Path) -> Result<Option<Transaction>, &'static str> {
    let path = journal_path_for(executable);
    let mut file = match File::open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("invalid_update_journal"),
    };
    let mut buf = Vec::new();
    file.by_ref()
        .take(MAX_JOURNAL_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|_| "invalid_update_journal")?;
    if buf.len() as u64 > MAX_JOURNAL_BYTES {
        return Err("invalid_update_journal");
    }
    let txn: Transaction = serde_json::from_slice(&buf).map_err(|_| "invalid_update_journal")?;
    if !matches!(
        txn.state.as_str(),
        "prepared" | "trial" | "healthy" | "rolling_back" | "rolled_back"
    ) {
        return Err("invalid_update_journal");
    }
    let primary_name = executable
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("invalid_update_journal")?;
    let Some(primary) = txn.binaries.first() else {
        return Err("invalid_update_journal");
    };
    if primary.name != primary_name {
        return Err("invalid_update_journal");
    }
    for bin in &txn.binaries {
        let prefix = format!("{}.previous-", bin.name);
        if !plain_filename(&bin.name)
            || !plain_filename(&bin.previous)
            || !bin.previous.starts_with(&prefix)
            || !valid_hex_sha256(&bin.old_hash)
            || !valid_hex_sha256(&bin.new_hash)
        {
            return Err("invalid_update_journal");
        }
    }
    Ok(Some(txn))
}

pub fn save_transaction(executable: &Path, txn: &Transaction) -> Result<(), &'static str> {
    let data = serde_json::to_vec(txn).map_err(|_| "install_failed")?;
    let path = journal_path_for(executable);
    write_atomic(&path, &data, ".server-journal-").map_err(|_| "install_failed")
}

/// Recovers an interrupted replacement around a crash or power loss.
pub fn recover_transaction(executable: &Path) -> Result<Option<Transaction>, &'static str> {
    let Some(txn) = load_transaction(executable)? else {
        return Ok(None);
    };
    if matches!(txn.state.as_str(), "trial" | "healthy")
        && txn
            .primary()
            .is_some_and(|bin| file_hash(executable).ok().as_deref() == Some(bin.new_hash.as_str()))
    {
        return Ok(Some(txn));
    }
    let _lock = lock_transaction(executable)?;
    let Some(mut txn) = load_transaction(executable)? else {
        return Ok(None);
    };
    let dir = executable.parent().unwrap_or_else(|| Path::new("."));
    let primary = txn.primary().ok_or("invalid_update_journal")?.clone();
    let live_hash = file_hash(executable).ok();

    if txn.state == "rolling_back" {
        let restore = binaries_to_restore(dir, &txn, false)?;
        finish_rollback(executable, dir, &mut txn, restore)?;
        return Ok(Some(txn));
    }

    if txn.state != "prepared" {
        if live_hash.as_deref() == Some(primary.new_hash.as_str()) && txn.state != "rolled_back" {
            return Ok(Some(txn));
        }
        if live_hash.as_deref() == Some(primary.old_hash.as_str()) {
            if txn.state != "rolled_back" {
                start_rollback(executable, dir, &mut txn, false)?;
            }
            return Ok(Some(txn));
        }
        if live_hash.is_some() && (txn.state == "healthy" || txn.state == "rolled_back") {
            // Finished update replaced manually by an operator: archive journal and proceed.
            let secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let journal = journal_path_for(executable);
            let mut stale_os = journal.as_os_str().to_os_string();
            stale_os.push(format!(".stale-{secs}"));
            let stale = PathBuf::from(stale_os);
            fs::rename(&journal, &stale).map_err(|_| "invalid_update_journal")?;
            log::info!(
                "update_journal_archived: {}",
                stale
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("stale")
            );
            return Ok(None);
        }
        return Err("invalid_update_journal");
    }

    // State == "prepared": check whether swap completed, never started, or was interrupted mid-way.
    let all_new = txn
        .binaries
        .iter()
        .all(|b| file_hash(&dir.join(&b.name)).ok().as_deref() == Some(b.new_hash.as_str()));
    if all_new {
        write_version_file(&version_file_for(executable), &txn.new_version)
            .map_err(|_| "version_write_failed")?;
        txn.state = "trial".to_string();
        save_transaction(executable, &txn)?;
        return Ok(Some(txn));
    }

    start_rollback(executable, dir, &mut txn, false)?;
    Ok(Some(txn))
}

pub(crate) fn start_rollback(
    executable: &Path,
    dir: &Path,
    txn: &mut Transaction,
    restore_all: bool,
) -> Result<(), &'static str> {
    let restore = binaries_to_restore(dir, txn, restore_all)?;
    txn.state = "rolling_back".to_string();
    save_transaction(executable, txn)?;
    finish_rollback(executable, dir, txn, restore)
}

fn finish_rollback(
    executable: &Path,
    dir: &Path,
    txn: &mut Transaction,
    restore: Vec<(PathBuf, PathBuf)>,
) -> Result<(), &'static str> {
    for (live, backup) in restore {
        restore_binary(dir, &live, &backup).map_err(|_| "rollback_failed")?;
    }
    write_version_file(&version_file_for(executable), &txn.old_version)
        .map_err(|_| "rollback_failed")?;
    txn.quarantine_new_version();
    txn.state = "rolled_back".to_string();
    save_transaction(executable, txn)
}

fn binaries_to_restore(
    dir: &Path,
    txn: &Transaction,
    restore_all: bool,
) -> Result<Vec<(PathBuf, PathBuf)>, &'static str> {
    let mut restore = Vec::new();
    for bin in &txn.binaries {
        let live = dir.join(&bin.name);
        if !restore_all && file_hash(&live).ok().as_deref() == Some(bin.old_hash.as_str()) {
            continue;
        }
        let backup = dir.join(&bin.previous);
        let backup_hash = file_hash(&backup).map_err(|_| "rollback_failed")?;
        if backup_hash != bin.old_hash {
            return Err("rollback_failed");
        }
        restore.push((live, backup));
    }
    Ok(restore)
}

#[cfg(not(windows))]
pub(crate) fn copy_synced(from: &Path, to: &Path, executable: bool) -> io::Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let mut source = File::open(from)?;
    let mut permissions = source.metadata()?.permissions();
    if executable {
        permissions.set_mode(permissions.mode() | 0o100);
    }
    let mut destination = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(to)?;
    let result = io::copy(&mut source, &mut destination)
        .and_then(|_| destination.set_permissions(permissions))
        .and_then(|_| destination.sync_all());
    if result.is_err() {
        let _ = fs::remove_file(to);
    }
    result
}

#[cfg(not(windows))]
fn restore_binary(dir: &Path, live: &Path, backup: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let staged = dir.join(format!(".server-restore-{}.tmp", rand::random::<u64>()));
    let linked = fs::metadata(backup)
        .ok()
        .is_some_and(|m| m.permissions().mode() & 0o100 != 0)
        && fs::hard_link(backup, &staged).is_ok();
    if !linked {
        copy_synced(backup, &staged, true)?;
    }
    if let Err(err) = crate::settings::replace_file(&staged, live) {
        let _ = fs::remove_file(staged);
        return Err(err);
    }
    Ok(())
}

#[cfg(windows)]
fn restore_binary(_dir: &Path, live: &Path, backup: &Path) -> io::Result<()> {
    if !live.exists() {
        return fs::rename(backup, live);
    }
    let mut failed = live.as_os_str().to_os_string();
    failed.push(format!(".failed-{}", rand::random::<u64>()));
    fs::rename(live, &failed)?;
    if let Err(err) = fs::rename(backup, live) {
        let _ = fs::rename(&failed, live);
        return Err(err);
    }
    let _ = fs::remove_file(failed);
    Ok(())
}

/// Returns true while a sibling `hbbs` transaction is swapping or restoring binaries.
pub fn is_swap_in_progress(dir: &Path) -> bool {
    let hbbs_name = if cfg!(windows) { "hbbs.exe" } else { "hbbs" };
    let hbbs = dir.join(hbbs_name);
    matches!(load_transaction(&hbbs), Ok(Some(txn)) if matches!(txn.state.as_str(), "prepared" | "rolling_back"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn resumes_rollback_with_current_primary_and_already_restored_relay() {
        let dir = tempdir().unwrap();
        let hbbs_name = if cfg!(windows) { "hbbs.exe" } else { "hbbs" };
        let hbbs = dir.path().join(hbbs_name);
        let hbbr = dir.path().join("hbbr");
        let backup_name = format!("{hbbs_name}.previous-1");
        let backup = dir.path().join(&backup_name);
        fs::write(&hbbs, b"hbbs-new").unwrap();
        fs::write(&hbbr, b"hbbr-old").unwrap();
        fs::write(&backup, b"hbbs-old").unwrap();
        let mut txn = Transaction {
            state: "rolling_back".to_string(),
            old_version: "v1.1.16-tony.1".to_string(),
            new_version: "v1.1.16-tony.2".to_string(),
            manual: true,
            quarantined_versions: Vec::new(),
            binaries: vec![
                BinaryTransaction {
                    name: hbbs_name.to_string(),
                    previous: backup_name,
                    old_hash: file_hash(&backup).unwrap(),
                    new_hash: file_hash(&hbbs).unwrap(),
                },
                BinaryTransaction {
                    name: "hbbr".to_string(),
                    previous: "hbbr.previous-1".to_string(),
                    old_hash: file_hash(&hbbr).unwrap(),
                    new_hash: crate::manifest::sha256_hex(b"hbbr-new"),
                },
            ],
        };
        save_transaction(&hbbs, &txn).unwrap();
        assert!(is_swap_in_progress(dir.path()));
        let restored = recover_transaction(&hbbs).unwrap().unwrap();
        assert_eq!(fs::read(&hbbs).unwrap(), b"hbbs-old");
        assert_eq!(fs::read(&hbbr).unwrap(), b"hbbr-old");
        assert_eq!(restored.state, "rolled_back");
        assert!(restored.manual);
        assert!(restored.is_quarantined(&txn.new_version));
        assert!(!is_swap_in_progress(dir.path()));
        assert_eq!(recover_transaction(&hbbs).unwrap(), Some(restored));

        for version in 1..=33 {
            txn.new_version = format!("v1.1.{version}");
            txn.quarantine_new_version();
        }
        txn.new_version = "v1.1.2".to_string();
        txn.quarantine_new_version();
        assert_eq!(txn.quarantined_versions.len(), 32);
        assert!(!txn.is_quarantined("v1.1.1"));
        assert_eq!(txn.quarantined_versions.last(), Some(&txn.new_version));
    }

    #[test]
    fn recovers_interrupted_prepared_swap_and_archives_manual_replace() {
        let dir = tempdir().unwrap();
        let hbbs = dir.path().join("hbbs");
        let hbbr = dir.path().join("hbbr");
        fs::write(&hbbs, b"hbbs-old").unwrap();
        fs::write(&hbbr, b"hbbr-old").unwrap();
        let hbbs_old = file_hash(&hbbs).unwrap();
        let hbbr_old = file_hash(&hbbr).unwrap();

        let hbbs_prev = "hbbs.previous-1";
        let hbbr_prev = "hbbr.previous-1";
        let hbbs_new = crate::manifest::sha256_hex(b"hbbs-new");
        let hbbr_new = crate::manifest::sha256_hex(b"hbbr-new");

        // Simulate crash after moving hbbs aside and installing new hbbs, before hbbr swapped.
        fs::rename(&hbbs, dir.path().join(hbbs_prev)).unwrap();
        fs::write(&hbbs, b"hbbs-new").unwrap();
        fs::copy(&hbbr, dir.path().join(hbbr_prev)).unwrap();

        let txn = Transaction {
            state: "prepared".to_string(),
            old_version: "v1.1.16-tony.1".to_string(),
            new_version: "v1.1.16-tony.2".to_string(),
            manual: false,
            quarantined_versions: Vec::new(),
            binaries: vec![
                BinaryTransaction {
                    name: "hbbs".to_string(),
                    previous: hbbs_prev.to_string(),
                    old_hash: hbbs_old.clone(),
                    new_hash: hbbs_new,
                },
                BinaryTransaction {
                    name: "hbbr".to_string(),
                    previous: hbbr_prev.to_string(),
                    old_hash: hbbr_old.clone(),
                    new_hash: hbbr_new,
                },
            ],
        };
        save_transaction(&hbbs, &txn).unwrap();

        let recovered = recover_transaction(&hbbs).unwrap().unwrap();
        assert_eq!(recovered.state, "rolled_back");
        assert_eq!(file_hash(&hbbs).unwrap(), hbbs_old);
        assert_eq!(file_hash(&hbbr).unwrap(), hbbr_old);
        assert_eq!(
            fs::read_to_string(version_file_for(&hbbs)).unwrap().trim(),
            "v1.1.16-tony.1"
        );

        // Now manually overwrite hbbs over a finished rolled_back journal -> archived.
        fs::write(&hbbs, b"hbbs-manual-override").unwrap();
        assert!(recover_transaction(&hbbs).unwrap().is_none());
        assert!(!journal_path_for(&hbbs).exists());
    }
}

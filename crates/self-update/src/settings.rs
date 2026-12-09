//! Persistent update configuration (`server-update.json`).
//!
//! Credentials, repository URLs, and mirror URLs are deliberately not editable via API.

use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::Path,
};

pub const DEFAULT_CHECK_INTERVAL_SECONDS: u64 = 24 * 60 * 60;
pub const MIN_CHECK_INTERVAL_SECONDS: u64 = 60;
pub const MAX_CHECK_INTERVAL_SECONDS: u64 = 7 * 24 * 60 * 60;
const MAX_CONFIG_BYTES: u64 = 16 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    #[serde(default = "default_channel")]
    pub channel: String,
    #[serde(default)]
    pub use_mirror: bool,
    #[serde(default)]
    pub auto_update: bool,
    #[serde(default = "default_interval")]
    pub check_interval_seconds: u64,
}

fn default_channel() -> String {
    "stable".to_string()
}

fn default_interval() -> u64 {
    DEFAULT_CHECK_INTERVAL_SECONDS
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            channel: default_channel(),
            use_mirror: false,
            auto_update: false,
            check_interval_seconds: DEFAULT_CHECK_INTERVAL_SECONDS,
        }
    }
}

impl Settings {
    pub fn validate(&self) -> Result<(), &'static str> {
        if !self.channel.is_empty() && self.channel != "stable" && self.channel != "dev" {
            return Err("invalid_channel");
        }
        if self.check_interval_seconds < MIN_CHECK_INTERVAL_SECONDS
            || self.check_interval_seconds > MAX_CHECK_INTERVAL_SECONDS
        {
            return Err("invalid_interval");
        }
        Ok(())
    }

    pub fn normalized(mut self) -> Self {
        if self.channel.is_empty() {
            self.channel = "stable".to_string();
        }
        self
    }
}

pub fn load_settings(path: &Path) -> Result<Settings, &'static str> {
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Settings::default()),
        Err(_) => return Err("config_read_failed"),
    };
    let mut buf = Vec::new();
    Read::by_ref(&mut file)
        .take(MAX_CONFIG_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|_| "config_read_failed")?;
    if buf.len() as u64 > MAX_CONFIG_BYTES || buf.iter().all(|b| b.is_ascii_whitespace()) {
        return Err("invalid_config");
    }
    let trimmed = std::str::from_utf8(&buf)
        .map_err(|_| "invalid_config")?
        .trim();
    if trimmed == "null" {
        return Err("invalid_config");
    }
    let settings: Settings = serde_json::from_str(trimmed).map_err(|_| "invalid_config")?;
    settings.validate()?;
    Ok(settings.normalized())
}

/// Atomically persist configuration on the same filesystem with 0600 permissions.
pub fn save_settings(path: &Path, settings: &Settings) -> Result<(), &'static str> {
    settings.validate()?;
    let normalized = settings.clone().normalized();
    let mut data = serde_json::to_vec_pretty(&normalized).map_err(|_| "config_write_failed")?;
    data.push(b'\n');
    write_atomic(path, &data, ".server-update-config-").map_err(|_| "config_write_failed")
}

/// Atomically writes `data` to `path` on the same filesystem with 0600 permissions.
pub fn write_atomic(path: &Path, data: &[u8], prefix: &str) -> io::Result<()> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(dir)?;
    let unique = format!(
        "{prefix}{}-{}.tmp",
        std::process::id(),
        rand::random::<u64>()
    );
    let tmp_path = dir.join(unique);
    let write_res = (|| -> io::Result<()> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp_path)?;
        f.write_all(data)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = replace_file(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

pub fn replace_file(from: &Path, to: &Path) -> io::Result<()> {
    fs::rename(from, to)?;
    #[cfg(unix)]
    File::open(
        to.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new(".")),
    )?
    .sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn missing_settings_returns_defaults() {
        let dir = tempdir().unwrap();
        let s = load_settings(&dir.path().join("missing.json")).unwrap();
        assert_eq!(s, Settings::default());
        assert_eq!(s.channel, "stable");
        assert!(!s.auto_update);
        assert!(!s.use_mirror);
        assert_eq!(s.check_interval_seconds, 86400);
    }

    #[test]
    fn round_trip_and_validation() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("server-update.json");
        let s = Settings {
            channel: "dev".to_string(),
            use_mirror: true,
            auto_update: true,
            check_interval_seconds: 3600,
        };
        save_settings(&path, &s).unwrap();
        assert_eq!(load_settings(&path).unwrap(), s);

        let bad_channel = Settings {
            channel: "nightly".to_string(),
            ..s.clone()
        };
        assert_eq!(bad_channel.validate(), Err("invalid_channel"));

        let bad_interval = Settings {
            check_interval_seconds: 30,
            ..s
        };
        assert_eq!(bad_interval.validate(), Err("invalid_interval"));

        fs::write(&path, r#"{"unknown":true}"#).unwrap();
        assert_eq!(load_settings(&path), Err("invalid_config"));

        fs::write(&path, "null").unwrap();
        assert_eq!(load_settings(&path), Err("invalid_config"));
    }
}

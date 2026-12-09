//! Self-update engine for `rustdesk-server` (`hbbs`, `hbbr`, and `rustdesk-utils`).

pub mod github;
pub mod install;
pub mod manifest;
pub mod service;
pub mod settings;
pub mod supervisor;
pub mod transaction;
pub mod trust;
pub mod version;
pub mod zip;

use github::{GitHubSource, DEFAULT_MIRROR_URL, DEFAULT_REPOSITORY};
use install::FileInstaller;
use service::UpdateService;
use std::{path::PathBuf, sync::Arc};

/// Builds the default `UpdateService` from process environment variables.
pub fn configure_from_env(current_version: &str) -> Result<Option<Arc<UpdateService>>, String> {
    if std::env::var("SERVER_UPDATE_DISABLED")
        .is_ok_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "y" | "true"))
    {
        return Ok(None);
    }
    let executable = supervisor::current_executable()
        .map_err(|e| format!("cannot resolve server executable: {e}"))?;
    let config_path = std::env::var_os("SERVER_UPDATE_CONFIG_FILE")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("server-update.json"));
    let repository = std::env::var("SERVER_UPDATE_REPOSITORY")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_REPOSITORY.to_string());
    let token = std::env::var("SERVER_UPDATE_GITHUB_TOKEN").ok();
    let mirror = match std::env::var("SERVER_UPDATE_MIRROR_URL") {
        Ok(val) => Some(val),
        Err(_) => Some(DEFAULT_MIRROR_URL.to_string()),
    };

    let source =
        GitHubSource::new(repository, token, mirror).map_err(|e| format!("invalid source: {e}"))?;
    let installer = FileInstaller::new(executable.clone(), current_version);
    let restart_exe = executable;
    let service = UpdateService::new(
        config_path,
        current_version,
        Arc::new(source),
        installer,
        Arc::new(move || supervisor::trigger_update_restart(&restart_exe)),
    )
    .map_err(|e| format!("updater init failed: {e}"))?;

    Ok(Some(service))
}

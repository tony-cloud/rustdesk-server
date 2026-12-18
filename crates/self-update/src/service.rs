//! Serialized self-update service (scheduled + manual check, install, upload, rollback).

use crate::{
    github::{ReleaseSource, ZipUploadSource},
    install::FileInstaller,
    manifest::{bundle_asset_name, current_target, Release},
    settings::{load_settings, save_settings, Settings},
    supervisor::is_supervised,
    version::{is_strictly_newer, normalize_version, ServerVersion},
};
use chrono::{DateTime, Duration, Utc};
use serde::Serialize;
use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
};

#[derive(Debug, Clone, Serialize)]
pub struct Status {
    #[serde(flatten)]
    pub settings: Settings,
    pub current_version: String,
    pub server_os: &'static str,
    pub server_arch: &'static str,
    pub update_target: Option<&'static str>,
    pub update_package: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub available_version: Option<String>,
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_check: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_check: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rollback_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_rollback: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rolled_back_version: Option<String>,
    pub managed_binaries: Vec<String>,
    pub install_writable: bool,
    pub supervised: bool,
}

struct Inner {
    status: Status,
    release: Option<Release>,
    auto_cancel: Option<Arc<AtomicBool>>,
    closed: bool,
    upload_reserved: bool,
}

impl Inner {
    fn busy(&self) -> bool {
        self.upload_reserved
            || matches!(
                self.status.state.as_str(),
                "checking" | "installing" | "restarting"
            )
    }
}

pub type RestartCallback = Arc<dyn Fn() + Send + Sync>;

pub struct UpdateService {
    config_path: PathBuf,
    source: Arc<dyn ReleaseSource>,
    installer: Arc<FileInstaller>,
    restart: RestartCallback,
    unsupervised_windows_service: bool,
    inner: Mutex<Inner>,
}

pub struct UploadReservation {
    service: Arc<UpdateService>,
    active: bool,
}

impl UploadReservation {
    pub fn install(self, zip_bytes: &[u8]) -> Result<Status, &'static str> {
        self.install_from_source(ZipUploadSource::from_zip(zip_bytes)?)
    }

    fn install_from_source(mut self, source: ZipUploadSource) -> Result<Status, &'static str> {
        let service = &self.service;
        let mut guard = service.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.closed {
            return Err("update_cancelled");
        }
        let release = source.release().clone();
        service.check_install_version(&release.version, &guard.status.current_version)?;
        guard.release = Some(release.clone());
        guard.status.available_version = Some(release.version.clone());
        service.begin_locked(&mut guard, false, Some(release), Arc::new(source));
        guard.upload_reserved = false;
        self.active = false;
        drop(guard);
        Ok(service.status())
    }
}

impl Drop for UploadReservation {
    fn drop(&mut self) {
        if self.active {
            let mut guard = self.service.inner.lock().unwrap_or_else(|e| e.into_inner());
            guard.upload_reserved = false;
        }
    }
}

impl UpdateService {
    pub fn new(
        config_path: PathBuf,
        current_version: impl Into<String>,
        source: Arc<dyn ReleaseSource>,
        installer: FileInstaller,
        restart: RestartCallback,
    ) -> Result<Arc<Self>, &'static str> {
        Self::with_restart_policy(
            config_path,
            current_version,
            source,
            installer,
            restart,
            crate::supervisor::unsupervised_windows_service(),
        )
    }

    pub(crate) fn with_restart_policy(
        config_path: PathBuf,
        current_version: impl Into<String>,
        source: Arc<dyn ReleaseSource>,
        installer: FileInstaller,
        restart: RestartCallback,
        unsupervised_windows_service: bool,
    ) -> Result<Arc<Self>, &'static str> {
        let settings = load_settings(&config_path)?;
        let current_version = normalize_version(&current_version.into());
        let update_target = current_target().ok();
        let mut status = Status {
            settings,
            current_version,
            server_os: std::env::consts::OS,
            server_arch: std::env::consts::ARCH,
            update_target,
            update_package: update_target.map(bundle_asset_name),
            available_version: None,
            state: "idle".to_string(),
            last_check: None,
            next_check: None,
            error_code: None,
            rollback_version: None,
            last_rollback: None,
            rolled_back_version: None,
            managed_binaries: installer.managed_binaries(),
            install_writable: !unsupervised_windows_service && installer.is_writable(),
            supervised: is_supervised(),
        };

        if let Some(txn) = installer.load_transaction()? {
            if txn.state == "rolled_back" {
                status.rolled_back_version = Some(txn.new_version);
                if txn.manual {
                    status.last_rollback = Some("manual".to_string());
                } else {
                    status.state = "error".to_string();
                    status.error_code = Some("update_rolled_back".to_string());
                    status.last_rollback = Some("watchdog".to_string());
                }
            }
        }
        status.rollback_version = installer.rollback_info();

        Ok(Arc::new(Self {
            config_path,
            source,
            installer: Arc::new(installer),
            restart,
            unsupervised_windows_service,
            inner: Mutex::new(Inner {
                status,
                release: None,
                auto_cancel: None,
                closed: false,
                upload_reserved: false,
            }),
        }))
    }

    pub fn status(&self) -> Status {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut status = guard.status.clone();
        if guard.upload_reserved {
            status.state = "installing".to_string();
        }
        if status.settings.auto_update {
            let next = match status.last_check {
                Some(last) => {
                    last + Duration::seconds(status.settings.check_interval_seconds as i64)
                }
                None => Utc::now(),
            };
            status.next_check = Some(next);
        } else {
            status.next_check = None;
        }
        status
    }

    pub fn configure(&self, mut settings: Settings) -> Result<Status, &'static str> {
        settings.validate()?;
        settings = settings.normalized();
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let policy_changed = settings.channel != guard.status.settings.channel
            || settings.use_mirror != guard.status.settings.use_mirror;
        if policy_changed && guard.busy() {
            return Err("update_busy");
        }
        save_settings(&self.config_path, &settings)?;
        guard.release = None;
        guard.status.available_version = None;
        guard.status.settings = settings.clone();
        if !settings.auto_update {
            if let Some(flag) = &guard.auto_cancel {
                flag.store(true, Ordering::SeqCst);
            }
        }
        drop(guard);
        Ok(self.status())
    }

    /// Starts the background periodic scheduler (checks every 15 seconds if due).
    pub fn start_scheduler(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let service = Arc::clone(self);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(15));
            loop {
                interval.tick().await;
                if service.is_closed() {
                    break;
                }
                service.check_due(Utc::now());
            }
        })
    }

    pub fn close(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.closed = true;
        if let Some(flag) = &guard.auto_cancel {
            flag.store(true, Ordering::SeqCst);
        }
    }

    fn is_closed(&self) -> bool {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).closed
    }

    pub fn check_due(self: &Arc<Self>, now: DateTime<Utc>) {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.status.settings.auto_update || guard.busy() || guard.closed {
            return;
        }
        if let Some(last) = guard.status.last_check {
            let due = last + Duration::seconds(guard.status.settings.check_interval_seconds as i64);
            if now < due {
                return;
            }
        }
        self.begin_locked(&mut guard, true, None, Arc::clone(&self.source));
    }

    pub fn check(self: &Arc<Self>) -> Result<Status, &'static str> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if guard.busy() {
            return Err("update_busy");
        }
        if guard.closed {
            return Err("update_cancelled");
        }
        self.begin_locked(&mut guard, false, None, Arc::clone(&self.source));
        drop(guard);
        Ok(self.status())
    }

    pub fn install(self: &Arc<Self>, version: &str) -> Result<Status, &'static str> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        self.check_install_allowed(&guard)?;
        if guard.busy() {
            return Err("update_busy");
        }
        if guard.closed {
            return Err("update_cancelled");
        }
        let normalized = normalize_version(version);
        let release = match &guard.release {
            Some(r) if r.version == normalized => r.clone(),
            _ => return Err("check_required"),
        };
        self.check_install_version(&normalized, &guard.status.current_version)?;
        self.begin_locked(&mut guard, false, Some(release), Arc::clone(&self.source));
        drop(guard);
        Ok(self.status())
    }

    /// Validates a signed ZIP upload (dev channel only) and starts installation.
    pub fn upload_zip(self: &Arc<Self>, zip_bytes: Vec<u8>) -> Result<Status, &'static str> {
        self.begin_upload()?.install(&zip_bytes)
    }

    pub fn upload_zip_with_source(
        self: &Arc<Self>,
        source: ZipUploadSource,
    ) -> Result<Status, &'static str> {
        self.begin_upload()?.install_from_source(source)
    }

    pub fn begin_upload(self: &Arc<Self>) -> Result<UploadReservation, &'static str> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if self.unsupervised_windows_service {
            return Err("supervisor_required");
        }
        if guard.busy() {
            return Err("update_busy");
        }
        if guard.status.settings.channel != "dev" {
            return Err("dev_channel_required");
        }
        if guard.closed {
            return Err("update_cancelled");
        }
        self.check_install_allowed(&guard)?;
        guard.upload_reserved = true;
        Ok(UploadReservation {
            service: Arc::clone(self),
            active: true,
        })
    }

    fn check_install_allowed(&self, guard: &Inner) -> Result<(), &'static str> {
        if self.unsupervised_windows_service {
            return Err("supervisor_required");
        }
        if !guard.status.install_writable {
            return Err("install_permission_denied");
        }
        Ok(())
    }

    fn check_install_version(
        &self,
        version: &str,
        current_version: &str,
    ) -> Result<(), &'static str> {
        if !is_strictly_newer(version, current_version) {
            return Err("downgrade_rejected");
        }
        if self
            .installer
            .load_transaction()?
            .is_some_and(|txn| txn.is_quarantined(version))
        {
            return Err("version_quarantined");
        }
        Ok(())
    }

    /// Cheap precheck before spending a password verification attempt.
    pub fn rollback_ready(
        &self,
        current_version: &str,
        rollback_version: &str,
    ) -> Result<(), &'static str> {
        let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        self.rollback_ready_locked(&guard, current_version, rollback_version)
    }

    fn rollback_ready_locked(
        &self,
        guard: &Inner,
        current_version: &str,
        rollback_version: &str,
    ) -> Result<(), &'static str> {
        self.check_install_allowed(guard)?;
        if guard.busy() {
            return Err("update_busy");
        }
        if guard.closed {
            return Err("update_cancelled");
        }
        let Some(available_rollback) = &guard.status.rollback_version else {
            return Err("rollback_unavailable");
        };
        if normalize_version(current_version) != guard.status.current_version
            || normalize_version(rollback_version) != *available_rollback
        {
            return Err("rollback_conflict");
        }
        Ok(())
    }

    /// Executes an operator-requested manual rollback and schedules process restart.
    pub fn rollback(
        self: &Arc<Self>,
        current_version: &str,
        rollback_version: &str,
    ) -> Result<Status, &'static str> {
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        self.rollback_ready_locked(&guard, current_version, rollback_version)?;
        if let Err(err) = self.installer.manual_rollback() {
            let code = if err == "rollback_unavailable" {
                "rollback_unavailable"
            } else {
                "rollback_failed"
            };
            guard.status.error_code = Some(code.to_string());
            guard.status.rollback_version = self.installer.rollback_info();
            return Err(code);
        }
        let rolled_back = guard.status.current_version.clone();
        guard.status.state = "restarting".to_string();
        guard.status.error_code = None;
        guard.status.rollback_version = None;
        guard.status.last_rollback = Some("manual".to_string());
        guard.status.rolled_back_version = Some(rolled_back);
        guard.release = None;
        guard.status.available_version = None;
        drop(guard);

        let status = self.status();
        let restart = Arc::clone(&self.restart);
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
            restart();
        });
        Ok(status)
    }

    fn begin_locked(
        self: &Arc<Self>,
        guard: &mut Inner,
        automatic: bool,
        release: Option<Release>,
        source: Arc<dyn ReleaseSource>,
    ) {
        let settings = guard.status.settings.clone();
        let current_version = guard.status.current_version.clone();
        guard.status.error_code = None;
        if release.is_some() {
            guard.status.state = "installing".to_string();
            guard.status.rollback_version = None;
        } else {
            guard.status.state = "checking".to_string();
            guard.status.last_check = Some(Utc::now());
        }
        let cancel_flag = Arc::new(AtomicBool::new(false));
        if automatic {
            guard.auto_cancel = Some(Arc::clone(&cancel_flag));
        }
        let service = Arc::clone(self);
        tokio::spawn(async move {
            let result = service
                .run_operation(
                    automatic,
                    release,
                    source,
                    settings,
                    current_version,
                    cancel_flag,
                )
                .await;
            let restarting = {
                let mut guard = service.inner.lock().unwrap_or_else(|e| e.into_inner());
                if automatic {
                    guard.auto_cancel = None;
                }
                match result {
                    Ok(()) => {
                        if guard.status.state != "restarting" {
                            guard.status.state = "idle".to_string();
                        }
                    }
                    Err(code) => {
                        guard.status.state = "error".to_string();
                        guard.status.error_code = Some(code.to_string());
                        guard.status.rollback_version = service.installer.rollback_info();
                    }
                }
                guard.status.state == "restarting"
            };
            if restarting {
                tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                (service.restart)();
            }
        });
    }

    async fn run_operation(
        &self,
        automatic: bool,
        mut release: Option<Release>,
        source: Arc<dyn ReleaseSource>,
        settings: Settings,
        current_version: String,
        cancel_flag: Arc<AtomicBool>,
    ) -> Result<(), &'static str> {
        if release.is_none() {
            let fetched = source.latest(&current_version, &settings).await;
            let (checked_err, auto_enabled) = {
                let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
                guard.release = None;
                guard.status.available_version = None;
                let mut err_out = None;
                match fetched {
                    Ok(Some(rel)) => {
                        let parsed = ServerVersion::parse(&rel.version);
                        let valid = parsed.as_ref().is_some_and(|v| {
                            (settings.channel == "dev" || v.is_stable())
                                && is_strictly_newer(&rel.version, &current_version)
                        });
                        if !valid {
                            err_out = Some("invalid_release");
                        } else {
                            guard.status.available_version = Some(rel.version.clone());
                            guard.release = Some(rel.clone());
                            release = Some(rel);
                        }
                    }
                    Ok(None) => {}
                    Err(e) => err_out = Some(e),
                }
                (err_out, guard.status.settings.auto_update)
            };
            if let Some(e) = checked_err {
                return Err(e);
            }
            if !automatic || !auto_enabled || release.is_none() {
                return Ok(());
            }
        }

        if cancel_flag.load(Ordering::SeqCst) || self.is_closed() {
            return Err("update_cancelled");
        }

        let target_release = release.ok_or("check_required")?;
        {
            let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            self.check_install_allowed(&guard)?;
            self.check_install_version(&target_release.version, &current_version)?;
            guard.status.state = "installing".to_string();
            guard.status.rollback_version = None;
        }

        let bundle = source.download_bundle(&target_release, &settings).await?;
        if cancel_flag.load(Ordering::SeqCst) || self.is_closed() {
            return Err("update_cancelled");
        }

        let installer = Arc::clone(&self.installer);
        tokio::task::spawn_blocking(move || installer.install(&bundle))
            .await
            .map_err(|_| "install_failed")??;

        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        guard.status.state = "restarting".to_string();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        github::BoxFuture,
        manifest::{binary_filename, build_signed_test_bundle, parse_and_verify_zip},
    };
    use sodiumoxide::crypto::sign::Seed;
    use std::fs;
    use tempfile::tempdir;

    struct StaticSource {
        bundle: crate::manifest::VerifiedBundle,
    }

    impl ReleaseSource for StaticSource {
        fn latest<'a>(
            &'a self,
            _current: &'a str,
            _settings: &'a Settings,
        ) -> BoxFuture<'a, Result<Option<Release>, &'static str>> {
            let rel = self.bundle.release.clone();
            Box::pin(async move { Ok(Some(rel)) })
        }
        fn download_bundle<'a>(
            &'a self,
            _release: &'a Release,
            _settings: &'a Settings,
        ) -> BoxFuture<'a, Result<crate::manifest::VerifiedBundle, &'static str>> {
            let b = self.bundle.clone();
            Box::pin(async move { Ok(b) })
        }
    }

    #[tokio::test]
    async fn check_install_and_dev_upload_gates() {
        let dir = tempdir().unwrap();
        let target = current_target().unwrap();
        let hbbs_path = dir.path().join(binary_filename("hbbs", target));
        fs::write(&hbbs_path, b"old-hbbs").unwrap();

        let seed = Seed([55u8; 32]);
        let (pk, _, _, zip_stable) = build_signed_test_bundle(
            &seed,
            "v1.1.16-tony.2",
            "stable",
            target,
            b"new-hbbs",
            b"new-hbbr",
            b"new-utils",
        );
        let bundle = parse_and_verify_zip(&zip_stable, target, &pk, None).unwrap();

        let restarted = Arc::new(AtomicBool::new(false));
        let restarted_clone = Arc::clone(&restarted);
        let mut installer = FileInstaller::new(hbbs_path.clone(), "v1.1.16-tony.1");
        installer.probe_binaries = false;

        let service = UpdateService::new(
            dir.path().join("server-update.json"),
            "1.1.16-tony.1",
            Arc::new(StaticSource { bundle }),
            installer,
            Arc::new(move || restarted_clone.store(true, Ordering::SeqCst)),
        )
        .unwrap();

        // Install before check fails
        assert_eq!(
            service.install("v1.1.16-tony.2").unwrap_err(),
            "check_required"
        );

        // Upload on stable channel fails
        let (_, _, _, zip_dev) = build_signed_test_bundle(
            &seed,
            "v1.1.16-tony.2-dev.20261207120000.gabcdef012345",
            "dev",
            target,
            b"dev-hbbs",
            b"dev-hbbr",
            b"dev-utils",
        );
        let upload_src = ZipUploadSource::from_zip_with(&zip_dev, target, &pk).unwrap();
        assert_eq!(
            service.upload_zip_with_source(upload_src).unwrap_err(),
            "dev_channel_required"
        );
        let mut dev = service.status().settings;
        dev.channel = "dev".to_string();
        service.configure(dev).unwrap();
        let reservation = service.begin_upload().unwrap();
        assert_eq!(service.check().unwrap_err(), "update_busy");
        drop(reservation);
        assert_eq!(
            service
                .begin_upload()
                .unwrap()
                .install(b"invalid zip")
                .unwrap_err(),
            "invalid_zip"
        );
        assert_eq!(service.status().state, "idle");

        // Manual check discovers v1.1.16-tony.2
        service.check().unwrap();
        for _ in 0..40 {
            if service.status().state == "idle" {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert_eq!(
            service.status().available_version.as_deref(),
            Some("v1.1.16-tony.2")
        );

        // Install triggers replacement and restart
        service.install("v1.1.16-tony.2").unwrap();
        for _ in 0..60 {
            if restarted.load(Ordering::SeqCst) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert!(restarted.load(Ordering::SeqCst));
        assert_eq!(fs::read(&hbbs_path).unwrap(), b"new-hbbs");
    }

    #[test]
    fn rejects_mutations_when_windows_service_has_no_supervisor() {
        use crate::supervisor::unsupervised_windows_service_from_args;

        let args = ["--windows-service"];
        assert!(!unsupervised_windows_service_from_args(args, true));
        assert!(!unsupervised_windows_service_from_args(["--port"], false));
        let dir = tempdir().unwrap();
        let target = current_target().unwrap();
        let hbbs = dir.path().join(binary_filename("hbbs", target));
        fs::write(&hbbs, b"old-hbbs").unwrap();
        let (pk, _, _, zip) = build_signed_test_bundle(
            &Seed([56; 32]),
            "v1.1.16-tony.2",
            "stable",
            target,
            b"a",
            b"b",
            b"c",
        );
        let bundle = parse_and_verify_zip(&zip, target, &pk, None).unwrap();
        let service = UpdateService::with_restart_policy(
            dir.path().join("server-update.json"),
            "v1.1.16-tony.1",
            Arc::new(StaticSource { bundle }),
            FileInstaller::new(hbbs.clone(), "v1.1.16-tony.1"),
            Arc::new(|| panic!("Windows service must not restart without a supervisor")),
            unsupervised_windows_service_from_args(args, false),
        )
        .unwrap();
        assert!(!service.status().install_writable);
        assert_eq!(
            service.install("v1.1.16-tony.2").unwrap_err(),
            "supervisor_required"
        );
        assert_eq!(
            service.upload_zip(Vec::new()).unwrap_err(),
            "supervisor_required"
        );
        assert_eq!(
            service.rollback("v1.1.16-tony.1", "v1.1.16").unwrap_err(),
            "supervisor_required"
        );
        assert_eq!(fs::read(hbbs).unwrap(), b"old-hbbs");
    }
}

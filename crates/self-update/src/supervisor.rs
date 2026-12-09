//! Built-in watchdog supervisor for `hbbs` and co-located `hbbr`.
//!
//! - `hbbs` supervisor stays alive across atomic updates, monitors `/readyz` heartbeats over an
//!   authenticated loopback channel, commits `trial -> healthy`, and rolls back ALL updated
//!   binaries if a new trial crashes or misses its startup/heartbeat deadlines.
//! - `hbbr` supervisor monitors its own executable's SHA-256 hash on disk (plus heartbeats) and
//!   automatically restarts the `hbbr` child whenever `hbbs` atomically swaps or rolls back `hbbr`.

use crate::{
    install::FileInstaller,
    transaction::{
        file_hash, is_swap_in_progress, load_transaction, lock_transaction, recover_transaction,
        save_transaction, Transaction,
    },
    version::normalize_version,
};
use serde::Deserialize;
use std::{
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

pub const UPDATE_EXIT_CODE: i32 = 75;
pub const CHILD_ENV: &str = "RUSTDESK_SERVER_SUPERVISED";
pub const WATCHDOG_URL_ENV: &str = "RUSTDESK_SERVER_WATCHDOG";
pub const WATCHDOG_TOKEN_ENV: &str = "RUSTDESK_SERVER_WATCHDOG_TOKEN";
pub const NO_SUPERVISOR_ENV: &str = "RUSTDESK_NO_SUPERVISOR";
pub const SERVICE_LOG_DIR_ENV: &str = "RUSTDESK_SERVICE_LOG_DIR";

#[derive(Debug, Clone, Copy)]
pub struct WatchdogOptions {
    pub startup_timeout: Duration,
    pub heartbeat_timeout: Duration,
    pub stop_timeout: Duration,
}

impl Default for WatchdogOptions {
    fn default() -> Self {
        Self {
            startup_timeout: Duration::from_secs(120),
            heartbeat_timeout: Duration::from_secs(60),
            stop_timeout: Duration::from_secs(15),
        }
    }
}

pub fn is_supervised() -> bool {
    std::env::var(CHILD_ENV).is_ok_and(|v| v == "1")
}

pub fn unsupervised_windows_service_from_args<S: AsRef<std::ffi::OsStr>>(
    args: impl IntoIterator<Item = S>,
    supervised: bool,
) -> bool {
    !supervised
        && args
            .into_iter()
            .any(|arg| arg.as_ref() == "--windows-service")
}

pub fn unsupervised_windows_service() -> bool {
    cfg!(windows)
        && unsupervised_windows_service_from_args(std::env::args_os().skip(1), is_supervised())
}

pub fn supervisor_disabled() -> bool {
    std::env::var(NO_SUPERVISOR_ENV)
        .is_ok_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "y" | "true"))
}

/// Resolves the canonical path of the current executable before any replacement can rename it.
pub fn current_executable() -> Result<PathBuf, std::io::Error> {
    let exe = std::env::current_exe()?;
    Ok(std::fs::canonicalize(&exe).unwrap_or(exe))
}

/// Strips flags that belong only to the parent supervisor (e.g. `--windows-service`).
pub fn child_args(raw_args: &[String]) -> Vec<String> {
    raw_args
        .iter()
        .filter(|a| a.as_str() != "--windows-service")
        .cloned()
        .collect()
}

/// Returns true when CLI flags ask for immediate help/version output (never enter supervisor).
pub fn is_meta_command(raw_args: &[String]) -> bool {
    raw_args
        .iter()
        .any(|a| matches!(a.as_str(), "--version" | "-V" | "--help" | "-h"))
}

/// Installs OS termination signal handlers (SIGINT and Unix SIGTERM) that set `shutdown` so the
/// supervisor stops its child cleanly without triggering an update rollback.
pub fn spawn_signal_handler(shutdown: Arc<AtomicBool>) {
    std::thread::spawn(move || {
        let Ok(rt) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return;
        };
        rt.block_on(async move {
            #[cfg(unix)]
            {
                use tokio::signal::unix::{signal, SignalKind};
                let mut sigterm = signal(SignalKind::terminate()).ok();
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = async {
                        if let Some(s) = sigterm.as_mut() {
                            s.recv().await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    } => {}
                }
            }
            #[cfg(not(unix))]
            {
                let _ = tokio::signal::ctrl_c().await;
            }
            shutdown.store(true, Ordering::SeqCst);
        });
    });
}

/// Decides whether a child exit with `UPDATE_EXIT_CODE` follows a real journal change.
pub fn accept_update_restart(previous: Option<&Transaction>, next: Option<&Transaction>) -> bool {
    let Some(next) = next else {
        return false;
    };
    let next_hash = next.primary().map(|b| b.new_hash.as_str());
    let prev_hash = previous.and_then(|p| p.primary().map(|b| b.new_hash.as_str()));
    match next.state.as_str() {
        "trial" => previous.is_none() || prev_hash != next_hash,
        "rolled_back" if next.manual => {
            previous.is_none()
                || previous.is_some_and(|p| p.state != "rolled_back")
                || prev_hash != next_hash
        }
        _ => false,
    }
}

struct HeartbeatState {
    acknowledged: bool,
    last_seen: Option<Instant>,
    started: Instant,
}

#[derive(Deserialize)]
struct HeartbeatReport {
    version: String,
}

fn spawn_watchdog_server(
    expected_version: Option<String>,
    state: Arc<Mutex<HeartbeatState>>,
    shutdown: Arc<AtomicBool>,
    stop_server: Arc<AtomicBool>,
    on_ready: Arc<dyn Fn() + Send + Sync>,
) -> std::io::Result<(SocketAddr, String, std::thread::JoinHandle<()>)> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let addr = listener.local_addr()?;
    listener.set_nonblocking(true)?;

    let mut secret = [0u8; 32];
    sodiumoxide::init().ok();
    sodiumoxide::randombytes::randombytes_into(&mut secret);
    let token = hex::encode(secret);
    let token_clone = token.clone();

    let handle = std::thread::spawn(move || {
        while !stop_server.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
                    handle_heartbeat_conn(
                        &mut stream,
                        &token_clone,
                        expected_version.as_deref(),
                        &state,
                        &shutdown,
                        &*on_ready,
                    );
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(25));
                }
                Err(_) => break,
            }
        }
    });
    Ok((addr, token, handle))
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn handle_heartbeat_conn(
    stream: &mut TcpStream,
    token: &str,
    expected_version: Option<&str>,
    state: &Arc<Mutex<HeartbeatState>>,
    shutdown: &Arc<AtomicBool>,
    on_ready: &dyn Fn(),
) {
    let mut buf = [0u8; 4096];
    let mut total = 0usize;
    while total < buf.len() {
        match stream.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => {
                total += n;
                if let Some(header_end) = find_header_end(&buf[..total]) {
                    let headers = String::from_utf8_lossy(&buf[..header_end]);
                    let content_len = headers
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            if k.eq_ignore_ascii_case("content-length") {
                                v.trim().parse::<usize>().ok()
                            } else {
                                None
                            }
                        })
                        .unwrap_or(0);
                    if total >= header_end + 4 + content_len {
                        break;
                    }
                }
            }
            Err(_) => break,
        }
    }
    let Some(header_end) = find_header_end(&buf[..total]) else {
        let _ = write_http_status(stream, "400 Bad Request");
        return;
    };
    let header_text = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = header_text.lines();
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");
    let auth_header = lines.find_map(|l| {
        let (k, v) = l.split_once(':')?;
        if k.eq_ignore_ascii_case("authorization") {
            Some(v.trim().to_string())
        } else {
            None
        }
    });
    let expected_auth = format!("Bearer {token}");
    let auth_ok = auth_header
        .as_deref()
        .is_some_and(|a| constant_time_eq(a.as_bytes(), expected_auth.as_bytes()));
    if method != "POST" || path != "/heartbeat" || !auth_ok {
        let _ = write_http_status(stream, "403 Forbidden");
        return;
    }
    if shutdown.load(Ordering::SeqCst) {
        let _ = write_http_status(stream, "409 Conflict");
        return;
    }
    let body = &buf[header_end + 4..total];
    if body.len() > 1024 {
        let _ = write_http_status(stream, "400 Bad Request");
        return;
    }
    let Ok(report) = serde_json::from_slice::<HeartbeatReport>(body) else {
        let _ = write_http_status(stream, "400 Bad Request");
        return;
    };
    if report.version.is_empty() {
        let _ = write_http_status(stream, "400 Bad Request");
        return;
    }
    if let Some(expected) = expected_version {
        if normalize_version(&report.version) != normalize_version(expected) {
            let _ = write_http_status(stream, "400 Bad Request");
            return;
        }
    }
    let first = {
        let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
        let first = !guard.acknowledged;
        guard.acknowledged = true;
        guard.last_seen = Some(Instant::now());
        first
    };
    if first {
        on_ready();
    }
    let _ = write_http_status(stream, "204 No Content");
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn write_http_status(stream: &mut TcpStream, status: &str) -> std::io::Result<()> {
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    )
}

fn spawn_child(
    executable: &Path,
    args: &[String],
    watchdog_addr: SocketAddr,
    token: &str,
    service_log_dir: Option<&Path>,
) -> std::io::Result<Child> {
    let mut cmd = Command::new(executable);
    cmd.args(args);
    cmd.env_remove(CHILD_ENV)
        .env_remove(WATCHDOG_URL_ENV)
        .env_remove(WATCHDOG_TOKEN_ENV);
    cmd.env(CHILD_ENV, "1")
        .env(WATCHDOG_URL_ENV, format!("http://{watchdog_addr}"))
        .env(WATCHDOG_TOKEN_ENV, token);
    if let Some(dir) = service_log_dir {
        cmd.env(SERVICE_LOG_DIR_ENV, dir);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        if service_log_dir.is_some() {
            cmd.creation_flags(CREATE_NO_WINDOW);
        }
    }
    cmd.spawn()
}

fn stop_child(child: &mut Child, timeout: Duration) {
    let start = Instant::now();
    // On Unix, try polite SIGTERM before SIGKILL; on Windows, kill directly after waiting briefly.
    #[cfg(unix)]
    {
        let pid = child.id().to_string();
        let _ = Command::new("kill").args(["-TERM", &pid]).status();
    }
    while start.elapsed() < timeout {
        if let Ok(Some(_)) = child.try_wait() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = child.kill();
    let _ = child.wait();
}

enum ChildOutcome {
    Exited {
        code: Option<i32>,
        acknowledged: bool,
    },
    HealthTimeout,
    Shutdown,
    BinaryChanged,
}

struct WatchRequest<'a> {
    executable: &'a Path,
    args: &'a [String],
    expected_version: Option<String>,
    options: WatchdogOptions,
    shutdown: Arc<AtomicBool>,
    service_log_dir: Option<&'a Path>,
    watch_binary_hash: Option<String>,
    on_ready: Arc<dyn Fn() + Send + Sync>,
}

fn watch_child(req: WatchRequest<'_>) -> Result<ChildOutcome, String> {
    let WatchRequest {
        executable,
        args,
        expected_version,
        options,
        shutdown,
        service_log_dir,
        watch_binary_hash,
        on_ready,
    } = req;
    let state = Arc::new(Mutex::new(HeartbeatState {
        acknowledged: false,
        last_seen: None,
        started: Instant::now(),
    }));
    let stop_server = Arc::new(AtomicBool::new(false));
    let (addr, token, server_handle) = spawn_watchdog_server(
        expected_version,
        Arc::clone(&state),
        Arc::clone(&shutdown),
        Arc::clone(&stop_server),
        on_ready,
    )
    .map_err(|e| format!("watchdog_listen_failed: {e}"))?;

    let mut child = match spawn_child(executable, args, addr, &token, service_log_dir) {
        Ok(child) => child,
        Err(err) => {
            stop_server.store(true, Ordering::SeqCst);
            let _ = server_handle.join();
            return Err(format!("child_spawn_failed: {err}"));
        }
    };
    {
        let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
        guard.started = Instant::now();
    }

    let dir = executable.parent().unwrap_or_else(|| Path::new("."));
    let mut last_hash_check = Instant::now();

    let mut outcome = loop {
        if shutdown.load(Ordering::SeqCst) {
            stop_child(&mut child, options.stop_timeout);
            break ChildOutcome::Shutdown;
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                break ChildOutcome::Exited {
                    code: status.code(),
                    acknowledged: false,
                };
            }
            Ok(None) => {}
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break ChildOutcome::Exited {
                    code: None,
                    acknowledged: false,
                };
            }
        }
        let (healthy, last_seen, started) = {
            let guard = state.lock().unwrap_or_else(|e| e.into_inner());
            (guard.acknowledged, guard.last_seen, guard.started)
        };
        if (!healthy && started.elapsed() > options.startup_timeout)
            || (healthy && last_seen.is_some_and(|t| t.elapsed() > options.heartbeat_timeout))
        {
            let _ = child.kill();
            let _ = child.wait();
            break ChildOutcome::HealthTimeout;
        }
        if let Some(initial_hash) = &watch_binary_hash {
            if last_hash_check.elapsed() >= Duration::from_secs(2) {
                last_hash_check = Instant::now();
                if !is_swap_in_progress(dir)
                    && file_hash(executable).is_ok_and(|hash| hash != *initial_hash)
                    && !is_swap_in_progress(dir)
                {
                    log::info!(
                        "Detected updated binary on disk ({}); restarting child",
                        executable.display()
                    );
                    stop_child(&mut child, options.stop_timeout);
                    break ChildOutcome::BinaryChanged;
                }
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    };

    stop_server.store(true, Ordering::SeqCst);
    let _ = server_handle.join();
    if let ChildOutcome::Exited { acknowledged, .. } = &mut outcome {
        *acknowledged = state.lock().unwrap_or_else(|e| e.into_inner()).acknowledged;
    }
    Ok(outcome)
}

fn mark_trial_healthy(executable: &Path, expected_new_version: &str) -> Result<(), &'static str> {
    let _lock = lock_transaction(executable)?;
    if let Some(mut current) = load_transaction(executable)? {
        if current.state == "trial" && current.new_version == expected_new_version {
            current.state = "healthy".to_string();
            save_transaction(executable, &current)?;
            log::info!("Server update {} confirmed healthy", current.new_version);
        }
    }
    Ok(())
}

/// Runs the persistent watchdog supervisor for `hbbs`.
pub fn supervise_hbbs(
    executable: &Path,
    args: &[String],
    options: WatchdogOptions,
    shutdown: Arc<AtomicBool>,
    service_log_dir: Option<&Path>,
) -> Result<(), String> {
    let installer = FileInstaller::new(executable.to_path_buf(), "");
    loop {
        if shutdown.load(Ordering::SeqCst) {
            return Ok(());
        }
        let txn = recover_transaction(executable).map_err(|e| e.to_string())?;
        let trial = txn.as_ref().is_some_and(|t| t.state == "trial");
        let expected_version = txn
            .as_ref()
            .filter(|_| trial)
            .map(|t| t.new_version.clone());

        let exe_for_cb = executable.to_path_buf();
        let expected_new_version = expected_version.clone();
        let on_ready: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
            if let Some(expected) = &expected_new_version {
                if let Err(err) = mark_trial_healthy(&exe_for_cb, expected) {
                    log::error!("Failed to mark update transaction healthy: {err}");
                }
            }
        });

        let outcome = watch_child(WatchRequest {
            executable,
            args,
            expected_version,
            options,
            shutdown: Arc::clone(&shutdown),
            service_log_dir,
            watch_binary_hash: None,
            on_ready,
        });

        let failure = match outcome {
            Ok(ChildOutcome::Shutdown) => return Ok(()),
            Ok(ChildOutcome::Exited {
                code: Some(UPDATE_EXIT_CODE),
                ..
            }) => {
                let next = load_transaction(executable).map_err(|e| e.to_string())?;
                if accept_update_restart(txn.as_ref(), next.as_ref()) {
                    log::info!("Supervisor restarting hbbs into updated/rolled-back binary");
                    continue;
                }
                "update_restart_without_transaction".to_string()
            }
            Ok(ChildOutcome::Exited {
                code: Some(0),
                acknowledged,
            }) if !trial || acknowledged => return Ok(()),
            Ok(_) => "server_child_failed".to_string(),
            Err(err) => err,
        };
        if trial
            && installer
                .watchdog_rollback()
                .map_err(|e| format!("rollback_failed: {e}"))?
        {
            log::error!("Updated hbbs failed health supervision; rolled back all managed binaries ({failure})");
            continue;
        }
        return Err(failure);
    }
}

/// Runs the persistent supervisor for `hbbr`.
/// Automatically restarts the `hbbr` child when `hbbs` updates or rolls back the co-located `hbbr` binary.
pub fn supervise_hbbr(
    executable: &Path,
    args: &[String],
    options: WatchdogOptions,
    shutdown: Arc<AtomicBool>,
    service_log_dir: Option<&Path>,
) -> Result<(), String> {
    let mut backoff = Duration::from_secs(2);
    let dir = executable.parent().unwrap_or_else(|| Path::new("."));
    loop {
        if shutdown.load(Ordering::SeqCst) {
            return Ok(());
        }
        if is_swap_in_progress(dir) {
            std::thread::sleep(Duration::from_millis(100));
            continue;
        }
        let initial_hash = file_hash(executable);
        if is_swap_in_progress(dir) {
            continue;
        }
        let initial_hash = initial_hash.map_err(|e| format!("hbbr_hash_failed: {e}"))?;
        let started = Instant::now();
        let outcome = watch_child(WatchRequest {
            executable,
            args,
            expected_version: None,
            options,
            shutdown: Arc::clone(&shutdown),
            service_log_dir,
            watch_binary_hash: Some(initial_hash),
            on_ready: Arc::new(|| {}),
        })?;
        match outcome {
            ChildOutcome::Shutdown | ChildOutcome::Exited { code: Some(0), .. } => return Ok(()),
            ChildOutcome::BinaryChanged => {
                backoff = Duration::from_secs(2);
                continue;
            }
            ChildOutcome::Exited { .. } | ChildOutcome::HealthTimeout => {
                if started.elapsed() > Duration::from_secs(60) {
                    backoff = Duration::from_secs(2);
                }
                log::warn!(
                    "hbbr child stopped unexpectedly; restarting in {}s",
                    backoff.as_secs()
                );
                let deadline = Instant::now() + backoff;
                while Instant::now() < deadline && !shutdown.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(100));
                }
                backoff = (backoff * 2).min(Duration::from_secs(30));
            }
        }
    }
}

/// Spawns a lightweight background thread in the `hbbs` child that probes `127.0.0.1:<api_port>/readyz`
/// and reports heartbeats to the parent supervisor.
pub fn spawn_hbbs_heartbeat(api_port: u16, version: impl Into<String>) {
    if !is_supervised() {
        return;
    }
    let Some(watchdog_url) = std::env::var(WATCHDOG_URL_ENV).ok() else {
        return;
    };
    let Some(token) = std::env::var(WATCHDOG_TOKEN_ENV).ok() else {
        return;
    };
    let version = normalize_version(&version.into());
    std::thread::spawn(move || loop {
        if probe_http_readyz(api_port) {
            if let Some(409) = post_heartbeat(&watchdog_url, &token, &version) {
                std::process::exit(0);
            }
        }
        std::thread::sleep(Duration::from_secs(2));
    });
}

/// Spawns a lightweight background thread in the `hbbr` child that probes its relay TCP port
/// and reports heartbeats to the parent supervisor.
pub fn spawn_hbbr_heartbeat(relay_port: u16, version: impl Into<String>) {
    if !is_supervised() {
        return;
    }
    let Some(watchdog_url) = std::env::var(WATCHDOG_URL_ENV).ok() else {
        return;
    };
    let Some(token) = std::env::var(WATCHDOG_TOKEN_ENV).ok() else {
        return;
    };
    let version = normalize_version(&version.into());
    std::thread::spawn(move || loop {
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, relay_port));
        if TcpStream::connect_timeout(&addr, Duration::from_secs(1)).is_ok() {
            if let Some(409) = post_heartbeat(&watchdog_url, &token, &version) {
                std::process::exit(0);
            }
        }
        std::thread::sleep(Duration::from_secs(2));
    });
}

fn probe_http_readyz(api_port: u16) -> bool {
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, api_port));
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_secs(2)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let req =
        format!("GET /readyz HTTP/1.1\r\nHost: 127.0.0.1:{api_port}\r\nConnection: close\r\n\r\n");
    if stream.write_all(req.as_bytes()).is_err() {
        return false;
    }
    let mut buf = [0u8; 256];
    let Ok(n) = stream.read(&mut buf) else {
        return false;
    };
    let first_line = String::from_utf8_lossy(&buf[..n])
        .lines()
        .next()
        .unwrap_or("")
        .to_string();
    first_line.contains(" 200 ")
}

fn post_heartbeat(watchdog_url: &str, token: &str, version: &str) -> Option<u16> {
    let host_port = watchdog_url.strip_prefix("http://")?;
    let addr: SocketAddr = host_port.parse().ok()?;
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let body = serde_json::json!({ "version": version }).to_string();
    let req = format!(
        "POST /heartbeat HTTP/1.1\r\nHost: {host_port}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).ok()?;
    let mut buf = [0u8; 256];
    let n = stream.read(&mut buf).ok()?;
    let status_line = String::from_utf8_lossy(&buf[..n]);
    status_line
        .lines()
        .next()?
        .split_whitespace()
        .nth(1)?
        .parse::<u16>()
        .ok()
}

/// Triggers an update restart. When supervised, exits with `UPDATE_EXIT_CODE` so the
/// supervisor immediately relaunches the new/rolled-back binary.
pub fn trigger_update_restart(executable: &Path) {
    if is_supervised() {
        std::process::exit(UPDATE_EXIT_CODE);
    }
    if unsupervised_windows_service() {
        log::error!("A supervisor is required to restart the Windows service after an update");
        return;
    }
    log::warn!(
        "Unsupervised process restarting directly via {}",
        executable.display()
    );
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let args: Vec<String> = std::env::args().skip(1).collect();
        let err = Command::new(executable).args(args).exec();
        log::error!("Direct exec restart failed: {err}");
        std::process::exit(1);
    }
    #[cfg(windows)]
    {
        let args: Vec<String> = std::env::args().skip(1).collect();
        let _ = Command::new(executable).args(args).spawn();
        std::process::exit(0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transaction::BinaryTransaction;

    #[test]
    fn accept_update_restart_rules() {
        let trial_a = Transaction {
            state: "trial".to_string(),
            old_version: "v1.1.16-tony.1".to_string(),
            new_version: "v1.1.16-tony.2".to_string(),
            manual: false,
            quarantined_versions: Vec::new(),
            binaries: vec![BinaryTransaction {
                name: "hbbs".to_string(),
                previous: "hbbs.previous-1".to_string(),
                old_hash: "a".repeat(64),
                new_hash: "b".repeat(64),
            }],
        };
        assert!(accept_update_restart(None, Some(&trial_a)));
        assert!(!accept_update_restart(Some(&trial_a), Some(&trial_a)));
        assert!(!accept_update_restart(None, None));

        let manual_rb = Transaction {
            state: "rolled_back".to_string(),
            manual: true,
            ..trial_a.clone()
        };
        assert!(accept_update_restart(Some(&trial_a), Some(&manual_rb)));
        assert!(!accept_update_restart(Some(&manual_rb), Some(&manual_rb)));

        let watchdog_rb = Transaction {
            state: "rolled_back".to_string(),
            manual: false,
            ..trial_a
        };
        assert!(!accept_update_restart(None, Some(&watchdog_rb)));
    }

    #[cfg(unix)]
    #[test]
    fn supervisor_rolls_back_failing_trial_and_runs_restored_binary() {
        run_supervisor_failure("trial", b"#!/bin/sh\nexit 1\n");
    }

    #[cfg(unix)]
    #[test]
    fn healthy_release_failure_keeps_release() {
        run_supervisor_failure("healthy", b"#!/bin/sh\nexit 1\n");
    }

    #[cfg(unix)]
    #[test]
    fn trial_exiting_zero_before_heartbeat_rolls_back() {
        run_supervisor_failure("trial", b"#!/bin/sh\n# trial\nexit 0\n");
    }

    #[cfg(unix)]
    #[test]
    fn trial_spawn_failure_rolls_back() {
        run_supervisor_failure("trial", b"#!/no-such-test-interpreter\n");
    }

    #[test]
    fn late_heartbeat_preserves_newer_journal() {
        let dir = tempfile::tempdir().unwrap();
        let hbbs = dir.path().join("hbbs");
        let mut txn = Transaction {
            state: "trial".to_string(),
            old_version: "v1.1.16-tony.1".to_string(),
            new_version: "v1.1.16-tony.2".to_string(),
            manual: false,
            quarantined_versions: Vec::new(),
            binaries: vec![BinaryTransaction {
                name: "hbbs".to_string(),
                previous: "hbbs.previous-1".to_string(),
                old_hash: "a".repeat(64),
                new_hash: "b".repeat(64),
            }],
        };
        let expected = txn.new_version.clone();
        save_transaction(&hbbs, &txn).unwrap();
        mark_trial_healthy(&hbbs, &expected).unwrap();
        assert_eq!(load_transaction(&hbbs).unwrap().unwrap().state, "healthy");
        for state in ["rolled_back", "prepared", "trial"] {
            txn.state = state.to_string();
            if state == "trial" {
                txn.new_version = "v1.1.16-tony.3".to_string();
            }
            save_transaction(&hbbs, &txn).unwrap();
            mark_trial_healthy(&hbbs, &expected).unwrap();
            assert_eq!(load_transaction(&hbbs).unwrap(), Some(txn.clone()));
        }
    }

    #[cfg(unix)]
    fn run_supervisor_failure(state: &str, bad_script: &[u8]) {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        use tempfile::tempdir;

        let dir = tempdir().unwrap();
        let hbbs = dir.path().join("hbbs");
        let prev_name = "hbbs.previous-100";
        let prev_path = dir.path().join(prev_name);

        // Old binary exits 0 cleanly (simulating a clean stop after recovery)
        let old_script = b"#!/bin/sh\nexit 0\n";

        fs::write(&prev_path, old_script).unwrap();
        fs::set_permissions(&prev_path, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(&hbbs, bad_script).unwrap();
        fs::set_permissions(&hbbs, fs::Permissions::from_mode(0o755)).unwrap();

        let txn = Transaction {
            state: state.to_string(),
            old_version: "v1.1.16-tony.1".to_string(),
            new_version: "v1.1.16-tony.2".to_string(),
            manual: false,
            quarantined_versions: Vec::new(),
            binaries: vec![BinaryTransaction {
                name: "hbbs".to_string(),
                previous: prev_name.to_string(),
                old_hash: file_hash(&prev_path).unwrap(),
                new_hash: file_hash(&hbbs).unwrap(),
            }],
        };
        save_transaction(&hbbs, &txn).unwrap();

        let shutdown = Arc::new(AtomicBool::new(false));
        let result = supervise_hbbs(&hbbs, &[], WatchdogOptions::default(), shutdown, None);

        let final_txn = load_transaction(&hbbs).unwrap().unwrap();
        if state == "healthy" {
            assert_eq!(result, Err("server_child_failed".to_string()));
            assert_eq!(fs::read(&hbbs).unwrap(), bad_script);
            assert_eq!(final_txn, txn);
        } else {
            result.unwrap();
            assert_eq!(fs::read(&hbbs).unwrap(), old_script);
            assert_eq!(final_txn.state, "rolled_back");
            assert!(!final_txn.manual);
        }
    }
}

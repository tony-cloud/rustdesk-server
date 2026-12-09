// https://tools.ietf.org/rfc/rfc5128.txt
// https://blog.csdn.net/bytxl/article/details/44344855

use flexi_logger::*;
use hbb_common::{bail, config::RENDEZVOUS_PORT, ResultType};
use hbbs::{common::*, *};
use rocket::{
    config::LogLevel,
    data::{Limits, ToByteUnit},
};

use std::thread;
mod json_log;
use sctgdesk_api_server::{build_rocket, rocket_secret_key};

const RMEM: usize = 0;
const API_PORT: i32 = 21114;

fn build_version() -> &'static str {
    option_env!("SERVER_BUILD_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"))
}

fn get_rocket_log_level() -> LogLevel {
    let log_level_env = std::env::var("RUST_LOG").unwrap_or_else(|_| "info".to_string());
    match log_level_env.as_str() {
        "off" => return LogLevel::Off,
        "error" => return LogLevel::Critical,
        "warn" => return LogLevel::Normal,
        "info" => return LogLevel::Normal,
        "debug" => return LogLevel::Debug,
        "trace" => return LogLevel::Debug,
        _ => return LogLevel::Off,
    }
}
async fn start_rocket(port: i32) -> ResultType<()> {
    let figment = rocket::Config::figment()
        .merge(("address", "0.0.0.0"))
        .merge(("port", port))
        .merge(("log_level", get_rocket_log_level()))
        .merge(("secret_key", rocket_secret_key()))
        .merge(("ident", format!("SCTGDeskServer/{}", build_version())))
        .merge(("limits", Limits::new().limit("json", 2.mebibytes())));
    let _rocket = build_rocket(figment).await.ignite().await?.launch().await;
    Ok(())
}

fn log_format(
    write: &mut dyn std::io::Write,
    now: &mut DeferredNow,
    record: &Record,
) -> Result<(), std::io::Error> {
    let file = record.file().unwrap_or("unknown");
    let line = record.line().unwrap_or(0);
    let file = file.rsplitn(2, '/').next().unwrap_or(file); // Obtenez seulement le nom du fichier, pas le chemin complet
    let timestamp = now.now().to_string();
    write!(
        write,
        "{} [{}] {}:{} - {}",
        timestamp,
        record.level(),
        file,
        line,
        record.args()
    )
}

/// As a Windows service (`hbbs --windows-service`, see docs/windows.md) the program talks to the service manager and
/// runs `run_server` as its body; otherwise it is the usual console program.
fn main() -> ResultType<()> {
    enter_data_dir()?;
    if hbbs::windows_service::requested() {
        return hbbs::windows_service::run("hbbs", run_server);
    }
    run_server()
}

fn run_server() -> ResultType<()> {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    if !self_update::supervisor::is_supervised()
        && !self_update::supervisor::supervisor_disabled()
        && !self_update::supervisor::is_meta_command(&raw_args)
    {
        let executable = self_update::supervisor::current_executable()?;
        let child_args = self_update::supervisor::child_args(&raw_args);
        let shutdown = hbbs::windows_service::shutdown_flag();
        self_update::supervisor::spawn_signal_handler(std::sync::Arc::clone(&shutdown));
        let log_dir = hbbs::windows_service::log_dir();
        if let Err(err) = self_update::supervisor::supervise_hbbs(
            &executable,
            &child_args,
            self_update::supervisor::WatchdogOptions::default(),
            shutdown,
            log_dir.as_deref(),
        ) {
            bail!("{err}");
        }
        return Ok(());
    }

    let logger = Logger::try_with_env_or_str("info")?;
    // a service has no console: its log goes to files (rotated) in the data directory
    let logger = match hbbs::windows_service::log_dir() {
        Some(dir) => logger
            .log_to_file(
                FileSpec::default()
                    .directory(dir)
                    .basename("hbbs")
                    .suppress_timestamp(),
            )
            .rotate(
                Criterion::Size(10_000_000),
                Naming::Numbers,
                Cleanup::KeepLogFiles(5),
            )
            .append(),
        None => logger.log_to_stdout(),
    };
    let _logger = logger
        .format(json_log::format_or(log_format))
        .write_mode(WriteMode::Async)
        .start()?;
    let args = format!(
        "-c --config=[FILE] +takes_value 'Sets a custom config file'
        -a, --api-port=[NUMBER(default={API_PORT})] 'Sets the listening port of API server'
        -p, --port=[NUMBER(default={RENDEZVOUS_PORT})] 'Sets the listening port'
        -s, --serial=[NUMBER(default=0)] 'Sets configure update serial number'
        -R, --rendezvous-servers=[HOSTS] 'Sets rendezvous servers, separated by comma'
        -u, --software-url=[URL] 'Sets download url of RustDesk software of newest version'
        -r, --relay-servers=[HOST] 'Sets the default relay servers, separated by comma'
        -M, --rmem=[NUMBER(default={RMEM})] 'Sets UDP recv buffer size, set system rmem_max first, e.g., sudo sysctl -w net.core.rmem_max=52428800. vi /etc/sysctl.conf, net.core.rmem_max=52428800, sudo sysctl –p'
        , --mask=[MASK] 'Determine if the connection comes from LAN, e.g. 192.168.0.0/16'
        -k, --key=[KEY] 'Only allow the client with the same key'
        , --logged-in-only 'Only allow logged in user to control'
        , --allow-remote-backup 'Lets an administrator download a backup (database, key pair and configuration) with GET /api/backup; can also be set with ALLOW_REMOTE_BACKUP=Y'
        , --windows-service 'Runs hbbs as a Windows service (put it in the binPath of sc.exe create, not for a console)'
        , --require-kx-v1 'Refuse TCP key exchange version 0 (clients older than the signed key exchange); can also be set with REQUIRE_KX_V1=Y'",
    );
    init_args(&args, "hbbs", "RustDesk ID/Rendezvous Server");
    let port = get_arg_or("port", RENDEZVOUS_PORT.to_string()).parse::<i32>()?;
    if port < 3 {
        bail!("Invalid port");
    }
    let api_port = get_arg_or("api-port", API_PORT.to_string()).parse::<i32>()?;
    if std::env::var("API_SERVER").map_or(true, |value| value.is_empty()) {
        std::env::set_var("API_SERVER", format!("http://127.0.0.1:{api_port}"));
    }
    let rmem = get_arg("rmem").parse::<usize>().unwrap_or(RMEM);
    let serial: i32 = get_arg("serial").parse().unwrap_or(0);

    // Keep the API, rendezvous and grant validation on the same database.
    let db_path = sctgdesk_api_server::database_path();
    #[cfg(all(windows, not(debug_assertions)))]
    let db_path = if std::env::var_os("DB_URL").is_none() && !db_path.exists() {
        hbb_common::config::Config::icon_path()
            .parent()
            .map(|parent| parent.join(&db_path))
            .filter(|legacy_path| legacy_path.is_file())
            .unwrap_or(db_path)
    } else {
        db_path
    };
    std::env::set_var("DB_URL", &db_path);
    std::env::set_var("MAIN_PKG_VERSION", build_version());
    let handle = thread::spawn(move || {
        let rt = rocket::tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            let _ = sctgdesk_api_server::ApiState::new_with_db(&db_path).await;
        });
    });
    handle.join().unwrap();
    let rocket_thread = thread::spawn(move || {
        let _ = rocket::async_main(start_rocket(api_port));
    });
    if api_port > 0 && api_port <= u16::MAX as i32 {
        self_update::supervisor::spawn_hbbs_heartbeat(api_port as u16, build_version());
    }

    RendezvousServer::start(port, serial, &get_arg_or("key", "-".to_owned()), rmem)?;
    let _ = rocket_thread.join();
    Ok(())
}

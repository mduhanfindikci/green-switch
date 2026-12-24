#![forbid(unsafe_code)]

use clap::Parser;
use green_switch_core::find_door;
use green_switch_engine::{EngineConfig, RunningEngine};
use green_switch_helper::protocol::{DEFAULT_SOCKET_PATH, HelperRequest, HelperResponse};
use green_switch_helper::server::{
    IpcServerConfig, ParentAliveCheck, RequestHandler, run_ipc_server,
};
use green_switch_netguard::{
    AtomicSnapshotStore, UninstallEngine, UninstallOptions, lease::restore_network_to_baseline,
};
use std::path::PathBuf;
use std::process::{Command, ExitCode};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;

/// Green Switch — Minimal Privileged Network Helper
///
/// Accepts strictly typed built-in door commands only from `--allowed-uid` (verified via
/// kernel `peer_cred().uid()` and `0o600` socket permissions) and restores the network
/// automatically when `--parent-pid` exits.
#[derive(Debug, Parser)]
#[command(name = "green-switch-helper", version, about)]
struct Cli {
    /// Local Unix domain socket path to listen on
    #[arg(long, default_value = DEFAULT_SOCKET_PATH)]
    socket: PathBuf,

    /// Single macOS user ID (UID) authorized to connect to this helper
    #[arg(long)]
    allowed_uid: u32,

    /// Parent UI process ID to monitor — helper restores network and exits if parent dies
    #[arg(long)]
    parent_pid: Option<u32>,
}

struct HelperState {
    active_door_id: Option<String>,
    engine: Option<RunningEngine>,
}

#[tokio::main]
async fn main() -> ExitCode {
    // Ignore SIGHUP cleanly when launched via Authorization Services / trampoline.
    let _sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).ok();
    let cli = Cli::parse();

    let state = Arc::new(Mutex::new(HelperState {
        active_door_id: None,
        engine: None,
    }));

    let handler: RequestHandler = {
        let shared = Arc::clone(&state);
        Arc::new(move |request| {
            let st = Arc::clone(&shared);
            Box::pin(async move {
                let mut guard = st.lock().await;
                process_request(request, &mut guard).await
            })
        })
    };

    let parent_check: Option<ParentAliveCheck> = cli
        .parent_pid
        .map(|pid| Arc::new(move || is_process_alive(pid)) as ParentAliveCheck);

    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
    let signal_task = tokio::spawn(async move {
        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
        let _ = shutdown_tx.send(());
    });

    let config = IpcServerConfig::production(cli.socket.clone(), cli.allowed_uid);
    let server_res = run_ipc_server(config, handler, parent_check, shutdown_rx).await;
    signal_task.abort();

    // Guaranteed shutdown cleanup: stop active engine and restore network baseline.
    let mut guard = state.lock().await;
    if let Some(engine) = guard.engine.take() {
        let _ = engine.stop().await;
    }

    match server_res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!(
                "IPC sunucusu başlatılamadı ({}): {err}",
                cli.socket.display()
            );
            ExitCode::FAILURE
        }
    }
}

async fn process_request(
    request: HelperRequest,
    state: &mut HelperState,
) -> (HelperResponse, bool) {
    match request {
        HelperRequest::Ping => (
            HelperResponse::Pong {
                helper_pid: std::process::id(),
                active_door_id: state.active_door_id.clone(),
                helper_version: env!("CARGO_PKG_VERSION").to_string(),
            },
            false,
        ),

        HelperRequest::GetStatus => {
            let (lease_status, stats) = match &state.engine {
                Some(engine) => (
                    engine.inspect_lease_status().ok(),
                    Some(engine.stats_snapshot()),
                ),
                None => (None, None),
            };
            (
                HelperResponse::Status {
                    active_door_id: state.active_door_id.clone(),
                    lease_status,
                    stats,
                },
                false,
            )
        }

        HelperRequest::StartDoor { door_id } => {
            if state.active_door_id.as_deref() == Some(door_id.as_str())
                && let Some(engine) = &state.engine
            {
                return (
                    HelperResponse::DoorStarted {
                        door_id,
                        lease_status: engine.inspect_lease_status().ok(),
                    },
                    false,
                );
            }

            let Some(door) = find_door(&door_id) else {
                return (
                    HelperResponse::Error {
                        user_message_tr: format!(
                            "'{door_id}' kapı profili bu sürümde tanımlı değil."
                        ),
                        technical: format!("unknown built-in door: {door_id}"),
                    },
                    false,
                );
            };

            if let Some(prev) = state.engine.take() {
                let _ = prev.stop().await;
                state.active_door_id = None;
            }

            let config = EngineConfig::for_door(door);
            match RunningEngine::start(config).await {
                Ok(engine) => {
                    tokio::time::sleep(Duration::from_millis(40)).await;
                    let lease_status = engine.inspect_lease_status().ok();
                    state.active_door_id = Some(door_id.clone());
                    state.engine = Some(engine);
                    (
                        HelperResponse::DoorStarted {
                            door_id,
                            lease_status,
                        },
                        false,
                    )
                }
                Err(err) => (
                    HelperResponse::Error {
                        user_message_tr: err.user_message_tr(),
                        technical: err.to_string(),
                    },
                    false,
                ),
            }
        }

        HelperRequest::StopDoor => {
            state.active_door_id = None;
            let resp = if let Some(engine) = state.engine.take() {
                match engine.stop().await {
                    Ok(restore) => HelperResponse::DoorStopped { restore },
                    Err(err) => HelperResponse::Error {
                        user_message_tr: err.user_message_tr(),
                        technical: err.to_string(),
                    },
                }
            } else {
                let backup_path = AtomicSnapshotStore::default_path();
                match restore_network_to_baseline(&backup_path) {
                    Ok(restore) => HelperResponse::DoorStopped { restore },
                    Err(err) => HelperResponse::Error {
                        user_message_tr: err.user_message_tr(),
                        technical: err.to_string(),
                    },
                }
            };
            (resp, false)
        }

        HelperRequest::RestoreNetwork => {
            state.active_door_id = None;
            if let Some(engine) = state.engine.take() {
                let _ = engine.stop().await;
            }
            let backup_path = AtomicSnapshotStore::default_path();
            let resp = match restore_network_to_baseline(&backup_path) {
                Ok(restore) => HelperResponse::NetworkRestored { restore },
                Err(err) => HelperResponse::Error {
                    user_message_tr: err.user_message_tr(),
                    technical: err.to_string(),
                },
            };
            (resp, false)
        }

        HelperRequest::UninstallAll { include_app_bundle } => {
            state.active_door_id = None;
            if let Some(engine) = state.engine.take() {
                let _ = engine.stop().await;
            }

            // Security boundary (A1): root helper ONLY cleans fixed system paths.
            let opts = UninstallOptions::system_only(false, include_app_bundle);
            let resp = match UninstallEngine::execute(&opts) {
                Ok(report) => HelperResponse::Uninstalled { report },
                Err(err) => HelperResponse::Error {
                    user_message_tr: err.user_message_tr(),
                    technical: err.to_string(),
                },
            };
            (resp, true)
        }

        HelperRequest::ShutdownHelper => {
            state.active_door_id = None;
            let restore = if let Some(engine) = state.engine.take() {
                engine.stop().await.ok()
            } else {
                None
            };
            (HelperResponse::ShuttingDown { restore }, true)
        }
    }
}

fn is_process_alive(pid: u32) -> bool {
    Command::new("/bin/kill")
        .args(["-0", &pid.to_string()])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

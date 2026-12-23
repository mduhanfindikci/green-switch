#![forbid(unsafe_code)]

use clap::Parser;
use green_switch_core::find_door;
use green_switch_engine::{EngineConfig, RunningEngine};
use green_switch_helper::protocol::{
    DEFAULT_SOCKET_PATH, HelperRequest, HelperResponse, MAX_IPC_LINE_BYTES,
};
use green_switch_netguard::{
    AtomicSnapshotStore, UninstallEngine, UninstallOptions, UninstallRoots,
    lease::restore_network_to_baseline,
};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};

/// Yeşil Anahtar — Minimal Ayrıcalıklı Ağ Yardımcısı
///
/// Yalnızca yetkili yerel kullanıcının (`--allowed-uid`) gönderdiği gömülü kapı komutlarını
/// çalıştırır; UI süreci kapandığında (`--parent-pid`) ağı otomatik ilk haline döndürüp çıkar.
#[derive(Debug, Parser)]
#[command(name = "green-switch-helper", version, about)]
struct Cli {
    /// Dinlenecek yerel Unix domain socket yolu
    #[arg(long, default_value = DEFAULT_SOCKET_PATH)]
    socket: PathBuf,

    /// Sokete bağlanmasına izin verilen tek macOS kullanıcı kimliği (UID)
    #[arg(long)]
    allowed_uid: u32,

    /// İzlenecek arayüz (UI) süreç kimliği — UI ölürse yardımcı ağı geri yükleyip otomatik kapanır
    #[arg(long)]
    parent_pid: Option<u32>,
}

struct HelperState {
    active_door_id: Option<String>,
    engine: Option<RunningEngine>,
    should_exit: bool,
    /// Kaldırma sonrası WKWebView çıkışında yeniden oluşturulan önbellekleri süpürmek için bilgi.
    post_exit_sweep: Option<(u32, UninstallOptions)>,
}

#[tokio::main]
async fn main() -> ExitCode {
    // `authtrampoline` kabuk çıkışı sırasında olası SIGHUP sinyallerini en başta güvenle yut.
    let _sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).ok();
    let cli = Cli::parse();

    // Önceki çalışmadan kalmış eski soket dosyasını temizle
    if cli.socket.exists() {
        let _ = fs::remove_file(&cli.socket);
    }

    let listener = match UnixListener::bind(&cli.socket) {
        Ok(l) => l,
        Err(err) => {
            eprintln!("Soket açılamadı ({}): {err}", cli.socket.display());
            return ExitCode::FAILURE;
        }
    };

    // Sokete bağlanabilme izni ver; ancak HER bağlantıda macOS çekirdek `peer_cred().uid()`
    // kontrolüyle YALNIZCA `--allowed-uid` (veya root) kabul edilir!
    let _ = fs::set_permissions(&cli.socket, fs::Permissions::from_mode(0o666));

    let mut state = HelperState {
        active_door_id: None,
        engine: None,
        should_exit: false,
        post_exit_sweep: None,
    };

    let mut parent_check = tokio::time::interval(Duration::from_secs(2));
    parent_check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let _ = parent_check.tick().await;

    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();

    loop {
        if state.should_exit {
            break;
        }

        tokio::select! {
            accept_res = listener.accept() => {
                if let Ok((stream, _addr)) = accept_res {
                    handle_connection(stream, cli.allowed_uid, &mut state).await;
                }
            }
            _ = tokio::signal::ctrl_c() => {
                break;
            }
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                break;
            }
            _ = parent_check.tick() => {
                if let Some(pid) = cli.parent_pid
                    && !is_process_alive(pid)
                {
                    break;
                }
            }
        }
    }

    // Önce dinleyiciyi kapat ve soket dosyasını hemen sil ki bekleyen başka bir istemci
    // post-exit süpürme sırasında eski sokete takılmasın!
    drop(listener);
    let _ = fs::remove_file(&cli.socket);

    // Garantili kapanış: aktif motor varsa durdur ve ağı ilk haline döndür
    if let Some(engine) = state.engine.take() {
        let _ = engine.stop().await;
    }

    // Kaldırma işlemi istendiyse, arayüz (WKWebView) tamamen kapandıktan sonra
    // macOS WebKit'in kapanışta yeniden oluşturabileceği önbellek/destek klasörlerini son kez süpür!
    if let Some((ui_pid, sweep_opts)) = state.post_exit_sweep.take() {
        for _ in 0..240 {
            if !is_process_alive(ui_pid) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        tokio::time::sleep(Duration::from_millis(400)).await;
        let _ = UninstallEngine::execute(&sweep_opts);
    }

    ExitCode::SUCCESS
}

async fn handle_connection(mut stream: UnixStream, allowed_uid: u32, state: &mut HelperState) {
    // Çekirdek seviyesi UID doğrulaması (`getpeereid` / `LOCAL_PEERCRED`)
    let Ok(cred) = stream.peer_cred() else {
        return;
    };
    let peer_uid = cred.uid();
    if peer_uid != allowed_uid && peer_uid != 0 {
        return;
    }

    let (read_half, mut write_half) = stream.split();
    let mut reader = BufReader::new(read_half);
    let mut raw_line = String::new();

    match reader.read_line(&mut raw_line).await {
        Ok(0) | Err(_) => return,
        Ok(n) if n > MAX_IPC_LINE_BYTES => {
            let _ = write_response(
                &mut write_half,
                &HelperResponse::Error {
                    user_message_tr: "Geçersiz komut boyutu.".to_string(),
                    technical: "IPC satırı azami boyutu aştı".to_string(),
                },
            )
            .await;
            return;
        }
        Ok(_) => {}
    }

    let request = match serde_json::from_str::<HelperRequest>(raw_line.trim()) {
        Ok(req) => req,
        Err(err) => {
            let _ = write_response(
                &mut write_half,
                &HelperResponse::Error {
                    user_message_tr: "İstek anlaşılamadı.".to_string(),
                    technical: err.to_string(),
                },
            )
            .await;
            return;
        }
    };

    let response = process_request(request, state).await;
    let _ = write_response(&mut write_half, &response).await;
}

async fn process_request(request: HelperRequest, state: &mut HelperState) -> HelperResponse {
    match request {
        HelperRequest::Ping => HelperResponse::Pong {
            helper_pid: std::process::id(),
            active_door_id: state.active_door_id.clone(),
        },

        HelperRequest::GetStatus => {
            let (lease_status, stats) = match &state.engine {
                Some(engine) => (
                    engine.inspect_lease_status().ok(),
                    Some(engine.stats_snapshot()),
                ),
                None => (None, None),
            };
            HelperResponse::Status {
                active_door_id: state.active_door_id.clone(),
                lease_status,
                stats,
            }
        }

        HelperRequest::StartDoor { door_id } => {
            // Aynı kapı zaten açıksa tekrar başlatma
            if state.active_door_id.as_deref() == Some(door_id.as_str())
                && let Some(engine) = &state.engine
            {
                return HelperResponse::DoorStarted {
                    door_id,
                    lease_status: engine.inspect_lease_status().ok(),
                };
            }

            // Yalnızca derleme zamanında gömülü profiller kabul edilir!
            let Some(door) = find_door(&door_id) else {
                return HelperResponse::Error {
                    user_message_tr: format!("'{door_id}' kapı profili bu sürümde tanımlı değil."),
                    technical: format!("unknown built-in door: {door_id}"),
                };
            };

            // Önce başka açık kapı varsa temizce kapat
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
                    HelperResponse::DoorStarted {
                        door_id,
                        lease_status,
                    }
                }
                Err(err) => HelperResponse::Error {
                    user_message_tr: err.user_message_tr(),
                    technical: err.to_string(),
                },
            }
        }

        HelperRequest::StopDoor => {
            state.active_door_id = None;
            if let Some(engine) = state.engine.take() {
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
            }
        }

        HelperRequest::RestoreNetwork => {
            state.active_door_id = None;
            if let Some(engine) = state.engine.take() {
                let _ = engine.stop().await;
            }
            let backup_path = AtomicSnapshotStore::default_path();
            match restore_network_to_baseline(&backup_path) {
                Ok(restore) => HelperResponse::NetworkRestored { restore },
                Err(err) => HelperResponse::Error {
                    user_message_tr: err.user_message_tr(),
                    technical: err.to_string(),
                },
            }
        }

        HelperRequest::UninstallAll {
            include_app_bundle,
            user_home,
            post_exit_wait_pid,
        } => {
            state.active_door_id = None;
            if let Some(engine) = state.engine.take() {
                let _ = engine.stop().await;
            }

            let home_path = Path::new(&user_home);
            let roots = UninstallRoots::from_base_dirs(Path::new("/"), home_path);
            let opts = UninstallOptions {
                dry_run: false,
                include_app_bundle,
                paths: roots,
            };

            if let Some(ui_pid) = post_exit_wait_pid {
                state.post_exit_sweep = Some((ui_pid, opts.clone()));
            }
            state.should_exit = true;
            match UninstallEngine::execute(&opts) {
                Ok(report) => HelperResponse::Uninstalled { report },
                Err(err) => HelperResponse::Error {
                    user_message_tr: err.user_message_tr(),
                    technical: err.to_string(),
                },
            }
        }

        HelperRequest::ShutdownHelper => {
            state.active_door_id = None;
            let restore = if let Some(engine) = state.engine.take() {
                engine.stop().await.ok()
            } else {
                None
            };
            state.should_exit = true;
            HelperResponse::ShuttingDown { restore }
        }
    }
}

async fn write_response(
    writer: &mut tokio::net::unix::WriteHalf<'_>,
    resp: &HelperResponse,
) -> std::io::Result<()> {
    let mut line = serde_json::to_string(resp).unwrap_or_else(|_| {
        r#"{"type":"error","user_message_tr":"Yanıt oluşturulamadı.","technical":"serialize error"}"#
            .to_string()
    });
    line.push('\n');
    writer.write_all(line.as_bytes()).await?;
    writer.flush().await
}

fn is_process_alive(pid: u32) -> bool {
    Command::new("/bin/kill")
        .args(["-0", &pid.to_string()])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

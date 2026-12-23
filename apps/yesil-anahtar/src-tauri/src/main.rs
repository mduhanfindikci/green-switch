#![forbid(unsafe_code)]

mod app_presence;
mod helper_launcher;
mod prefs;
mod tray;

use app_presence::is_any_bundle_running;
use green_switch_core::{
    DiagnosticOptions, DiagnosticReport, DoorProfile, UserDoorPreference, UserPreferences,
    builtin_doors, find_door, run_diagnostics,
};
use green_switch_engine::EngineStatsSnapshot;
use green_switch_helper::{HelperClient, HelperRequest, HelperResponse};
use green_switch_netguard::{
    AtomicSnapshotStore, LeaseStatus, RestoreReport, SystemDiffReport, UninstallEngine,
    UninstallExecutionReport, UninstallOptions, UninstallPlan, capture_network_baseline,
    compute_system_diff, lease::restore_network_to_baseline,
};
use helper_launcher::{current_user_home, ensure_helper_running};
use prefs::{load_preferences, save_preferences};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::Duration;
use tauri::{AppHandle, Emitter, Manager, RunEvent, State, WindowEvent};
use tokio::sync::Mutex;
use tray::{TrayVisualState, set_tray_visual_state, setup_tray, toggle_main_window};

/// Arayüzde her kapı kartı için birleştirilmiş yalın görünüm modeli.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoorCardView {
    pub id: String,
    pub title_tr: String,
    pub subtitle_tr: String,
    pub browser_hint_tr: String,
    pub enabled: bool,
    pub only_when_app_running: bool,
    pub app_is_running: bool,
    pub is_currently_active: bool,
}

/// Ana panelin 3 katmanını besleyen tekil durum anlık görüntüsü.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiStateSnapshot {
    pub visual_state: TrayVisualState,
    pub status_headline_tr: String,
    pub status_subtext_tr: String,
    pub master_enabled: bool,
    pub active_door_id: Option<String>,
    pub helper_connected: bool,
    pub doors: Vec<DoorCardView>,
    pub stats: Option<EngineStatsSnapshot>,
    pub lease_status: Option<LeaseStatus>,
    pub last_error_tr: Option<String>,
}

struct SharedState {
    visual_state: TrayVisualState,
    preferences: UserPreferences,
    active_door_id: Option<String>,
    helper_connected: bool,
    stats: Option<EngineStatsSnapshot>,
    lease_status: Option<LeaseStatus>,
    last_error_tr: Option<String>,
    busy_message_tr: Option<String>,
    /// Kullanıcı "Tamamen Kaldır" çalıştırdıysa çıkışta WebKit önbellek süpürücüsü tetiklenir.
    uninstall_post_exit_sweep_needed: bool,
}

#[derive(Clone)]
struct AppState {
    inner: Arc<Mutex<SharedState>>,
    helper: HelperClient,
}

impl AppState {
    fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(SharedState {
                visual_state: TrayVisualState::Gray,
                preferences: load_preferences(),
                active_door_id: None,
                helper_connected: false,
                stats: None,
                lease_status: None,
                last_error_tr: None,
                busy_message_tr: None,
                uninstall_post_exit_sweep_needed: false,
            })),
            helper: HelperClient::default_local(),
        }
    }

    async fn build_ui_snapshot(&self) -> UiStateSnapshot {
        let doors_def: Vec<DoorProfile> = builtin_doors();
        let guard = self.inner.lock().await;

        let mut door_cards = Vec::with_capacity(doors_def.len());
        for def in doors_def {
            let pref = guard
                .preferences
                .doors
                .iter()
                .find(|p| p.door_id == def.id)
                .cloned()
                .unwrap_or(UserDoorPreference {
                    door_id: def.id.clone(),
                    enabled: false,
                    only_when_app_running: false,
                });

            let app_is_running = is_any_bundle_running(&def.app_presence.macos_bundle_ids);
            let is_currently_active = guard.active_door_id.as_deref() == Some(def.id.as_str());

            door_cards.push(DoorCardView {
                id: def.id,
                title_tr: def.ui.title_tr,
                subtitle_tr: def.ui.subtitle_tr,
                browser_hint_tr: def.ui.browser_hint_tr,
                enabled: pref.enabled,
                only_when_app_running: pref.only_when_app_running,
                app_is_running,
                is_currently_active,
            });
        }

        let master_enabled = guard.preferences.doors.iter().any(|d| d.enabled);
        let active_door_title = guard
            .active_door_id
            .as_deref()
            .and_then(find_door)
            .map(|d| d.ui.title_tr);

        let (status_headline_tr, status_subtext_tr) = match guard.visual_state {
            TrayVisualState::Yellow => (
                guard
                    .busy_message_tr
                    .clone()
                    .unwrap_or_else(|| "Kontrol ediliyor...".to_string()),
                "Ağ ayarlarınız korunuyor, lütfen birkaç saniye bekleyin.".to_string(),
            ),
            TrayVisualState::Green => (
                format!(
                    "Yalnızca {} açık.",
                    active_door_title.as_deref().unwrap_or("Discord")
                ),
                "Diğer bağlantılarınız (bankalar, e-Devlet, oyunlar) normal yolundan akıyor."
                    .to_string(),
            ),
            TrayVisualState::Red => (
                "Bir sorun oluştu — ağ eski haline alındı.".to_string(),
                guard
                    .last_error_tr
                    .clone()
                    .unwrap_or_else(|| "Ağ ayarlarınız güvende.".to_string()),
            ),
            TrayVisualState::Gray => {
                if master_enabled
                    && door_cards
                        .iter()
                        .any(|d| d.enabled && d.only_when_app_running && !d.app_is_running)
                {
                    (
                        "Beklemede — Discord açılınca devreye girecek.".to_string(),
                        "Şu an hiçbir ağ ayarına dokunulmadı; tüm bağlantılarınız normal."
                            .to_string(),
                    )
                } else {
                    (
                        "Yeşil Anahtar kapalı.".to_string(),
                        "Tüm bağlantılarınız normal yolundan akıyor.".to_string(),
                    )
                }
            }
        };

        UiStateSnapshot {
            visual_state: guard.visual_state,
            status_headline_tr,
            status_subtext_tr,
            master_enabled,
            active_door_id: guard.active_door_id.clone(),
            helper_connected: guard.helper_connected,
            doors: door_cards,
            stats: guard.stats.clone(),
            lease_status: guard.lease_status.clone(),
            last_error_tr: guard.last_error_tr.clone(),
        }
    }
}

async fn emit_state_update(app: &AppHandle, state: &AppState) -> UiStateSnapshot {
    let snap = state.build_ui_snapshot().await;
    set_tray_visual_state(app, snap.visual_state);
    let _ = app.emit("state-changed", &snap);
    snap
}

/// Aktif tercih ve `only_when_app_running` kuralına göre motoru açar veya kapatır.
async fn reconcile_engine(
    app: &AppHandle,
    state: &AppState,
    allow_elevation_prompt: bool,
) -> UiStateSnapshot {
    let desired_door: Option<String> = {
        let guard = state.inner.lock().await;
        guard.preferences.doors.iter().find_map(|pref| {
            if !pref.enabled {
                return None;
            }
            let def = find_door(&pref.door_id)?;
            if pref.only_when_app_running
                && !is_any_bundle_running(&def.app_presence.macos_bundle_ids)
            {
                return None;
            }
            Some(pref.door_id.clone())
        })
    };

    let currently_active = { state.inner.lock().await.active_door_id.clone() };
    let any_waiting_for_app = {
        let guard = state.inner.lock().await;
        guard
            .preferences
            .doors
            .iter()
            .any(|p| p.enabled && p.only_when_app_running)
    };

    // Kullanıcı "Sadece Discord açıkken çalıştır" açıkken Anahtarı açtıysa, Discord henüz
    // kapalı olsa bile yönetici onayını tam o tıklama anında alıp yardımcıyı beklemede hazır tutar.
    if allow_elevation_prompt && desired_door.is_none() && any_waiting_for_app {
        if let Err(err_msg) = ensure_helper_running(&state.helper).await {
            let mut guard = state.inner.lock().await;
            guard.helper_connected = false;
            guard.last_error_tr = Some(err_msg.clone());
            if err_msg.contains("iptal edildi") {
                for d in &mut guard.preferences.doors {
                    d.enabled = false;
                }
                let _ = save_preferences(&guard.preferences);
                guard.visual_state = TrayVisualState::Gray;
            } else {
                guard.visual_state = TrayVisualState::Red;
            }
            return emit_state_update(app, state).await;
        }
    }

    if desired_door == currently_active {
        // Durumu tazele (helper açıksa canlı sayaçları al)
        if let Ok(HelperResponse::Status {
            active_door_id,
            lease_status,
            stats,
        }) = state.helper.send(&HelperRequest::GetStatus).await
        {
            let mut guard = state.inner.lock().await;
            guard.helper_connected = true;
            guard.active_door_id = active_door_id;
            guard.lease_status = lease_status;
            guard.stats = stats;
            if guard.visual_state != TrayVisualState::Red {
                guard.visual_state = if guard.active_door_id.is_some() {
                    TrayVisualState::Green
                } else {
                    TrayVisualState::Gray
                };
            }
        }
        return emit_state_update(app, state).await;
    }

    match desired_door {
        Some(door_id) => {
            {
                let mut guard = state.inner.lock().await;
                guard.visual_state = TrayVisualState::Yellow;
                guard.busy_message_tr = Some("Kapı açılıyor...".to_string());
                guard.last_error_tr = None;
            }
            emit_state_update(app, state).await;

            // Helper ayakta değilse ve izin sorulabiliyorsa macOS yetki penceresiyle başlat
            if allow_elevation_prompt {
                if let Err(err_msg) = ensure_helper_running(&state.helper).await {
                    let mut guard = state.inner.lock().await;
                    guard.busy_message_tr = None;
                    guard.helper_connected = false;
                    guard.active_door_id = None;
                    // Kullanıcı iptal ettiyse kırmızı hata yerine temiz kapalı duruma dön
                    if err_msg.contains("iptal edildi") {
                        for d in &mut guard.preferences.doors {
                            d.enabled = false;
                        }
                        let _ = save_preferences(&guard.preferences);
                        guard.visual_state = TrayVisualState::Gray;
                        guard.last_error_tr = Some(err_msg);
                    } else {
                        guard.visual_state = TrayVisualState::Red;
                        guard.last_error_tr = Some(err_msg);
                    }
                    return emit_state_update(app, state).await;
                }
            } else if !matches!(
                state.helper.send(&HelperRequest::Ping).await,
                Ok(HelperResponse::Pong { .. })
            ) {
                let mut guard = state.inner.lock().await;
                guard.busy_message_tr = None;
                guard.visual_state = TrayVisualState::Gray;
                return emit_state_update(app, state).await;
            }

            match state
                .helper
                .send(&HelperRequest::StartDoor {
                    door_id: door_id.clone(),
                })
                .await
            {
                Ok(HelperResponse::DoorStarted {
                    door_id,
                    lease_status,
                }) => {
                    let mut guard = state.inner.lock().await;
                    guard.busy_message_tr = None;
                    guard.helper_connected = true;
                    guard.active_door_id = Some(door_id);
                    guard.lease_status = lease_status;
                    guard.last_error_tr = None;
                    guard.visual_state = TrayVisualState::Green;
                }
                Ok(HelperResponse::Error {
                    user_message_tr, ..
                }) => {
                    let mut guard = state.inner.lock().await;
                    guard.busy_message_tr = None;
                    guard.active_door_id = None;
                    guard.lease_status = None;
                    guard.visual_state = TrayVisualState::Red;
                    guard.last_error_tr = Some(user_message_tr);
                }
                Ok(_) => {
                    let mut guard = state.inner.lock().await;
                    guard.busy_message_tr = None;
                    guard.visual_state = TrayVisualState::Red;
                    guard.last_error_tr =
                        Some("Yardımcı servisten beklenmeyen yanıt alındı.".to_string());
                }
                Err(err) => {
                    let mut guard = state.inner.lock().await;
                    guard.busy_message_tr = None;
                    guard.helper_connected = false;
                    guard.active_door_id = None;
                    guard.visual_state = TrayVisualState::Red;
                    guard.last_error_tr = Some(format!(
                        "Yardımcı servisle bağlantı kurulamadı ({err}). Ağ ayarlarınız korundu."
                    ));
                }
            }
        }
        None => {
            {
                let mut guard = state.inner.lock().await;
                guard.visual_state = TrayVisualState::Yellow;
                guard.busy_message_tr = Some("Kapatılıyor ve ağ ilk haline dönüyor...".to_string());
            }
            emit_state_update(app, state).await;

            match state.helper.send(&HelperRequest::StopDoor).await {
                Ok(HelperResponse::DoorStopped { .. }) => {
                    let mut guard = state.inner.lock().await;
                    guard.busy_message_tr = None;
                    guard.active_door_id = None;
                    guard.lease_status = None;
                    guard.stats = None;
                    guard.last_error_tr = None;
                    guard.visual_state = TrayVisualState::Gray;
                }
                Ok(HelperResponse::Error {
                    user_message_tr, ..
                }) => {
                    let mut guard = state.inner.lock().await;
                    guard.busy_message_tr = None;
                    guard.active_door_id = None;
                    guard.visual_state = TrayVisualState::Red;
                    guard.last_error_tr = Some(user_message_tr);
                }
                _ => {
                    let mut guard = state.inner.lock().await;
                    guard.busy_message_tr = None;
                    guard.helper_connected = false;
                    guard.active_door_id = None;
                    guard.lease_status = None;
                    guard.stats = None;
                    guard.visual_state = TrayVisualState::Gray;
                }
            }
        }
    }

    emit_state_update(app, state).await
}

#[tauri::command]
async fn get_ui_state(app: AppHandle, state: State<'_, AppState>) -> Result<UiStateSnapshot, String> {
    if let Ok(HelperResponse::Status {
        active_door_id,
        lease_status,
        stats,
    }) = state.helper.send(&HelperRequest::GetStatus).await
    {
        let mut guard = state.inner.lock().await;
        guard.helper_connected = true;
        guard.active_door_id = active_door_id;
        guard.lease_status = lease_status;
        guard.stats = stats;
        if guard.visual_state != TrayVisualState::Yellow && guard.visual_state != TrayVisualState::Red
        {
            guard.visual_state = if guard.active_door_id.is_some() {
                TrayVisualState::Green
            } else {
                TrayVisualState::Gray
            };
        }
    }
    Ok(emit_state_update(&app, &state).await)
}

#[tauri::command]
async fn toggle_master_switch(
    app: AppHandle,
    state: State<'_, AppState>,
    enable: bool,
) -> Result<UiStateSnapshot, String> {
    {
        let mut guard = state.inner.lock().await;
        if guard.preferences.doors.is_empty() {
            guard.preferences = UserPreferences::default_mvp();
        }
        if let Some(first) = guard.preferences.doors.first_mut() {
            first.enabled = enable;
        }
        guard.last_error_tr = None;
        save_preferences(&guard.preferences)?;
    }
    Ok(reconcile_engine(&app, &state, enable).await)
}

#[tauri::command]
async fn set_door_preference(
    app: AppHandle,
    state: State<'_, AppState>,
    door_id: String,
    enabled: bool,
    only_when_app_running: bool,
) -> Result<UiStateSnapshot, String> {
    if find_door(&door_id).is_none() {
        return Err(format!("'{door_id}' kapı profili bulunamadı."));
    }
    {
        let mut guard = state.inner.lock().await;
        if let Some(existing) = guard
            .preferences
            .doors
            .iter_mut()
            .find(|d| d.door_id == door_id)
        {
            existing.enabled = enabled;
            existing.only_when_app_running = only_when_app_running;
        } else {
            guard.preferences.doors.push(UserDoorPreference {
                door_id,
                enabled,
                only_when_app_running,
            });
        }
        guard.last_error_tr = None;
        save_preferences(&guard.preferences)?;
    }
    Ok(reconcile_engine(&app, &state, enabled).await)
}

#[tauri::command]
async fn run_connection_test(
    app: AppHandle,
    state: State<'_, AppState>,
    door_id: String,
) -> Result<DiagnosticReport, String> {
    let prev_state = {
        let mut guard = state.inner.lock().await;
        let prev = guard.visual_state;
        guard.visual_state = TrayVisualState::Yellow;
        guard.busy_message_tr = Some("Bağlantı test ediliyor (sisteme dokunulmadan)...".to_string());
        prev
    };
    emit_state_update(&app, &state).await;

    let opts = DiagnosticOptions {
        door_id,
        ..DiagnosticOptions::default()
    };
    let result = run_diagnostics(opts).await;

    {
        let mut guard = state.inner.lock().await;
        guard.busy_message_tr = None;
        guard.visual_state = if guard.active_door_id.is_some() {
            TrayVisualState::Green
        } else if prev_state == TrayVisualState::Red {
            TrayVisualState::Red
        } else {
            TrayVisualState::Gray
        };
    }
    emit_state_update(&app, &state).await;

    result.map_err(|err| err.user_message_tr())
}

#[tauri::command]
async fn get_what_changed() -> Result<SystemDiffReport, String> {
    let current = capture_network_baseline().map_err(|e| e.user_message_tr())?;
    let user_store = AtomicSnapshotStore::new(AtomicSnapshotStore::default_path());
    let baseline = match user_store.read_verified() {
        Ok(Some(b)) => b,
        _ => {
            let sys_store = AtomicSnapshotStore::new(AtomicSnapshotStore::system_backup_path());
            match sys_store.read_verified() {
                Ok(Some(b)) => b,
                _ => current.clone(),
            }
        }
    };
    Ok(compute_system_diff(&baseline, &current))
}

#[tauri::command]
async fn restore_network(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<RestoreReport, String> {
    {
        let mut guard = state.inner.lock().await;
        guard.visual_state = TrayVisualState::Yellow;
        guard.busy_message_tr = Some("Ağ ilk haline döndürülüyor...".to_string());
        for d in &mut guard.preferences.doors {
            d.enabled = false;
        }
        let _ = save_preferences(&guard.preferences);
    }
    emit_state_update(&app, &state).await;

    let report = match state.helper.send(&HelperRequest::RestoreNetwork).await {
        Ok(HelperResponse::NetworkRestored { restore }) => Ok(restore),
        Ok(HelperResponse::Error {
            user_message_tr, ..
        }) => Err(user_message_tr),
        _ => {
            let backup_path = AtomicSnapshotStore::default_path();
            restore_network_to_baseline(&backup_path).map_err(|e| e.user_message_tr())
        }
    };

    {
        let mut guard = state.inner.lock().await;
        guard.busy_message_tr = None;
        guard.active_door_id = None;
        guard.lease_status = None;
        guard.stats = None;
        match &report {
            Ok(_) => {
                guard.last_error_tr = None;
                guard.visual_state = TrayVisualState::Gray;
            }
            Err(msg) => {
                guard.last_error_tr = Some(msg.clone());
                guard.visual_state = TrayVisualState::Red;
            }
        }
    }
    emit_state_update(&app, &state).await;
    report
}

#[tauri::command]
async fn get_uninstall_plan(include_app: bool) -> Result<UninstallPlan, String> {
    let opts = UninstallOptions {
        dry_run: true,
        include_app_bundle: include_app,
        ..UninstallOptions::default()
    };
    Ok(UninstallEngine::inspect(&opts))
}

#[tauri::command]
async fn execute_uninstall(
    app: AppHandle,
    state: State<'_, AppState>,
    include_app: bool,
) -> Result<UninstallExecutionReport, String> {
    {
        let mut guard = state.inner.lock().await;
        guard.visual_state = TrayVisualState::Yellow;
        guard.busy_message_tr = Some("Tüm izler ve ayarlar temizleniyor...".to_string());
    }
    emit_state_update(&app, &state).await;

    let plan = UninstallEngine::inspect(&UninstallOptions {
        dry_run: true,
        include_app_bundle: include_app,
        ..UninstallOptions::default()
    });

    let helper_alive = matches!(
        state.helper.send(&HelperRequest::Ping).await,
        Ok(HelperResponse::Pong { .. })
    );

    let report = if helper_alive || plan.needs_root_for_existing {
        if !helper_alive {
            ensure_helper_running(&state.helper).await?;
        }
        match state
            .helper
            .send(&HelperRequest::UninstallAll {
                include_app_bundle: include_app,
                user_home: current_user_home(),
                post_exit_wait_pid: Some(std::process::id()),
            })
            .await
        {
            Ok(HelperResponse::Uninstalled { report }) => report,
            Ok(HelperResponse::Error {
                user_message_tr, ..
            }) => return Err(user_message_tr),
            Err(err) => return Err(format!("Kaldırma sırasında yardımcı iletişim hatası: {err}")),
            Ok(_) => return Err("Kaldırma sırasında beklenmeyen yanıt alındı.".to_string()),
        }
    } else {
        let opts = UninstallOptions {
            dry_run: false,
            include_app_bundle: include_app,
            ..UninstallOptions::default()
        };
        UninstallEngine::execute(&opts).map_err(|e| e.user_message_tr())?
    };

    {
        let mut guard = state.inner.lock().await;
        guard.busy_message_tr = None;
        guard.helper_connected = false;
        guard.active_door_id = None;
        guard.lease_status = None;
        guard.stats = None;
        guard.last_error_tr = None;
        // Bellek içi tercihleri de temiz sıfır duruma al (diske yeniden yazılmaz!)
        guard.preferences = UserPreferences::default_mvp();
        // Kapanışta WebKit'in yeniden oluşturabileceği önbellekleri her durumda süpür!
        guard.uninstall_post_exit_sweep_needed = true;
        guard.visual_state = TrayVisualState::Gray;
    }
    emit_state_update(&app, &state).await;
    Ok(report)
}

#[tauri::command]
async fn quit_app(app: AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    let need_local_sweep = state.inner.lock().await.uninstall_post_exit_sweep_needed;
    if need_local_sweep {
        spawn_headless_post_exit_sweep(std::process::id());
    } else {
        let _ = state.helper.send(&HelperRequest::ShutdownHelper).await;
    }
    app.exit(0);
    Ok(())
}

/// WebKit başlatmadan çalışan saf-Rust çıkış sonrası temizleyici.
/// `WKWebView` kapanırken yeniden oluşturduğu `Caches`/`WebKit`/`Application Support`
/// klasörlerini süreç tamamen kapandıktan sonra süpürür (gerçek 0 bayt kalıntı).
fn maybe_run_headless_post_exit_sweep() -> bool {
    let mut args = std::env::args().skip(1);
    if args.next().as_deref() != Some("--post-exit-sweep") {
        return false;
    }
    let wait_pid = args.next().and_then(|s| s.parse::<u32>().ok());
    if let Some(pid) = wait_pid {
        for _ in 0..40 {
            let alive = std::process::Command::new("/bin/kill")
                .args(["-0", &pid.to_string()])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
            if !alive {
                break;
            }
            std::thread::sleep(Duration::from_millis(150));
        }
    }
    std::thread::sleep(Duration::from_millis(350));
    let opts = UninstallOptions {
        dry_run: false,
        include_app_bundle: false,
        ..UninstallOptions::default()
    };
    let _ = UninstallEngine::execute(&opts);
    true
}

fn spawn_headless_post_exit_sweep(ui_pid: u32) {
    if let Ok(exe) = std::env::current_exe() {
        let _ = std::process::Command::new(exe)
            .args(["--post-exit-sweep", &ui_pid.to_string()])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
    }
}

fn main() {
    // WebKit/AppKit HİÇ yüklenmeden önce çıkış sonrası süpürme modunu kontrol et!
    if maybe_run_headless_post_exit_sweep() {
        return;
    }

    let shared_state = AppState::new();
    let state_for_setup = shared_state.clone();
    let state_for_menu = shared_state.clone();
    let state_for_exit = shared_state.clone();

    let app_result = tauri::Builder::default()
        .manage(shared_state)
        .setup(move |app| {
            // macOS menü bar uygulaması davranışı: Dock'ta kalabalık yapmaz, menü barda yaşar
            #[cfg(target_os = "macos")]
            {
                app.set_activation_policy(tauri::ActivationPolicy::Accessory);
            }

            setup_tray(app.handle())?;

            // Pil dostu arka plan gözlemcisi: pencere gizli, kapı kapalı ve otomatik algılama
            // kapalıyken hiçbir sistem çağrısı yapmaz (%0 CPU / maksimum M4 pil ömrü).
            let bg_handle = app.handle().clone();
            let bg_state = state_for_setup.clone();
            tauri::async_runtime::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(3));
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tick.tick().await;
                    let window_visible = bg_handle
                        .get_webview_window("main")
                        .and_then(|w| w.is_visible().ok())
                        .unwrap_or(false);
                    let (is_busy, should_poll) = {
                        let guard = bg_state.inner.lock().await;
                        let busy = guard.visual_state == TrayVisualState::Yellow;
                        let any_auto = guard
                            .preferences
                            .doors
                            .iter()
                            .any(|d| d.enabled && d.only_when_app_running);
                        let active = guard.active_door_id.is_some();
                        (busy, window_visible || any_auto || active)
                    };
                    if !is_busy && should_poll {
                        let _ = reconcile_engine(&bg_handle, &bg_state, false).await;
                    }
                }
            });

            Ok(())
        })
        .on_menu_event(move |app, event| match event.id().as_ref() {
            "tray_toggle_window" => toggle_main_window(app),
            "tray_restore" => {
                let handle = app.clone();
                let st = state_for_menu.clone();
                tauri::async_runtime::spawn(async move {
                    let _ = st.helper.send(&HelperRequest::RestoreNetwork).await;
                    let mut guard = st.inner.lock().await;
                    guard.active_door_id = None;
                    guard.lease_status = None;
                    guard.stats = None;
                    guard.last_error_tr = None;
                    guard.visual_state = TrayVisualState::Gray;
                    for d in &mut guard.preferences.doors {
                        d.enabled = false;
                    }
                    let _ = save_preferences(&guard.preferences);
                    drop(guard);
                    emit_state_update(&handle, &st).await;
                });
            }
            "tray_quit" => {
                let handle = app.clone();
                let st = state_for_menu.clone();
                tauri::async_runtime::spawn(async move {
                    let _ = st.helper.send(&HelperRequest::ShutdownHelper).await;
                    handle.exit(0);
                });
            }
            _ => {}
        })
        .on_window_event(|window, event| {
            // Pencere kapatma düğmesine (×) basıldığında uygulamayı kapatmak yerine menü bara gizle
            if let WindowEvent::CloseRequested { api, .. } = event {
                let _ = window.hide();
                api.prevent_close();
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_ui_state,
            toggle_master_switch,
            set_door_preference,
            run_connection_test,
            get_what_changed,
            restore_network,
            get_uninstall_plan,
            execute_uninstall,
            quit_app,
        ])
        .build(tauri::generate_context!());

    match app_result {
        Ok(app) => app.run(move |_app_handle, event| {
            // Cmd+Q veya macOS oturum kapatma anında yardımcıyı anında kapat ve ağı geri yükle
            if matches!(event, RunEvent::Exit) {
                let state = state_for_exit.clone();
                tauri::async_runtime::block_on(async move {
                    let need_local_sweep = state.inner.lock().await.uninstall_post_exit_sweep_needed;
                    if need_local_sweep {
                        spawn_headless_post_exit_sweep(std::process::id());
                    } else {
                        let _ = tokio::time::timeout(
                            Duration::from_secs(2),
                            state.helper.send(&HelperRequest::ShutdownHelper),
                        )
                        .await;
                    }
                });
            }
        }),
        Err(err) => {
            eprintln!("Yeşil Anahtar başlatılamadı: {err}");
        }
    }
}

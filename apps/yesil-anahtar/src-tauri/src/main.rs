#![forbid(unsafe_code)]

mod app_presence;
mod helper_launcher;
mod prefs;
mod tray;

use app_presence::{
    AppPresenceCache, evaluate_bundle_groups, run_lsappinfo_list, should_query_app_presence,
};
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
use helper_launcher::ensure_helper_running;
use prefs::{load_preferences, save_preferences};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex as StdMutex, MutexGuard};
use std::time::Duration;
use tauri::{AppHandle, Emitter, Manager, RunEvent, State, WindowEvent};
use tokio::sync::Mutex as AsyncMutex;
use tray::{
    TrayVisualState, set_tray_visual_state, setup_tray, toggle_main_window, update_tray_language,
};

/// Door card view model for the UI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoorCardView {
    pub id: String,
    pub title_tr: String,
    pub subtitle_tr: String,
    pub browser_hint_tr: String,
    pub title_en: String,
    pub subtitle_en: String,
    pub browser_hint_en: String,
    pub enabled: bool,
    pub only_when_app_running: bool,
    pub app_is_running: bool,
    pub is_currently_active: bool,
}

/// Complete snapshot powering the 3-layer menubar UI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiStateSnapshot {
    pub language: String,
    pub visual_state: TrayVisualState,
    pub status_headline: String,
    pub status_subtext: String,
    pub master_enabled: bool,
    pub active_door_id: Option<String>,
    pub helper_connected: bool,
    pub doors: Vec<DoorCardView>,
    pub stats: Option<EngineStatsSnapshot>,
    pub lease_status: Option<LeaseStatus>,
    pub last_error: Option<String>,
}

struct SharedState {
    visual_state: TrayVisualState,
    preferences: UserPreferences,
    active_door_id: Option<String>,
    helper_connected: bool,
    stats: Option<EngineStatsSnapshot>,
    lease_status: Option<LeaseStatus>,
    last_error: Option<String>,
    busy_message: Option<String>,
    uninstall_post_exit_sweep_needed: bool,
}

impl SharedState {
    /// Yardımcı servis beklenmedik biçimde kapandığında (`kill -9` / çökme) UI durumunu
    /// dürüstçe günceller: aktif kapıyı temizler, anahtarı kapatır ve kullanıcıya ağın
    /// çekirdek tarafından otomatik ilk haline döndürüldüğünü bildirir.
    fn mark_helper_lost(&mut self) -> bool {
        let was_active = self.active_door_id.is_some();
        let was_connected = self.helper_connected;
        if !was_active && !was_connected {
            return false;
        }
        self.helper_connected = false;
        self.active_door_id = None;
        self.lease_status = None;
        self.stats = None;
        self.busy_message = None;
        if was_active {
            for d in &mut self.preferences.doors {
                d.enabled = false;
            }
            self.visual_state = TrayVisualState::Red;
            self.last_error = Some(if self.preferences.language == "en" {
                "The network helper stopped unexpectedly — your network settings were restored automatically. Click Turn On to resume.".to_string()
            } else {
                "Ağ yardımcısı beklenmedik şekilde kapandı — ağ ayarlarınız otomatik olarak ilk haline döndü. Devam etmek için tekrar Aç'a tıklayın.".to_string()
            });
        } else if self.visual_state != TrayVisualState::Red {
            self.visual_state = TrayVisualState::Gray;
        }
        true
    }
}

#[derive(Clone)]
struct AppState {
    /// Synchronous mutex (`!Send` guard) guarantees at compile time that no lock
    /// is ever held across an `.await` point (eliminating self-deadlocks completely).
    inner: Arc<StdMutex<SharedState>>,
    /// Serializes `reconcile_engine` calls so background polls never race with clicks.
    reconcile_gate: Arc<AsyncMutex<()>>,
    /// 3-second throttled `lsappinfo` cache so app presence runs at most once per turn (B2).
    presence_cache: Arc<StdMutex<AppPresenceCache>>,
    helper: HelperClient,
}

impl AppState {
    fn new() -> Self {
        let mut prefs = load_preferences();
        // On a fresh launch without an active helper, never pretend non-auto doors are active.
        // If a helper IS already running a door, `get_ui_state()` immediately syncs `enabled = true`.
        for d in &mut prefs.doors {
            if !d.only_when_app_running {
                d.enabled = false;
            }
        }
        Self {
            inner: Arc::new(StdMutex::new(SharedState {
                visual_state: TrayVisualState::Gray,
                preferences: prefs,
                active_door_id: None,
                helper_connected: false,
                stats: None,
                lease_status: None,
                last_error: None,
                busy_message: None,
                uninstall_post_exit_sweep_needed: false,
            })),
            reconcile_gate: Arc::new(AsyncMutex::new(())),
            presence_cache: Arc::new(StdMutex::new(AppPresenceCache::default())),
            helper: HelperClient::default_local(),
        }
    }

    fn lock_state(&self) -> MutexGuard<'_, SharedState> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn current_lang(&self) -> String {
        let guard = self.lock_state();
        if guard.preferences.language == "en" {
            "en".to_string()
        } else {
            "tr".to_string()
        }
    }

    /// Evaluates running-app flags for `doors_def` enforcing B2 gating and 3 s throttling:
    /// - Skips `lsappinfo` completely when `!window_visible && !any_auto_enabled`.
    /// - Reuses a single `lsappinfo list` snapshot within any 3-second window (max 1x per turn).
    async fn query_door_presence(
        &self,
        doors_def: &[DoorProfile],
        window_visible: bool,
    ) -> Vec<bool> {
        let any_auto_enabled = {
            let guard = self.lock_state();
            guard
                .preferences
                .doors
                .iter()
                .any(|d| d.enabled && d.only_when_app_running)
        };

        if !should_query_app_presence(window_visible, any_auto_enabled) {
            return vec![false; doors_def.len()];
        }

        let bundle_groups: Vec<Vec<String>> = doors_def
            .iter()
            .map(|def| def.app_presence.macos_bundle_ids.clone())
            .collect();

        let now = std::time::Instant::now();
        {
            let cache = self
                .presence_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(snapshot) = cache.fresh_snapshot_at(now) {
                return evaluate_bundle_groups(snapshot, &bundle_groups);
            }
        }

        let fresh_snapshot = tokio::task::spawn_blocking(run_lsappinfo_list)
            .await
            .ok()
            .flatten();

        let Some(snapshot) = fresh_snapshot else {
            return vec![false; doors_def.len()];
        };

        let flags = evaluate_bundle_groups(&snapshot, &bundle_groups);
        {
            let mut cache = self
                .presence_cache
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            cache.store_snapshot_at(std::time::Instant::now(), snapshot);
        }
        flags
    }

    async fn build_ui_snapshot(&self, window_visible: bool) -> UiStateSnapshot {
        let doors_def: Vec<DoorProfile> = builtin_doors();
        let running_flags = self.query_door_presence(&doors_def, window_visible).await;

        let guard = self.lock_state();
        let is_en = guard.preferences.language == "en";

        let mut door_cards = Vec::with_capacity(doors_def.len());
        for (idx, def) in doors_def.into_iter().enumerate() {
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

            let app_is_running = running_flags.get(idx).copied().unwrap_or(false);
            let is_currently_active = guard.active_door_id.as_deref() == Some(def.id.as_str());

            let (title_en, subtitle_en, browser_hint_en) = if def.id == "discord" {
                (
                    "Discord (Text & Voice)".to_string(),
                    "Messaging, voice channels, and screen sharing".to_string(),
                    "If you use Discord in a browser (Safari/Chrome), keep 'Only run when app is open' unchecked.".to_string(),
                )
            } else {
                (
                    def.ui.title_tr.clone(),
                    def.ui.subtitle_tr.clone(),
                    def.ui.browser_hint_tr.clone(),
                )
            };

            door_cards.push(DoorCardView {
                id: def.id,
                title_tr: def.ui.title_tr,
                subtitle_tr: def.ui.subtitle_tr,
                browser_hint_tr: def.ui.browser_hint_tr,
                title_en,
                subtitle_en,
                browser_hint_en,
                enabled: pref.enabled,
                only_when_app_running: pref.only_when_app_running,
                app_is_running,
                is_currently_active,
            });
        }

        let standby_auto = guard
            .preferences
            .doors
            .iter()
            .any(|d| d.enabled && d.only_when_app_running);
        let master_enabled = guard.active_door_id.is_some()
            || standby_auto
            || (guard.visual_state == TrayVisualState::Yellow
                && guard.preferences.doors.iter().any(|d| d.enabled));

        let active_door_name = guard.active_door_id.as_deref().map(|id| {
            if id == "discord" {
                "Discord".to_string()
            } else {
                id.to_string()
            }
        });

        let (status_headline, status_subtext) = match guard.visual_state {
            TrayVisualState::Yellow => {
                if is_en {
                    (
                        guard
                            .busy_message
                            .clone()
                            .unwrap_or_else(|| "Checking...".to_string()),
                        "Your network settings are protected. Please wait a moment.".to_string(),
                    )
                } else {
                    (
                        guard
                            .busy_message
                            .clone()
                            .unwrap_or_else(|| "Kontrol ediliyor...".to_string()),
                        "Ağ ayarlarınız korunuyor, lütfen birkaç saniye bekleyin.".to_string(),
                    )
                }
            }
            TrayVisualState::Green => {
                let name = active_door_name.as_deref().unwrap_or("Discord");
                if is_en {
                    (
                        format!("Only {name} is unlocked."),
                        "Banking, games, and all other connections stay direct and normal."
                            .to_string(),
                    )
                } else {
                    (
                        format!("Yalnızca {name} açık."),
                        "Bankalar, e-Devlet, oyunlar ve diğer bağlantılarınız normal yolundan akıyor."
                            .to_string(),
                    )
                }
            }
            TrayVisualState::Red => {
                if is_en {
                    (
                        "Issue detected — network restored.".to_string(),
                        guard
                            .last_error
                            .clone()
                            .unwrap_or_else(|| "Your network settings are safe.".to_string()),
                    )
                } else {
                    (
                        "Bir sorun oluştu — ağ eski haline alındı.".to_string(),
                        guard
                            .last_error
                            .clone()
                            .unwrap_or_else(|| "Ağ ayarlarınız güvende.".to_string()),
                    )
                }
            }
            TrayVisualState::Gray => {
                let waiting_for_app = door_cards
                    .iter()
                    .any(|d| d.enabled && d.only_when_app_running && !d.app_is_running);
                if waiting_for_app {
                    if is_en {
                        (
                            "Standby — activates when Discord opens.".to_string(),
                            "No network settings changed yet; everything runs normally."
                                .to_string(),
                        )
                    } else {
                        (
                            "Beklemede — Discord açılınca devreye girecek.".to_string(),
                            "Şu an hiçbir ağ ayarına dokunulmadı; tüm bağlantılarınız normal."
                                .to_string(),
                        )
                    }
                } else if is_en {
                    (
                        "Green Switch is off.".to_string(),
                        "All your connections are running normally.".to_string(),
                    )
                } else {
                    (
                        "Green Switch kapalı.".to_string(),
                        "Tüm bağlantılarınız normal yolundan akıyor.".to_string(),
                    )
                }
            }
        };

        UiStateSnapshot {
            language: if is_en {
                "en".to_string()
            } else {
                "tr".to_string()
            },
            visual_state: guard.visual_state,
            status_headline,
            status_subtext,
            master_enabled,
            active_door_id: guard.active_door_id.clone(),
            helper_connected: guard.helper_connected,
            doors: door_cards,
            stats: guard.stats.clone(),
            lease_status: guard.lease_status.clone(),
            last_error: guard.last_error.clone(),
        }
    }
}

fn is_main_window_visible(app: &AppHandle) -> bool {
    app.get_webview_window("main")
        .and_then(|w| w.is_visible().ok())
        .unwrap_or(false)
}

async fn emit_state_update(app: &AppHandle, state: &AppState) -> UiStateSnapshot {
    let window_visible = is_main_window_visible(app);
    let snap = state.build_ui_snapshot(window_visible).await;
    set_tray_visual_state(app, snap.visual_state, &snap.language);
    let _ = app.emit("state-changed", &snap);
    snap
}

async fn reconcile_engine(
    app: &AppHandle,
    state: &AppState,
    allow_elevation_prompt: bool,
) -> UiStateSnapshot {
    let _gate = state.reconcile_gate.lock().await;
    reconcile_engine_locked(app, state, allow_elevation_prompt).await
}

async fn reconcile_engine_locked(
    app: &AppHandle,
    state: &AppState,
    allow_elevation_prompt: bool,
) -> UiStateSnapshot {
    let lang = state.current_lang();
    let is_en = lang == "en";
    let window_visible = is_main_window_visible(app);

    let (door_prefs, currently_active) = {
        let guard = state.lock_state();
        (
            guard.preferences.doors.clone(),
            guard.active_door_id.clone(),
        )
    };

    let doors_def = builtin_doors();
    // Single throttled presence query per 3 s turn; skipped completely when !window_visible && !any_auto.
    let running_flags = state.query_door_presence(&doors_def, window_visible).await;

    let desired_door: Option<String> = door_prefs.into_iter().find_map(|pref| {
        if !pref.enabled {
            return None;
        }
        let idx = doors_def.iter().position(|d| d.id == pref.door_id)?;
        if pref.only_when_app_running && !running_flags.get(idx).copied().unwrap_or(false) {
            return None;
        }
        Some(pref.door_id)
    });

    let any_waiting_for_app = {
        let guard = state.lock_state();
        guard
            .preferences
            .doors
            .iter()
            .any(|p| p.enabled && p.only_when_app_running)
    };

    if allow_elevation_prompt
        && desired_door.is_none()
        && any_waiting_for_app
        && let Err(err_msg) = ensure_helper_running(&state.helper, &lang).await
    {
        {
            let mut guard = state.lock_state();
            guard.helper_connected = false;
            guard.last_error = Some(err_msg.clone());
            if err_msg.contains("iptal edildi") || err_msg.contains("canceled") {
                for d in &mut guard.preferences.doors {
                    d.enabled = false;
                }
                let _ = save_preferences(&guard.preferences);
                guard.visual_state = TrayVisualState::Gray;
            } else {
                guard.visual_state = TrayVisualState::Red;
            }
        }
        return emit_state_update(app, state).await;
    }

    if desired_door == currently_active {
        if state.helper.ping().await
            && let Ok(HelperResponse::Status {
                active_door_id,
                lease_status,
                stats,
            }) = state.helper.send(&HelperRequest::GetStatus).await
        {
            let mut guard = state.lock_state();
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
        } else {
            let mut guard = state.lock_state();
            if guard.mark_helper_lost() {
                let _ = save_preferences(&guard.preferences);
            }
        }
        return emit_state_update(app, state).await;
    }

    match desired_door {
        Some(door_id) => {
            // In background polling (no prompt allowed), check helper silently before touching UI state.
            if !allow_elevation_prompt && !state.helper.ping().await {
                {
                    let mut guard = state.lock_state();
                    if guard.mark_helper_lost() {
                        let _ = save_preferences(&guard.preferences);
                    }
                }
                return emit_state_update(app, state).await;
            }

            {
                let mut guard = state.lock_state();
                guard.visual_state = TrayVisualState::Yellow;
                guard.busy_message = Some(if is_en {
                    "Unlocking door...".to_string()
                } else {
                    "Kapı açılıyor...".to_string()
                });
                guard.last_error = None;
            }
            emit_state_update(app, state).await;

            if allow_elevation_prompt
                && let Err(err_msg) = ensure_helper_running(&state.helper, &lang).await
            {
                {
                    let mut guard = state.lock_state();
                    guard.busy_message = None;
                    guard.helper_connected = false;
                    guard.active_door_id = None;
                    for d in &mut guard.preferences.doors {
                        d.enabled = false;
                    }
                    let _ = save_preferences(&guard.preferences);
                    guard.last_error = Some(err_msg.clone());
                    guard.visual_state =
                        if err_msg.contains("iptal edildi") || err_msg.contains("canceled") {
                            TrayVisualState::Gray
                        } else {
                            TrayVisualState::Red
                        };
                }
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
                    let mut guard = state.lock_state();
                    guard.busy_message = None;
                    guard.helper_connected = true;
                    guard.active_door_id = Some(door_id);
                    guard.lease_status = lease_status;
                    guard.last_error = None;
                    guard.visual_state = TrayVisualState::Green;
                }
                Ok(HelperResponse::Error {
                    user_message_tr,
                    technical,
                }) => {
                    let mut guard = state.lock_state();
                    guard.busy_message = None;
                    guard.active_door_id = None;
                    guard.lease_status = None;
                    for d in &mut guard.preferences.doors {
                        d.enabled = false;
                    }
                    let _ = save_preferences(&guard.preferences);
                    guard.visual_state = TrayVisualState::Red;
                    guard.last_error = Some(if is_en {
                        format!("Could not activate door ({technical}). Network settings restored.")
                    } else {
                        user_message_tr
                    });
                }
                Ok(_) => {
                    let mut guard = state.lock_state();
                    guard.busy_message = None;
                    guard.visual_state = TrayVisualState::Red;
                    guard.last_error = Some(if is_en {
                        "Unexpected response from helper service.".to_string()
                    } else {
                        "Yardımcı servisten beklenmeyen yanıt alındı.".to_string()
                    });
                }
                Err(err) => {
                    let mut guard = state.lock_state();
                    guard.busy_message = None;
                    guard.helper_connected = false;
                    guard.active_door_id = None;
                    for d in &mut guard.preferences.doors {
                        d.enabled = false;
                    }
                    let _ = save_preferences(&guard.preferences);
                    guard.visual_state = TrayVisualState::Red;
                    guard.last_error = Some(if is_en {
                        format!("Could not reach helper ({err}). Your network settings are safe.")
                    } else {
                        format!(
                            "Yardımcı servisle bağlantı kurulamadı ({err}). Ağ ayarlarınız korundu."
                        )
                    });
                }
            }
        }
        None => {
            {
                let mut guard = state.lock_state();
                guard.visual_state = TrayVisualState::Yellow;
                guard.busy_message = Some(if is_en {
                    "Closing and restoring network...".to_string()
                } else {
                    "Kapatılıyor ve ağ ilk haline dönüyor...".to_string()
                });
            }
            emit_state_update(app, state).await;

            match state.helper.send(&HelperRequest::StopDoor).await {
                Ok(HelperResponse::DoorStopped { .. }) => {
                    let mut guard = state.lock_state();
                    guard.busy_message = None;
                    guard.active_door_id = None;
                    guard.lease_status = None;
                    guard.stats = None;
                    guard.last_error = None;
                    guard.visual_state = TrayVisualState::Gray;
                }
                Ok(HelperResponse::Error {
                    user_message_tr,
                    technical,
                }) => {
                    let mut guard = state.lock_state();
                    guard.busy_message = None;
                    guard.active_door_id = None;
                    guard.visual_state = TrayVisualState::Red;
                    guard.last_error = Some(if is_en { technical } else { user_message_tr });
                }
                _ => {
                    let mut guard = state.lock_state();
                    guard.busy_message = None;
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
async fn get_ui_state(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<UiStateSnapshot, String> {
    if state.helper.ping().await
        && let Ok(HelperResponse::Status {
            active_door_id,
            lease_status,
            stats,
        }) = state.helper.send(&HelperRequest::GetStatus).await
    {
        let mut guard = state.lock_state();
        guard.helper_connected = true;
        if let Some(ref active_id) = active_door_id
            && let Some(d) = guard
                .preferences
                .doors
                .iter_mut()
                .find(|d| d.door_id == *active_id)
        {
            d.enabled = true;
        }
        guard.active_door_id = active_door_id;
        guard.lease_status = lease_status;
        guard.stats = stats;
        if guard.visual_state != TrayVisualState::Yellow
            && guard.visual_state != TrayVisualState::Red
        {
            guard.visual_state = if guard.active_door_id.is_some() {
                TrayVisualState::Green
            } else {
                TrayVisualState::Gray
            };
        }
    } else {
        let mut guard = state.lock_state();
        if guard.mark_helper_lost() {
            let _ = save_preferences(&guard.preferences);
        }
    }
    Ok(emit_state_update(&app, &state).await)
}

#[tauri::command]
async fn set_language(
    app: AppHandle,
    state: State<'_, AppState>,
    language: String,
) -> Result<UiStateSnapshot, String> {
    let normalized = if language == "en" { "en" } else { "tr" };
    let visual = {
        let mut guard = state.lock_state();
        guard.preferences.language = normalized.to_string();
        save_preferences(&guard.preferences)?;
        guard.visual_state
    };
    update_tray_language(&app, visual, normalized);
    Ok(emit_state_update(&app, &state).await)
}

#[tauri::command]
async fn toggle_master_switch(
    app: AppHandle,
    state: State<'_, AppState>,
    enable: bool,
) -> Result<UiStateSnapshot, String> {
    {
        let mut guard = state.lock_state();
        if guard.preferences.doors.is_empty() {
            guard.preferences = UserPreferences::default_mvp();
        }
        if let Some(first) = guard.preferences.doors.first_mut() {
            first.enabled = enable;
        }
        guard.last_error = None;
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
        return Err(format!("Unknown door profile: '{door_id}'"));
    }
    {
        let mut guard = state.lock_state();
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
        guard.last_error = None;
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
    let is_en = state.current_lang() == "en";
    let prev_state = {
        let mut guard = state.lock_state();
        let prev = guard.visual_state;
        guard.visual_state = TrayVisualState::Yellow;
        guard.busy_message = Some(if is_en {
            "Testing connection (read-only)...".to_string()
        } else {
            "Bağlantı test ediliyor (salt okunur)...".to_string()
        });
        prev
    };
    emit_state_update(&app, &state).await;

    let opts = DiagnosticOptions {
        door_id,
        ..DiagnosticOptions::default()
    };
    let result = run_diagnostics(opts).await;

    {
        let mut guard = state.lock_state();
        guard.busy_message = None;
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
    tokio::task::spawn_blocking(|| {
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
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn restore_network(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<RestoreReport, String> {
    let is_en = state.current_lang() == "en";
    {
        let mut guard = state.lock_state();
        guard.visual_state = TrayVisualState::Yellow;
        guard.busy_message = Some(if is_en {
            "Restoring network...".to_string()
        } else {
            "Ağ ilk haline döndürülüyor...".to_string()
        });
        for d in &mut guard.preferences.doors {
            d.enabled = false;
        }
        let _ = save_preferences(&guard.preferences);
    }
    emit_state_update(&app, &state).await;

    let report = if state.helper.ping().await {
        match state.helper.send(&HelperRequest::RestoreNetwork).await {
            Ok(HelperResponse::NetworkRestored { restore }) => Ok(restore),
            Ok(HelperResponse::Error {
                user_message_tr,
                technical,
            }) => Err(if is_en { technical } else { user_message_tr }),
            _ => tokio::task::spawn_blocking(|| {
                let backup_path = AtomicSnapshotStore::default_path();
                restore_network_to_baseline(&backup_path).map_err(|e| e.user_message_tr())
            })
            .await
            .map_err(|e| e.to_string())?,
        }
    } else {
        tokio::task::spawn_blocking(|| {
            let backup_path = AtomicSnapshotStore::default_path();
            restore_network_to_baseline(&backup_path).map_err(|e| e.user_message_tr())
        })
        .await
        .map_err(|e| e.to_string())?
    };

    {
        let mut guard = state.lock_state();
        guard.busy_message = None;
        guard.active_door_id = None;
        guard.lease_status = None;
        guard.stats = None;
        match &report {
            Ok(_) => {
                guard.last_error = None;
                guard.visual_state = TrayVisualState::Gray;
            }
            Err(msg) => {
                guard.last_error = Some(msg.clone());
                guard.visual_state = TrayVisualState::Red;
            }
        }
    }
    emit_state_update(&app, &state).await;
    report
}

#[tauri::command]
async fn get_uninstall_plan(include_app: bool) -> Result<UninstallPlan, String> {
    tokio::task::spawn_blocking(move || {
        let opts = UninstallOptions {
            dry_run: true,
            include_app_bundle: include_app,
            ..UninstallOptions::default()
        };
        UninstallEngine::inspect(&opts)
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn execute_uninstall(
    app: AppHandle,
    state: State<'_, AppState>,
    include_app: bool,
) -> Result<UninstallExecutionReport, String> {
    let lang = state.current_lang();
    let is_en = lang == "en";

    {
        let mut guard = state.lock_state();
        guard.visual_state = TrayVisualState::Yellow;
        guard.busy_message = Some(if is_en {
            "Cleaning all traces and settings...".to_string()
        } else {
            "Tüm izler ve ayarlar temizleniyor...".to_string()
        });
    }
    emit_state_update(&app, &state).await;

    let plan = tokio::task::spawn_blocking(move || {
        UninstallEngine::inspect(&UninstallOptions {
            dry_run: true,
            include_app_bundle: include_app,
            ..UninstallOptions::default()
        })
    })
    .await
    .map_err(|e| e.to_string())?;

    let helper_alive = state.helper.ping().await;

    // Adım 1 (Yetkili kapsam — A1): Gerekiyorsa root yardımcı YALNIZCA sabit sistem yollarını
    // ve ağ ayarlarını temizler; kullanıcı dizinine asla root ile dokunulmaz.
    let system_report: Option<UninstallExecutionReport> =
        if helper_alive || plan.needs_root_for_existing {
            if !helper_alive && let Err(err) = ensure_helper_running(&state.helper, &lang).await {
                {
                    let mut guard = state.lock_state();
                    guard.busy_message = None;
                    guard.visual_state = TrayVisualState::Gray;
                }
                emit_state_update(&app, &state).await;
                return Err(err);
            }
            match state
                .helper
                .send(&HelperRequest::UninstallAll {
                    include_app_bundle: include_app,
                })
                .await
            {
                Ok(HelperResponse::Uninstalled { report }) => Some(report),
                Ok(HelperResponse::Error {
                    user_message_tr,
                    technical,
                }) => {
                    {
                        let mut guard = state.lock_state();
                        guard.busy_message = None;
                        guard.visual_state = TrayVisualState::Gray;
                    }
                    emit_state_update(&app, &state).await;
                    return Err(if is_en { technical } else { user_message_tr });
                }
                Err(err) => {
                    {
                        let mut guard = state.lock_state();
                        guard.busy_message = None;
                        guard.visual_state = TrayVisualState::Gray;
                    }
                    emit_state_update(&app, &state).await;
                    return Err(if is_en {
                        format!("Helper communication error during uninstall: {err}")
                    } else {
                        format!("Kaldırma sırasında yardımcı iletişim hatası: {err}")
                    });
                }
                Ok(_) => {
                    {
                        let mut guard = state.lock_state();
                        guard.busy_message = None;
                        guard.visual_state = TrayVisualState::Gray;
                    }
                    emit_state_update(&app, &state).await;
                    return Err(if is_en {
                        "Unexpected response during uninstall.".to_string()
                    } else {
                        "Kaldırma sırasında beklenmeyen yanıt alındı.".to_string()
                    });
                }
            }
        } else {
            None
        };

    // Adım 2 (Yetkisiz kapsam — A1): Kullanıcı verileri HER ZAMAN yetkisiz UI sürecince temizlenir.
    let result: Result<UninstallExecutionReport, String> = tokio::task::spawn_blocking(move || {
        let user_opts = UninstallOptions::user_only(false).map_err(|e| e.user_message_tr())?;
        let user_report = UninstallEngine::execute(&user_opts).map_err(|e| e.user_message_tr())?;

        let mut removed_paths = Vec::new();
        let mut skipped_permission_denied = Vec::new();
        let mut daemon_bootout_attempted = false;

        if let Some(sys_rep) = system_report {
            daemon_bootout_attempted = sys_rep.daemon_bootout_attempted;
            removed_paths.extend(sys_rep.removed_paths);
            skipped_permission_denied.extend(sys_rep.skipped_permission_denied);
        }
        removed_paths.extend(user_report.removed_paths);
        skipped_permission_denied.extend(user_report.skipped_permission_denied);

        let full_proof = UninstallEngine::verify_zero_residue(&UninstallOptions {
            dry_run: true,
            include_app_bundle: include_app,
            ..UninstallOptions::default()
        });

        Ok(UninstallExecutionReport {
            dry_run: false,
            daemon_bootout_attempted,
            removed_paths,
            skipped_permission_denied,
            proof: full_proof,
        })
    })
    .await
    .map_err(|e| e.to_string())?;

    match result {
        Ok(report) => {
            {
                let mut guard = state.lock_state();
                guard.busy_message = None;
                guard.helper_connected = false;
                guard.active_door_id = None;
                guard.lease_status = None;
                guard.stats = None;
                guard.last_error = None;
                let saved_lang = guard.preferences.language.clone();
                guard.preferences = UserPreferences::default_mvp();
                guard.preferences.language = saved_lang;
                guard.uninstall_post_exit_sweep_needed = true;
                guard.visual_state = TrayVisualState::Gray;
            }
            emit_state_update(&app, &state).await;
            Ok(report)
        }
        Err(err) => {
            {
                let mut guard = state.lock_state();
                guard.busy_message = None;
                guard.visual_state = TrayVisualState::Gray;
            }
            emit_state_update(&app, &state).await;
            Err(err)
        }
    }
}

#[tauri::command]
async fn quit_app(app: AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    let need_local_sweep = state.lock_state().uninstall_post_exit_sweep_needed;
    if need_local_sweep {
        spawn_headless_post_exit_sweep(std::process::id());
    } else if state.helper.ping().await {
        let _ = tokio::time::timeout(
            Duration::from_secs(1),
            state.helper.send(&HelperRequest::ShutdownHelper),
        )
        .await;
    }
    app.exit(0);
    Ok(())
}

/// Pure-Rust unprivileged headless sweeper that runs AFTER `WKWebView` terminates so zero
/// shutdown-recreated WebKit/Cache/Application Support folders remain on disk.
/// Security boundary (A1): strictly runs `UninstallOptions::user_only(false)`.
fn maybe_run_headless_post_exit_sweep() -> bool {
    let mut args = std::env::args().skip(1);
    if args.next().as_deref() != Some("--post-exit-sweep") {
        return false;
    }
    let wait_pid = args.next().and_then(|s| s.parse::<u32>().ok());
    if let Some(pid) = wait_pid {
        for _ in 0..40 {
            if !green_switch_netguard::is_process_alive(pid) {
                break;
            }
            std::thread::sleep(Duration::from_millis(150));
        }
    }
    std::thread::sleep(Duration::from_millis(400));
    if let Ok(opts) = UninstallOptions::user_only(false) {
        let _ = UninstallEngine::execute(&opts);
    }
    true
}

fn spawn_headless_post_exit_sweep_with_exe(
    exe: &std::path::Path,
    ui_pid: u32,
) -> Result<(), String> {
    std::process::Command::new(exe)
        .args(["--post-exit-sweep", &ui_pid.to_string()])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map(|_| ())
        .map_err(|err| format!("post-exit sweep spawn failed ({}): {err}", exe.display()))
}

fn run_post_exit_sweep_or_fallback(
    exe: Option<&std::path::Path>,
    ui_pid: u32,
    fallback_user_opts: Option<UninstallOptions>,
) -> Result<(), String> {
    if let Some(path) = exe
        && spawn_headless_post_exit_sweep_with_exe(path, ui_pid).is_ok()
    {
        return Ok(());
    }
    // Fallback: örneğin `.app` paketi az önce silindiği için `current_exe()` artık diskte yoksa,
    // yetkisiz süreç içi kullanıcı temizliğini doğrudan yürütür.
    let opts = match fallback_user_opts {
        Some(o) => o,
        None => UninstallOptions::user_only(false).map_err(|e| e.to_string())?,
    };
    UninstallEngine::execute(&opts)
        .map(|_| ())
        .map_err(|e| e.to_string())
}

fn spawn_headless_post_exit_sweep(ui_pid: u32) {
    let exe = std::env::current_exe().ok();
    if let Err(err) = run_post_exit_sweep_or_fallback(exe.as_deref(), ui_pid, None) {
        eprintln!("Green Switch post-exit user cleanup warning: {err}");
    }
}

fn main() {
    if maybe_run_headless_post_exit_sweep() {
        return;
    }

    let shared_state = AppState::new();
    let initial_lang = shared_state.current_lang();
    let state_for_setup = shared_state.clone();
    let state_for_menu = shared_state.clone();
    let state_for_exit = shared_state.clone();

    let app_result = tauri::Builder::default()
        .manage(shared_state)
        .setup(move |app| {
            #[cfg(target_os = "macos")]
            {
                app.set_activation_policy(tauri::ActivationPolicy::Accessory);
            }

            setup_tray(app.handle(), &initial_lang)?;

            let bg_handle = app.handle().clone();
            let bg_state = state_for_setup.clone();
            tauri::async_runtime::spawn(async move {
                let mut tick = tokio::time::interval(Duration::from_secs(3));
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                // First tick happens after 3s so startup UI load is never delayed.
                tick.tick().await;
                loop {
                    tick.tick().await;
                    let window_visible = bg_handle
                        .get_webview_window("main")
                        .and_then(|w| w.is_visible().ok())
                        .unwrap_or(false);
                    let (is_busy, should_poll) = {
                        let guard = bg_state.lock_state();
                        let busy = guard.visual_state == TrayVisualState::Yellow;
                        let any_auto = guard
                            .preferences
                            .doors
                            .iter()
                            .any(|d| d.enabled && d.only_when_app_running);
                        let active = guard.active_door_id.is_some();
                        (busy, window_visible || any_auto || active)
                    };
                    if !is_busy
                        && should_poll
                        && let Ok(_gate) = bg_state.reconcile_gate.try_lock()
                    {
                        let _ = reconcile_engine_locked(&bg_handle, &bg_state, false).await;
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
                    if st.helper.ping().await {
                        let _ = st.helper.send(&HelperRequest::RestoreNetwork).await;
                    }
                    {
                        let mut guard = st.lock_state();
                        guard.active_door_id = None;
                        guard.lease_status = None;
                        guard.stats = None;
                        guard.last_error = None;
                        guard.visual_state = TrayVisualState::Gray;
                        for d in &mut guard.preferences.doors {
                            d.enabled = false;
                        }
                        let _ = save_preferences(&guard.preferences);
                    }
                    emit_state_update(&handle, &st).await;
                });
            }
            "tray_quit" => {
                let handle = app.clone();
                let st = state_for_menu.clone();
                tauri::async_runtime::spawn(async move {
                    let need_local_sweep = st.lock_state().uninstall_post_exit_sweep_needed;
                    if need_local_sweep {
                        spawn_headless_post_exit_sweep(std::process::id());
                    } else if st.helper.ping().await {
                        let _ = tokio::time::timeout(
                            Duration::from_secs(1),
                            st.helper.send(&HelperRequest::ShutdownHelper),
                        )
                        .await;
                    }
                    handle.exit(0);
                });
            }
            _ => {}
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let _ = window.hide();
                api.prevent_close();
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_ui_state,
            set_language,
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
            if matches!(event, RunEvent::Exit) {
                let state = state_for_exit.clone();
                tauri::async_runtime::block_on(async move {
                    let need_local_sweep = state.lock_state().uninstall_post_exit_sweep_needed;
                    if need_local_sweep {
                        spawn_headless_post_exit_sweep(std::process::id());
                    } else if state.helper.ping().await {
                        let _ = tokio::time::timeout(
                            Duration::from_secs(1),
                            state.helper.send(&HelperRequest::ShutdownHelper),
                        )
                        .await;
                    }
                });
            }
        }),
        Err(err) => {
            eprintln!("Green Switch failed to start: {err}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use green_switch_netguard::{UninstallRoots, UninstallScope};

    #[tokio::test]
    async fn state_snapshot_is_non_blocking_and_resets_stale_non_auto_doors() {
        let state = AppState::new();
        let snap = state.build_ui_snapshot(false).await;
        assert!(!snap.doors.is_empty());
        assert_eq!(snap.visual_state, TrayVisualState::Gray);
    }

    #[test]
    fn post_exit_sweep_spawn_error_falls_back_cleanly_to_user_only_cleanup() {
        let base = std::env::temp_dir().join(format!("gs_sweep_fallback_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let sys_root = base.join("sys");
        let user_home = base.join("home");
        let roots = UninstallRoots::from_base_dirs(&sys_root, &user_home);

        assert!(std::fs::create_dir_all(&roots.user_caches).is_ok());
        assert!(std::fs::create_dir_all(&roots.system_app_support).is_ok());
        assert!(std::fs::write(roots.user_caches.join("cache.db"), "x").is_ok());
        assert!(std::fs::write(roots.system_app_support.join("keep.json"), "y").is_ok());

        let missing_exe = base.join("deleted_bundle/GreenSwitch.app/Contents/MacOS/green-switch");
        assert!(spawn_headless_post_exit_sweep_with_exe(&missing_exe, std::process::id()).is_err());

        let fallback_opts = UninstallOptions {
            dry_run: false,
            include_app_bundle: false,
            scope: UninstallScope::UserOnly,
            paths: UninstallRoots::user_only_from_home(&user_home),
        };
        let res = run_post_exit_sweep_or_fallback(
            Some(&missing_exe),
            std::process::id(),
            Some(fallback_opts),
        );
        assert!(res.is_ok(), "fallback user-only sweep should succeed");
        assert!(
            !roots.user_caches.exists(),
            "user cache residue must be cleaned on sweep fallback"
        );
        assert!(
            roots.system_app_support.exists(),
            "user-only sweep fallback must NEVER touch system paths"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn helper_crash_resets_active_door_to_red_and_disables_switch() {
        let state = AppState::new();
        {
            let mut guard = state.lock_state();
            guard.helper_connected = true;
            guard.active_door_id = Some("discord".to_string());
            guard.visual_state = TrayVisualState::Green;
            if let Some(d) = guard.preferences.doors.first_mut() {
                d.enabled = true;
            }
            assert!(guard.mark_helper_lost());
        }

        let snap = state.build_ui_snapshot(false).await;
        assert_eq!(snap.visual_state, TrayVisualState::Red);
        assert!(
            !snap.master_enabled,
            "master switch must turn OFF after helper crash/kill"
        );
        assert_eq!(snap.active_door_id, None);
        assert!(!snap.helper_connected);
        assert!(snap.doors.iter().all(|d| !d.enabled));
        assert!(snap.last_error.is_some());

        // Boşta (kapı aktif değilken) helper kapanırsa kırmızı hata göstermek yerine gri kalmalı
        {
            let mut guard = state.lock_state();
            guard.visual_state = TrayVisualState::Gray;
            guard.last_error = None;
            guard.helper_connected = true;
            guard.active_door_id = None;
            assert!(guard.mark_helper_lost());
            assert_eq!(guard.visual_state, TrayVisualState::Gray);
            assert!(guard.last_error.is_none());
        }
    }
}

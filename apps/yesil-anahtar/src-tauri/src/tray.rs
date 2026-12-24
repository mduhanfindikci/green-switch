use serde::{Deserialize, Serialize};
use tauri::image::Image;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager};

pub const TRAY_ID: &str = "green-switch-tray";

const ICON_GRAY: &[u8] = include_bytes!("../icons/tray_gray.png");
const ICON_YELLOW: &[u8] = include_bytes!("../icons/tray_yellow.png");
const ICON_GREEN: &[u8] = include_bytes!("../icons/tray_green.png");
const ICON_RED: &[u8] = include_bytes!("../icons/tray_red.png");

/// At-a-glance menubar icon state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrayVisualState {
    Gray,
    Yellow,
    Green,
    Red,
}

impl TrayVisualState {
    pub const fn icon_bytes(self) -> &'static [u8] {
        match self {
            Self::Gray => ICON_GRAY,
            Self::Yellow => ICON_YELLOW,
            Self::Green => ICON_GREEN,
            Self::Red => ICON_RED,
        }
    }

    pub fn tooltip(self, lang: &str) -> &'static str {
        if lang == "en" {
            match self {
                Self::Gray => "Green Switch — Off (All connections normal)",
                Self::Yellow => "Green Switch — Checking / Connecting...",
                Self::Green => "Green Switch — Active & Secure (Discord only)",
                Self::Red => "Green Switch — Issue detected (Network restored)",
            }
        } else {
            match self {
                Self::Gray => "Green Switch — Kapalı (Tüm bağlantılarınız normal)",
                Self::Yellow => "Green Switch — Kontrol ediliyor / Bağlanıyor...",
                Self::Green => "Green Switch — Aktif ve Güvenli (Yalnızca Discord açık)",
                Self::Red => "Green Switch — Sorun oluştu (Ağ ilk haline alındı)",
            }
        }
    }
}

fn build_tray_menu(app: &AppHandle, lang: &str) -> Result<Menu<tauri::Wry>, tauri::Error> {
    let (lbl_toggle, lbl_restore, lbl_quit) = if lang == "en" {
        ("Show / Hide Panel", "Restore Network", "Quit Green Switch")
    } else {
        (
            "Paneli Göster / Gizle",
            "Ağı İlk Haline Döndür",
            "Green Switch'ten Çık",
        )
    };

    let open_item = MenuItem::with_id(app, "tray_toggle_window", lbl_toggle, true, None::<&str>)?;
    let sep1 = PredefinedMenuItem::separator(app)?;
    let restore_item = MenuItem::with_id(app, "tray_restore", lbl_restore, true, None::<&str>)?;
    let sep2 = PredefinedMenuItem::separator(app)?;
    let quit_item = MenuItem::with_id(app, "tray_quit", lbl_quit, true, None::<&str>)?;

    Menu::with_items(app, &[&open_item, &sep1, &restore_item, &sep2, &quit_item])
}

pub fn setup_tray(app: &AppHandle, lang: &str) -> Result<(), tauri::Error> {
    let menu = build_tray_menu(app, lang)?;
    let initial_icon = Image::from_bytes(TrayVisualState::Gray.icon_bytes())?;

    let _tray = TrayIconBuilder::with_id(TRAY_ID)
        .icon(initial_icon)
        .tooltip(TrayVisualState::Gray.tooltip(lang))
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                toggle_main_window(tray.app_handle());
            }
        })
        .build(app)?;

    Ok(())
}

pub fn set_tray_visual_state(app: &AppHandle, state: TrayVisualState, lang: &str) {
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        if let Ok(img) = Image::from_bytes(state.icon_bytes()) {
            let _ = tray.set_icon(Some(img));
        }
        let _ = tray.set_tooltip(Some(state.tooltip(lang)));
    }
}

pub fn update_tray_language(app: &AppHandle, state: TrayVisualState, lang: &str) {
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        if let Ok(menu) = build_tray_menu(app, lang) {
            let _ = tray.set_menu(Some(menu));
        }
        let _ = tray.set_tooltip(Some(state.tooltip(lang)));
    }
}

pub fn toggle_main_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let visible = win.is_visible().unwrap_or(false);
        if visible {
            let _ = win.hide();
        } else {
            let _ = win.show();
            let _ = win.set_focus();
        }
    }
}

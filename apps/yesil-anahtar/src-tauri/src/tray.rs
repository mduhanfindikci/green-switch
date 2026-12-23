use serde::{Deserialize, Serialize};
use tauri::image::Image;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager};

pub const TRAY_ID: &str = "yesil-anahtar-tray";

const ICON_GRAY: &[u8] = include_bytes!("../icons/tray_gray.png");
const ICON_YELLOW: &[u8] = include_bytes!("../icons/tray_yellow.png");
const ICON_GREEN: &[u8] = include_bytes!("../icons/tray_green.png");
const ICON_RED: &[u8] = include_bytes!("../icons/tray_red.png");

/// Tek bakışta menü bar ikon durumu.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrayVisualState {
    /// Gri — Kapalı
    Gray,
    /// Sarı — Kontrol ediliyor / Bağlanıyor
    Yellow,
    /// Yeşil — Aktif ve Güvenli
    Green,
    /// Kırmızı — Sorun var (ağ eski haline alındı)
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

    pub const fn tooltip_tr(self) -> &'static str {
        match self {
            Self::Gray => "Yeşil Anahtar — Kapalı (Tüm bağlantılarınız normal)",
            Self::Yellow => "Yeşil Anahtar — Kontrol ediliyor / Bağlanıyor...",
            Self::Green => "Yeşil Anahtar — Aktif ve Güvenli (Yalnızca Discord açık)",
            Self::Red => "Yeşil Anahtar — Sorun oluştu (Ağ ilk haline alındı)",
        }
    }
}

/// Menü bar simgesini, sağ tık menüsünü ve pencere aç/gizle davranışını kurar.
pub fn setup_tray(app: &AppHandle) -> Result<(), tauri::Error> {
    let open_item = MenuItem::with_id(app, "tray_toggle_window", "Paneli Göster / Gizle", true, None::<&str>)?;
    let sep1 = PredefinedMenuItem::separator(app)?;
    let restore_item = MenuItem::with_id(app, "tray_restore", "Ağı İlk Haline Döndür", true, None::<&str>)?;
    let sep2 = PredefinedMenuItem::separator(app)?;
    let quit_item = MenuItem::with_id(app, "tray_quit", "Yeşil Anahtar'dan Çık", true, None::<&str>)?;

    let menu = Menu::with_items(app, &[&open_item, &sep1, &restore_item, &sep2, &quit_item])?;
    let initial_icon = Image::from_bytes(TrayVisualState::Gray.icon_bytes())?;

    let _tray = TrayIconBuilder::with_id(TRAY_ID)
        .icon(initial_icon)
        .tooltip(TrayVisualState::Gray.tooltip_tr())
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

/// Menü bar ikon rengini ve araç ipucunu anında günceller.
pub fn set_tray_visual_state(app: &AppHandle, state: TrayVisualState) {
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        if let Ok(img) = Image::from_bytes(state.icon_bytes()) {
            let _ = tray.set_icon(Some(img));
        }
        let _ = tray.set_tooltip(Some(state.tooltip_tr()));
    }
}

/// Ana panel penceresini menü bar tıklamasında açar/gizler.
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

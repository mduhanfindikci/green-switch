use green_switch_core::UserPreferences;
use green_switch_netguard::atomic_store::user_app_support_dir;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

/// Kullanıcı kapı tercihlerinin depolandığı sade, yalnızca 3 ayarlık dosya yolu.
/// Hiçbir trafik kaydı, alan adı geçmişi veya telemetri içermez.
pub fn preferences_path() -> PathBuf {
    user_app_support_dir().join("preferences.json")
}

/// Kayıtlı tercihleri okur; dosya yoksa veya okunamazsa güvenli kapalı MVP varsayılanını döndürür.
pub fn load_preferences() -> UserPreferences {
    load_preferences_from(&preferences_path())
}

pub fn load_preferences_from(path: &Path) -> UserPreferences {
    let Ok(raw) = fs::read_to_string(path) else {
        return UserPreferences::default_mvp();
    };
    serde_json::from_str::<UserPreferences>(&raw).unwrap_or_else(|_| UserPreferences::default_mvp())
}

/// Tercihleri atomik (`temp -> fsync -> rename`) biçimde diske kaydeder.
pub fn save_preferences(prefs: &UserPreferences) -> Result<(), String> {
    save_preferences_to(&preferences_path(), prefs)
}

pub fn save_preferences_to(path: &Path, prefs: &UserPreferences) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| "Tercih klasörü belirlenemedi".to_string())?;
    fs::create_dir_all(parent).map_err(|e| e.to_string())?;

    let encoded = serde_json::to_vec_pretty(prefs).map_err(|e| e.to_string())?;
    let tmp = parent.join(format!(".preferences.json.tmp.{}", std::process::id()));

    let write_res = (|| -> Result<(), std::io::Error> {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp)?;
        f.write_all(&encoded)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp);
    }

    write_res.map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preferences_save_and_load_atomically() {
        let dir = std::env::temp_dir().join(format!("gs_prefs_test_{}", std::process::id()));
        let path = dir.join("preferences.json");

        let mut prefs = UserPreferences::default_mvp();
        if let Some(d) = prefs.doors.first_mut() {
            d.enabled = true;
            d.only_when_app_running = true;
        }

        assert!(save_preferences_to(&path, &prefs).is_ok());
        let loaded = load_preferences_from(&path);
        assert_eq!(loaded, prefs);

        let _ = fs::remove_dir_all(&dir);
    }
}

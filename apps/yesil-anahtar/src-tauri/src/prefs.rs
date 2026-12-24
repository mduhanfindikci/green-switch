use green_switch_core::UserPreferences;
use green_switch_netguard::atomic_store::user_app_support_dir;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

const MAX_PREFS_FILE_BYTES: u64 = 65_536;

/// Kullanıcı kapı tercihlerinin depolandığı sade, yalnızca 3 ayarlık dosya yolu.
/// Hiçbir trafik kaydı, alan adı geçmişi veya telemetri içermez.
pub fn preferences_path() -> PathBuf {
    user_app_support_dir().join("preferences.json")
}

/// Kayıtlı tercihleri okur; dosya yoksa, symlink ise veya okunamazsa güvenli kapalı MVP varsayılanını döndürür.
pub fn load_preferences() -> UserPreferences {
    load_preferences_from(&preferences_path())
}

pub fn load_preferences_from(path: &Path) -> UserPreferences {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return UserPreferences::default_mvp();
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_PREFS_FILE_BYTES {
        return UserPreferences::default_mvp();
    }
    let Ok(file) = fs::File::open(path) else {
        return UserPreferences::default_mvp();
    };
    let mut raw = String::new();
    let mut limited = file.take(MAX_PREFS_FILE_BYTES + 1);
    if limited.read_to_string(&mut raw).is_err()
        || u64::try_from(raw.len()).unwrap_or(u64::MAX) > MAX_PREFS_FILE_BYTES
    {
        return UserPreferences::default_mvp();
    }
    serde_json::from_str::<UserPreferences>(&raw).unwrap_or_else(|_| UserPreferences::default_mvp())
}

/// Tercihleri atomik (`create_new(0o600) -> fsync -> rename`) biçimde diske kaydeder.
pub fn save_preferences(prefs: &UserPreferences) -> Result<(), String> {
    save_preferences_to(&preferences_path(), prefs)
}

pub fn save_preferences_to(path: &Path, prefs: &UserPreferences) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| "Tercih klasörü belirlenemedi".to_string())?;
    if let Ok(meta) = fs::symlink_metadata(parent)
        && (meta.file_type().is_symlink() || !meta.is_dir())
    {
        return Err("Tercih klasörü geçersiz (symlink)".to_string());
    }
    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    if let Ok(meta) = fs::symlink_metadata(parent)
        && (meta.file_type().is_symlink() || !meta.is_dir())
    {
        return Err("Tercih klasörü geçersiz (symlink)".to_string());
    }

    let encoded = serde_json::to_vec_pretty(prefs).map_err(|e| e.to_string())?;
    let nonce = green_switch_core::random_u64();
    let tmp = parent.join(format!(
        ".preferences.json.tmp.{}.{nonce:016x}",
        std::process::id()
    ));

    let write_res = (|| -> Result<(), std::io::Error> {
        // `create_new(true)` (`O_CREAT | O_EXCL`) + `mode(0o600)`: symlink takip etmez,
        // yalnızca mevcut kullanıcı okuyabilir.
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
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
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn preferences_save_and_load_atomically() {
        let dir = std::env::temp_dir().join(format!("gs_prefs_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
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

    #[test]
    fn preferences_file_has_0600_mode_and_rejects_symlink_parent() {
        let base = std::env::temp_dir().join(format!("gs_prefs_sec_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let real_dir = base.join("real");
        let path = real_dir.join("preferences.json");

        let prefs = UserPreferences::default_mvp();
        assert!(save_preferences_to(&path, &prefs).is_ok());
        let mode = fs::symlink_metadata(&path)
            .map(|m| m.permissions().mode() & 0o777)
            .unwrap_or(0);
        assert_eq!(mode, 0o600, "preferences.json must be 0o600, got {mode:#o}");

        let sym_parent = base.join("sym_parent");
        assert!(symlink(&real_dir, &sym_parent).is_ok());
        assert!(
            save_preferences_to(&sym_parent.join("preferences.json"), &prefs).is_err(),
            "symlink parent dir must be rejected"
        );

        let _ = fs::remove_dir_all(&base);
    }
}

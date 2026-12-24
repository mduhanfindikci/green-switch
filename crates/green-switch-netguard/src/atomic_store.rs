use crate::error::NetGuardError;
use crate::snapshot::NetworkBaselineSnapshot;
use ring::digest;
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;

/// SHA-256 bütünlük doğrulamalı atomik yedek zarfı.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AtomicBackupEnvelope {
    pub schema_version: u32,
    pub payload_sha256_hex: String,
    pub payload_json: String,
}

impl AtomicBackupEnvelope {
    pub const SCHEMA_VERSION: u32 = 1;

    pub fn seal(snapshot: &NetworkBaselineSnapshot) -> Result<Self, NetGuardError> {
        let payload_json = serde_json::to_string_pretty(snapshot)
            .map_err(|err| NetGuardError::AtomicStore(err.to_string()))?;
        let payload_sha256_hex = sha256_hex(payload_json.as_bytes());
        Ok(Self {
            schema_version: Self::SCHEMA_VERSION,
            payload_sha256_hex,
            payload_json,
        })
    }

    pub fn verify_and_open(&self) -> Result<NetworkBaselineSnapshot, NetGuardError> {
        let actual_hash = sha256_hex(self.payload_json.as_bytes());
        if actual_hash != self.payload_sha256_hex {
            return Err(NetGuardError::IntegrityMismatch(format!(
                "beklenen={}, gerçek={actual_hash}",
                self.payload_sha256_hex
            )));
        }
        serde_json::from_str(&self.payload_json)
            .map_err(|err| NetGuardError::AtomicStore(format!("JSON çözümlenemedi: {err}")))
    }
}

/// Atomik (`temp -> fsync -> rename -> dir fsync`) ağ yedeği deposu.
///
/// Güç kesintisi veya ani çökme sırasında dahi yarım yazılmış bozuk yedek dosyası bırakmaz.
#[derive(Debug, Clone)]
pub struct AtomicSnapshotStore {
    backup_path: PathBuf,
}

impl AtomicSnapshotStore {
    pub fn new(backup_path: PathBuf) -> Self {
        Self { backup_path }
    }

    /// Varsayılan yedek yolu:
    /// - root için `/Library/Application Support/tr.yesilanahtar/baseline.json`
    /// - standart kullanıcı için `~/Library/Application Support/tr.yesilanahtar/baseline.json`
    pub fn default_path() -> PathBuf {
        if is_effective_root() {
            Self::system_backup_path()
        } else {
            user_app_support_dir().join("baseline.json")
        }
    }

    pub fn path(&self) -> &Path {
        &self.backup_path
    }

    pub fn exists(&self) -> bool {
        self.backup_path.exists()
    }

    /// Yedeği `0o644` izinle (gizli veri içermez; yetkisiz UI'ın "Neler Değişti?" okuması için)
    /// geçici dosyaya yazar, `fsync` eder ve atomik `rename` ile yerine koyar.
    pub fn write_atomic(
        &self,
        snapshot: &NetworkBaselineSnapshot,
    ) -> Result<AtomicBackupEnvelope, NetGuardError> {
        let envelope = AtomicBackupEnvelope::seal(snapshot)?;
        let encoded = serde_json::to_vec_pretty(&envelope)
            .map_err(|err| NetGuardError::AtomicStore(err.to_string()))?;

        let parent = self.backup_path.parent().ok_or_else(|| {
            NetGuardError::AtomicStore("Yedek dosyasının üst klasörü belirlenemedi".to_string())
        })?;
        fs::create_dir_all(parent)?;

        let pid = std::process::id();
        let file_name = self
            .backup_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("baseline.json");
        let tmp_path = parent.join(format!(".{file_name}.tmp.{pid}"));

        let write_result = (|| -> Result<(), NetGuardError> {
            let mut opts = OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            opts.mode(0o644);

            let mut file = opts.open(&tmp_path)?;
            file.write_all(&encoded)?;
            file.sync_all()?;
            drop(file);

            fs::rename(&tmp_path, &self.backup_path)?;

            // Üst klasörün metadata değişikliğini de diske sabitle (güç kesintisine dayanıklılık)
            if let Ok(dir_handle) = File::open(parent) {
                let _ = dir_handle.sync_all();
            }
            Ok(())
        })();

        if write_result.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }

        write_result?;
        Ok(envelope)
    }

    /// Kayıtlı yedeği okur ve SHA-256 bütünlüğünü doğrular.
    pub fn read_verified(&self) -> Result<Option<NetworkBaselineSnapshot>, NetGuardError> {
        if !self.backup_path.exists() {
            return Ok(None);
        }
        let raw = fs::read(&self.backup_path)?;
        let envelope: AtomicBackupEnvelope = serde_json::from_slice(&raw)
            .map_err(|err| NetGuardError::AtomicStore(format!("Yedek zarfı okunamadı: {err}")))?;
        let snapshot = envelope.verify_and_open()?;
        Ok(Some(snapshot))
    }

    /// Sistem seviyesindeki yardımcı yedek yolu (salt okunur UI fark okuması için).
    pub fn system_backup_path() -> PathBuf {
        PathBuf::from("/Library/Application Support")
            .join(crate::APP_IDENTIFIER)
            .join("baseline.json")
    }

    /// Yedeği (ve varsa yarım kalmış `.tmp` dosyalarını) temizler; üst klasör `tr.yesilanahtar`
    /// tamamen boşaldıysa boş klasörü de silerek sıfır kalıntı bırakır.
    pub fn remove_if_exists(&self) -> Result<bool, NetGuardError> {
        let mut removed_any = false;
        if self.backup_path.exists() {
            fs::remove_file(&self.backup_path)?;
            removed_any = true;
        }
        if let Some(parent) = self.backup_path.parent() {
            if let Ok(entries) = fs::read_dir(parent) {
                for entry in entries.flatten() {
                    let name = entry.file_name();
                    if let Some(s) = name.to_str()
                        && s.starts_with(".baseline.json.tmp.")
                        && fs::remove_file(entry.path()).is_ok()
                    {
                        removed_any = true;
                    }
                }
            }
            if parent.file_name().and_then(|n| n.to_str()) == Some(crate::APP_IDENTIFIER)
                && fs::remove_dir(parent).is_ok()
            {
                removed_any = true;
            }
        }
        Ok(removed_any)
    }
}

/// SHA-256 özetini küçük harfli 64 karakterlik hex dizesi olarak döndürür.
pub fn sha256_hex(data: &[u8]) -> String {
    let hash = digest::digest(&digest::SHA256, data);
    let mut hex = String::with_capacity(hash.as_ref().len() * 2);
    for byte in hash.as_ref() {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

/// Dosyayı symlink izlemeden (`O_NOFOLLOW`) açar, normal dosya olduğunu açık tanımlayıcı
/// (`metadata`) üzerinden doğrular ve akış halinde SHA-256 hex özetini döndürür.
pub fn sha256_file_nofollow(path: &Path) -> std::io::Result<String> {
    use std::io::Read as _;

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW);

    let mut file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "target is not a regular file",
        ));
    }

    let mut ctx = digest::Context::new(&digest::SHA256);
    let mut buf = [0u8; 65_536];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        ctx.update(&buf[..n]);
    }
    let hash = ctx.finish();
    let mut hex = String::with_capacity(hash.as_ref().len() * 2);
    for byte in hash.as_ref() {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    Ok(hex)
}

pub fn user_app_support_dir() -> PathBuf {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp"));
    home.join("Library")
        .join("Application Support")
        .join(crate::APP_IDENTIFIER)
}

#[cfg(unix)]
pub fn is_effective_root() -> bool {
    // `id -u` veya `geteuid` yerine env/fs tabanlı değil, tam güvenli bir kontrol:
    // macOS'ta `darwin_scstore` veya `/usr/bin/id` yerine burada `std::process::Command` ile
    // zero-unsafe euid kontrolü (çağrı yalnızca başlangıçta bir kez yapılır).
    std::process::Command::new("/usr/bin/id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|out| String::from_utf8(out.stdout).ok())
        .map(|s| s.trim() == "0")
        .unwrap_or(false)
}

#[cfg(not(unix))]
pub fn is_effective_root() -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::snapshot::{NetworkBaselineSnapshot, ResolverFileRecord};

    fn sample_snapshot() -> NetworkBaselineSnapshot {
        NetworkBaselineSnapshot {
            captured_epoch_secs: 1_766_530_000,
            primary_interface: Some("en0".to_string()),
            primary_service_id: Some("SERVICE-UUID-1".to_string()),
            default_gateway: Some("192.168.1.1".to_string()),
            global_dns_servers: vec!["192.168.1.1".to_string()],
            scutil_dns_sha256: "deadbeef".to_string(),
            split_cidr_route_interface: Some("en0".to_string()),
            existing_utun_interfaces: vec!["utun0".to_string(), "utun1".to_string()],
            etc_resolver_files: vec![ResolverFileRecord {
                file_name: "corp.local".to_string(),
                sha256_hex: "abcd".to_string(),
                managed_by_green_switch: false,
            }],
            green_switch_sc_dns_present: false,
            root_ca_installed_by_app: false,
        }
    }

    #[test]
    fn atomic_store_writes_verifies_and_cleans_up() {
        let dir = std::env::temp_dir()
            .join(format!("gs_atomic_test_{}", std::process::id()))
            .join(crate::APP_IDENTIFIER);
        let path = dir.join("baseline.json");
        let store = AtomicSnapshotStore::new(path.clone());
        let snap = sample_snapshot();

        let sealed = store.write_atomic(&snap);
        assert!(sealed.is_ok());
        assert!(store.exists());

        let loaded = store.read_verified();
        assert_eq!(loaded.ok().flatten(), Some(snap));

        let removed = store.remove_if_exists();
        assert_eq!(removed.ok(), Some(true));
        assert!(!store.exists());
        assert!(!dir.exists(), "Boş tr.yesilanahtar klasörü de temizlenmeli");
        if let Some(parent) = dir.parent() {
            let _ = fs::remove_dir_all(parent);
        }
    }

    #[test]
    fn tampered_backup_fails_sha256_integrity_check() {
        let dir = std::env::temp_dir().join(format!("gs_tamper_test_{}", std::process::id()));
        let path = dir.join("baseline.json");
        let store = AtomicSnapshotStore::new(path.clone());
        let snap = sample_snapshot();

        assert!(store.write_atomic(&snap).is_ok());

        // Yedeği boz (en0 -> en9)
        if let Ok(text) = fs::read_to_string(&path) {
            let corrupted = text.replace("192.168.1.1", "10.0.0.1");
            assert!(fs::write(&path, corrupted).is_ok());
        }

        let loaded = store.read_verified();
        assert!(matches!(loaded, Err(NetGuardError::IntegrityMismatch(_))));

        let _ = fs::remove_dir_all(&dir);
    }
}

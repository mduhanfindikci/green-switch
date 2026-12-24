use crate::atomic_store::AtomicSnapshotStore;
use crate::error::NetGuardError;
use crate::snapshot::{NetworkBaselineSnapshot, capture_network_baseline, read_scutil_dns_text};
use crate::transparency::{SystemDiffReport, compute_system_diff};
use crate::{LEGACY_RESOLVER_MANAGED_MARKER, RESOLVER_MANAGED_MARKER};
use green_switch_core::profile::DoorProfile;
use serde::{Deserialize, Serialize};
#[cfg(any(not(unix), test))]
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

/// Süreç içi kurtarma serileştirme kilidi: iki eşzamanlı geri yükleme çağrısı asla çakışmaz (Faz 3).
fn recovery_mutex() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

/// Başka bir VPN veya Fake-IP tünelinin (`198.18.0.0/15`) halihazırda başka bir `utun` üzerinde
/// aktif olup olmadığını salt okunur baseline üzerinden tespit eder (Faz 3).
pub fn detect_conflicting_vpn_on_split_cidr(baseline: &NetworkBaselineSnapshot) -> Option<String> {
    if baseline.green_switch_sc_dns_present {
        return None;
    }
    let iface = baseline.split_cidr_route_interface.as_deref()?;
    if iface.starts_with("utun") {
        Some(iface.to_string())
    } else {
        None
    }
}

/// Ephemeral ağ kiralaması için yapılandırma.
#[derive(Debug, Clone)]
pub struct LeaseConfig {
    pub door: DoorProfile,
    pub backup_path: PathBuf,
}

impl LeaseConfig {
    pub fn for_door(door: DoorProfile) -> Self {
        Self {
            door,
            backup_path: AtomicSnapshotStore::default_path(),
        }
    }
}

/// Aktif kiralamanın anlık çalışma durumu.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeaseStatus {
    pub utun_interface: String,
    pub utun_local_ipv4: String,
    pub split_cidr: String,
    pub scoped_domains: Vec<String>,
    pub sc_dns_key: String,
    pub scutil_sees_scoped_domains: bool,
    pub normal_traffic_interface: Option<String>,
    pub split_traffic_interface: Option<String>,
    pub primary_dns_untouched: bool,
    pub backup_path: PathBuf,
}

/// Geri yükleme / açılış temizliği (boot-cleanup) sonucu.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestoreReport {
    pub removed_sc_dns_keys: bool,
    pub removed_split_route: bool,
    pub removed_managed_resolver_files: Vec<String>,
    pub removed_backup_file: bool,
    pub baseline_verified_after_restore: bool,
    pub diff: Option<SystemDiffReport>,
    pub summary_tr: String,
}

/// Atomik yedekleme + çekirdek ömrüne bağlı `utun` + bellek içi `SCDynamicStore` Split-DNS kiralaması.
///
/// ## Güvenlik Garantisi
/// 1. Tek bir ağ değişikliği yapılmadan önce atomik SHA-256 doğrulamalı `baseline.json` kaydedilir.
/// 2. `utun` veya Split-DNS kurulumu yarıda hata verirse açılan her şey otomatik geri alınır.
/// 3. Süreç normal kapandığında (`Drop`), `panic` ettiğinde veya `SIGKILL` (`kill -9`) aldığında
///    macOS çekirdeği `utun` + rotayı, `configd` ise geçici Split-DNS kaydını otomatik olarak siler.
#[cfg(target_os = "macos")]
#[derive(Debug)]
pub struct EphemeralNetworkLease {
    store: AtomicSnapshotStore,
    baseline: NetworkBaselineSnapshot,
    utun: crate::darwin_utun::EphemeralUtun,
    split_dns: crate::darwin_scstore::EphemeralSplitDnsSession,
}

#[cfg(target_os = "macos")]
impl EphemeralNetworkLease {
    /// Atomik yedeği alır, `utun` ve bellek içi Split-DNS kiralamasını başlatır.
    pub fn acquire(config: LeaseConfig) -> Result<Self, NetGuardError> {
        config
            .door
            .validate()
            .map_err(|err| NetGuardError::AtomicStore(err.to_string()))?;

        let store = AtomicSnapshotStore::new(config.backup_path);

        // Eğer önceki bir çökmeden kalmış doğrulanabilir temel yedek varsa onu koru;
        // yoksa (normal durum) taze baseline yakala ve atomik olarak kaydet.
        let baseline = match store.read_verified()? {
            Some(existing) if !existing.green_switch_sc_dns_present => existing,
            _ => {
                let fresh = capture_network_baseline()?;
                store.write_atomic(&fresh)?;
                fresh
            }
        };

        // Başka bir VPN/tünel `198.18.0.0/15` alt ağını zaten başka bir `utun` üzerinde
        // kullanıyorsa sessizce onun rotasını ezmek yerine açık hata döndür (Faz 3).
        if let Some(other_utun) = detect_conflicting_vpn_on_split_cidr(&baseline) {
            return Err(NetGuardError::UtunError(format!(
                "198.18.0.0/15 alt ağı halihazırda başka bir VPN/tünel ({other_utun}) tarafından kullanılıyor. Çakışmayı önlemek için diğer VPN'i kapatıp tekrar deneyin."
            )));
        }

        // 1. Çekirdek ömrüne bağlı `utun` arayüzünü aç ve yalnızca `198.18.0.0/15` rotasını ekle.
        let utun = crate::darwin_utun::EphemeralUtun::open_and_configure()?;

        // 2. Bellek içi (`SCDynamicStoreAddTemporaryValue`) Split-DNS kaydını ekle.
        // DNS sunucu adresi `198.18.0.2` (`utun` karşı ucu): macOS sorguları doğrudan `utun` tünelimize yollar!
        // Hata olursa `utun` burada `Drop` edilip otomatik kapanır!
        let split_dns = crate::darwin_scstore::EphemeralSplitDnsSession::register(
            utun.interface_name(),
            utun.dns_ipv4(),
            &config.door.routing_scope.domains,
        )?;

        Ok(Self {
            store,
            baseline,
            utun,
            split_dns,
        })
    }

    pub fn baseline(&self) -> &NetworkBaselineSnapshot {
        &self.baseline
    }

    pub fn utun_interface(&self) -> &str {
        self.utun.interface_name()
    }

    pub fn utun_raw_fd(&self) -> std::os::fd::RawFd {
        self.utun.raw_fd()
    }

    /// Aktif kiralama durumunu canlı macOS çekirdek/DNS sorgularıyla doğrular.
    pub fn inspect_status(&self) -> Result<LeaseStatus, NetGuardError> {
        let scutil_out = read_scutil_dns_text();
        let first_domain = self
            .split_dns
            .domains()
            .first()
            .map(String::as_str)
            .unwrap_or("discord.com");
        let scutil_sees_scoped_domains =
            scutil_out.contains(first_domain) && scutil_out.contains(self.utun.dns_ipv4());

        let normal_traffic_interface =
            crate::darwin_utun::query_route_interface("1.1.1.1").unwrap_or(None);
        let split_traffic_interface =
            crate::darwin_utun::query_route_interface(self.utun.dns_ipv4()).unwrap_or(None);
        let current_global_dns = crate::darwin_scstore::read_global_dns_servers();

        Ok(LeaseStatus {
            utun_interface: self.utun.interface_name().to_string(),
            utun_local_ipv4: format!("{} -> {}", self.utun.local_ipv4(), self.utun.dns_ipv4()),
            split_cidr: self.utun.split_cidr().to_string(),
            scoped_domains: self.split_dns.domains().to_vec(),
            sc_dns_key: self.split_dns.dns_key().to_string(),
            scutil_sees_scoped_domains,
            normal_traffic_interface,
            split_traffic_interface,
            primary_dns_untouched: current_global_dns == self.baseline.global_dns_servers,
            backup_path: self.store.path().to_path_buf(),
        })
    }

    /// Uyku/uyanma veya Wi-Fi/Ethernet değişimi sonrasında `utun` rotasını ve geçici
    /// `SCDynamicStore` Split-DNS kaydını doğrular; bozulmuşsa atomik biçimde yeniler.
    pub fn heal_after_wake_or_network_change(&self) -> Result<(bool, bool), NetGuardError> {
        let route_reasserted = self.utun.verify_or_reassert_route()?;
        let dns_reasserted = self.split_dns.verify_or_reassert()?;
        Ok((route_reasserted, dns_reasserted))
    }

    /// Canlı "Neler Değişti?" fark raporunu hesaplar.
    pub fn live_diff(&self) -> Result<SystemDiffReport, NetGuardError> {
        let current = capture_network_baseline()?;
        Ok(compute_system_diff(&self.baseline, &current))
    }

    /// Kiralamayı temiz biçimde sonlandırır, yedek dosyasını temizler ve sistemin
    /// başlangıç haline döndüğünü doğrular.
    pub fn release_and_verify(self) -> Result<RestoreReport, NetGuardError> {
        let baseline = self.baseline.clone();
        let store = self.store.clone();

        // Önce Split-DNS, sonra utun kapatılır (`Drop` çağrıları anında çalışır)
        drop(self.split_dns);
        drop(self.utun);

        // `configd` ve `mDNSResponder`'ın çekirdek kapanışını yansıtması için kısa nefes payı
        std::thread::sleep(std::time::Duration::from_millis(250));

        restore_and_verify_with_baseline(Some(baseline), &store, Path::new("/etc/resolver"))
    }
}

/// Çökme, yeniden başlatma veya "Ağı İlk Haline Döndür" düğmesi sonrası tam geri yükleme.
pub fn restore_network_to_baseline(backup_path: &Path) -> Result<RestoreReport, NetGuardError> {
    let store = AtomicSnapshotStore::new(backup_path.to_path_buf());
    let saved_baseline = store.read_verified().unwrap_or_default();
    restore_and_verify_with_baseline(saved_baseline, &store, Path::new("/etc/resolver"))
}

/// Test edilebilir çekirdek geri yükleme fonksiyonu (idempotent ve eşzamanlı çağrılara karşı kilitli).
pub fn restore_and_verify_with_baseline(
    saved_baseline: Option<NetworkBaselineSnapshot>,
    store: &AtomicSnapshotStore,
    resolver_dir: &Path,
) -> Result<RestoreReport, NetGuardError> {
    let _recovery_guard = recovery_mutex().lock().unwrap_or_else(|e| e.into_inner());
    #[cfg(target_os = "macos")]
    let removed_sc_dns_keys =
        crate::darwin_scstore::force_remove_green_switch_sc_keys().unwrap_or(false);
    #[cfg(not(target_os = "macos"))]
    let removed_sc_dns_keys = false;

    #[cfg(target_os = "macos")]
    let removed_split_route = crate::darwin_utun::delete_split_route_if_present();
    #[cfg(not(target_os = "macos"))]
    let removed_split_route = false;

    let removed_managed_resolver_files = cleanup_managed_resolver_files(resolver_dir)?;
    let removed_backup_file = store.remove_if_exists()?;

    let current = capture_network_baseline()?;
    let diff = saved_baseline
        .as_ref()
        .map(|base| compute_system_diff(base, &current));

    let baseline_verified_after_restore = match &diff {
        Some(d) => d.green_switch_clean,
        None => {
            !current.green_switch_sc_dns_present
                && current
                    .split_cidr_route_interface
                    .as_deref()
                    .is_none_or(|iface| !iface.starts_with("utun"))
                && current
                    .etc_resolver_files
                    .iter()
                    .all(|f| !f.managed_by_green_switch)
        }
    };

    let summary_tr = match &diff {
        Some(d) if d.matches_baseline => {
            "Ağ ayarlarınız eksiksiz olarak ilk haline döndürüldü ve doğrulandı (0 kalıntı)."
                .to_string()
        }
        Some(d) if d.green_switch_clean => d.summary_tr.clone(),
        _ if baseline_verified_after_restore => {
            "Ağ ayarlarınız eksiksiz olarak ilk haline döndürüldü ve doğrulandı (0 kalıntı)."
                .to_string()
        }
        _ => "Temizlik tamamlandı ancak beklenmeyen bir kalıntı tespit edildi; 'Neler Değişti?' çıktısını inceleyin."
            .to_string(),
    };

    Ok(RestoreReport {
        removed_sc_dns_keys,
        removed_split_route,
        removed_managed_resolver_files,
        removed_backup_file,
        baseline_verified_after_restore,
        diff,
        summary_tr,
    })
}

/// Yalnızca `# managed-by: com.greenswitch.app` (veya eski `tr.yesilanahtar`) işaretini
/// taşıyan `/etc/resolver/*` normal dosyalarını `openat`/`O_NOFOLLOW`/`unlinkat` ile siler.
/// Kullanıcının kendi oluşturduğu resolver dosyalarına, symlink'lere ve FIFO'lara dokunmaz.
pub fn cleanup_managed_resolver_files(resolver_dir: &Path) -> Result<Vec<String>, NetGuardError> {
    #[cfg(unix)]
    {
        let anchor = if resolver_dir == Path::new("/etc/resolver") {
            Path::new("/")
        } else {
            resolver_dir.parent().unwrap_or_else(|| Path::new("/"))
        };
        let markers = [RESOLVER_MANAGED_MARKER, LEGACY_RESOLVER_MANAGED_MARKER];
        match crate::safe_fs::remove_managed_files_in_dir_anchored(anchor, resolver_dir, &markers) {
            Ok(removed) => Ok(removed),
            Err(err) if err.kind() == std::io::ErrorKind::InvalidInput => Err(
                NetGuardError::UnsafeUninstallPath(format!("{} ({err})", resolver_dir.display())),
            ),
            Err(err) => Err(NetGuardError::Io(err)),
        }
    }

    #[cfg(not(unix))]
    {
        let mut removed = Vec::new();
        let Ok(entries) = fs::read_dir(resolver_dir) else {
            return Ok(removed);
        };

        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let Ok(content) = fs::read_to_string(&path) else {
                continue;
            };
            if content.contains(RESOLVER_MANAGED_MARKER)
                || content.contains(LEGACY_RESOLVER_MANAGED_MARKER)
            {
                if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                    fs::remove_file(&path)?;
                    removed.push(name.to_string());
                }
            }
        }

        removed.sort();
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleanup_managed_resolver_files_only_deletes_tagged_files() {
        let dir = std::env::temp_dir().join(format!("gs_cleanup_res_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        assert!(fs::create_dir_all(&dir).is_ok());

        let user_file = dir.join("company.internal");
        let gs_file = dir.join("discord.com");
        assert!(fs::write(&user_file, "nameserver 10.10.0.1\n").is_ok());
        assert!(
            fs::write(
                &gs_file,
                format!("{RESOLVER_MANAGED_MARKER}\nnameserver 198.18.0.1\n")
            )
            .is_ok()
        );

        let removed = cleanup_managed_resolver_files(&dir);
        assert_eq!(removed.ok(), Some(vec!["discord.com".to_string()]));
        assert!(user_file.exists(), "Kullanıcı dosyasına dokunulmamalı");
        assert!(!gs_file.exists(), "Yönetilen dosya silinmiş olmalı");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn detects_conflicting_third_party_vpn_on_split_cidr() {
        let mut snap = NetworkBaselineSnapshot {
            captured_epoch_secs: 0,
            primary_interface: Some("en0".to_string()),
            primary_service_id: None,
            default_gateway: Some("192.168.1.1".to_string()),
            global_dns_servers: vec!["192.168.1.1".to_string()],
            scutil_dns_sha256: "abc".to_string(),
            split_cidr_route_interface: Some("utun6".to_string()),
            existing_utun_interfaces: vec!["utun6".to_string()],
            etc_resolver_files: vec![],
            green_switch_sc_dns_present: false,
            root_ca_installed_by_app: false,
        };
        assert_eq!(
            detect_conflicting_vpn_on_split_cidr(&snap),
            Some("utun6".to_string())
        );

        // Eğer mevcut SC-DNS kaydı bizimse (crash sonrası yeniden açılış), çakışma sayılmaz
        snap.green_switch_sc_dns_present = true;
        assert_eq!(detect_conflicting_vpn_on_split_cidr(&snap), None);

        // Normal fiziksel arayüzde (`en0`) çakışma yok
        snap.green_switch_sc_dns_present = false;
        snap.split_cidr_route_interface = Some("en0".to_string());
        assert_eq!(detect_conflicting_vpn_on_split_cidr(&snap), None);
    }

    #[test]
    fn concurrent_restore_calls_are_serialized_and_idempotent() {
        let base = std::env::temp_dir().join(format!("gs_conc_restore_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let res_dir = base.join("resolver");
        let backup = base.join("com.greenswitch.app/baseline.json");
        assert!(fs::create_dir_all(&res_dir).is_ok());
        assert!(
            fs::write(
                res_dir.join("discord.com"),
                format!("{RESOLVER_MANAGED_MARKER}\nnameserver 198.18.0.2\n")
            )
            .is_ok()
        );
        let store = AtomicSnapshotStore::new(backup);
        let snap = NetworkBaselineSnapshot {
            captured_epoch_secs: 0,
            primary_interface: Some("en0".to_string()),
            primary_service_id: None,
            default_gateway: Some("192.168.1.1".to_string()),
            global_dns_servers: vec!["192.168.1.1".to_string()],
            scutil_dns_sha256: "abc".to_string(),
            split_cidr_route_interface: Some("en0".to_string()),
            existing_utun_interfaces: vec![],
            etc_resolver_files: vec![],
            green_switch_sc_dns_present: false,
            root_ca_installed_by_app: false,
        };
        assert!(store.write_atomic(&snap).is_ok());

        // 4 paralel iş parçacığı aynı anda kurtarma çalıştırıyor: kilit sayesinde çakışmadan hepsi Ok dönmeli
        let mut threads = Vec::new();
        for _ in 0..4 {
            let st = store.clone();
            let rd = res_dir.clone();
            let sn = snap.clone();
            threads.push(std::thread::spawn(move || {
                restore_and_verify_with_baseline(Some(sn), &st, &rd)
            }));
        }
        for th in threads {
            let res = th.join();
            assert!(
                matches!(res, Ok(Ok(_))),
                "concurrent restore failed: {res:?}"
            );
        }
        assert!(!res_dir.join("discord.com").exists());
        assert!(!store.exists());

        // İkinci kez tekrar çağırmak da tamamen idempotent olmalı
        let second = restore_and_verify_with_baseline(Some(snap), &store, &res_dir);
        assert!(second.is_ok());

        let _ = fs::remove_dir_all(&base);
    }
}

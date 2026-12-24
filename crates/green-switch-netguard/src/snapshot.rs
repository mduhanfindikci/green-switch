use crate::atomic_store::sha256_hex;
use crate::error::NetGuardError;
use crate::{LEGACY_RESOLVER_MANAGED_MARKER, RESOLVER_MANAGED_MARKER, UTUN_DNS_IPV4};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

/// `/etc/resolver/` dizinindeki tek bir dosyanın envanter kaydı.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolverFileRecord {
    pub file_name: String,
    pub sha256_hex: String,
    pub managed_by_green_switch: bool,
}

/// Ağda tek bir değişiklik yapılmadan önce alınan değişmez temel ağ anlık görüntüsü.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkBaselineSnapshot {
    pub captured_epoch_secs: u64,
    pub primary_interface: Option<String>,
    pub primary_service_id: Option<String>,
    pub default_gateway: Option<String>,
    pub global_dns_servers: Vec<String>,
    pub scutil_dns_sha256: String,
    pub split_cidr_route_interface: Option<String>,
    pub existing_utun_interfaces: Vec<String>,
    pub etc_resolver_files: Vec<ResolverFileRecord>,
    pub green_switch_sc_dns_present: bool,
    /// Değiştirilemez güvenlik kuralı: her zaman `false` olmalıdır.
    pub root_ca_installed_by_app: bool,
}

/// Mevcut macOS ağ durumunun salt okunur anlık görüntüsünü yakalar (root gerektirmez).
pub fn capture_network_baseline() -> Result<NetworkBaselineSnapshot, NetGuardError> {
    capture_network_baseline_with_resolver_dir(Path::new("/etc/resolver"))
}

/// Test edilebilirlik için özel `/etc/resolver` dizini ile anlık görüntü yakalar.
pub fn capture_network_baseline_with_resolver_dir(
    resolver_dir: &Path,
) -> Result<NetworkBaselineSnapshot, NetGuardError> {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = resolver_dir;
        return Err(NetGuardError::UnsupportedPlatform);
    }

    #[cfg(target_os = "macos")]
    {
        let captured_epoch_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);

        let ipv4 = crate::darwin_scstore::read_global_ipv4_state();
        let global_dns_servers = crate::darwin_scstore::read_global_dns_servers();
        let green_switch_sc_dns_present = crate::darwin_scstore::is_green_switch_sc_dns_present();
        let existing_utun_interfaces = crate::darwin_utun::list_utun_interfaces();
        let split_cidr_route_interface =
            crate::darwin_utun::query_route_interface(UTUN_DNS_IPV4).unwrap_or(None);

        let scutil_dns_raw = read_scutil_dns_text();
        let scutil_dns_sha256 = sha256_hex(scutil_dns_raw.as_bytes());
        let etc_resolver_files = scan_resolver_dir(resolver_dir);

        Ok(NetworkBaselineSnapshot {
            captured_epoch_secs,
            primary_interface: ipv4.primary_interface,
            primary_service_id: ipv4.primary_service_id,
            default_gateway: ipv4.router,
            global_dns_servers,
            scutil_dns_sha256,
            split_cidr_route_interface,
            existing_utun_interfaces,
            etc_resolver_files,
            green_switch_sc_dns_present,
            root_ca_installed_by_app: false,
        })
    }
}

/// `scutil --dns` çıktısını salt okunur metin olarak alır.
pub fn read_scutil_dns_text() -> String {
    Command::new("/usr/sbin/scutil")
        .arg("--dns")
        .output()
        .ok()
        .filter(|out| out.status.success())
        .map(|out| String::from_utf8_lossy(&out.stdout).into_owned())
        .unwrap_or_default()
}

/// Belirtilen `/etc/resolver` dizinindeki dosyaları ve Yeşil Anahtar sahiplik etiketlerini tarar.
pub fn scan_resolver_dir(resolver_dir: &Path) -> Vec<ResolverFileRecord> {
    let Ok(entries) = fs::read_dir(resolver_dir) else {
        return Vec::new();
    };
    let mut records = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        let text = String::from_utf8_lossy(&bytes);
        let managed =
            text.contains(RESOLVER_MANAGED_MARKER) || text.contains(LEGACY_RESOLVER_MANAGED_MARKER);
        records.push(ResolverFileRecord {
            file_name: file_name.to_string(),
            sha256_hex: sha256_hex(&bytes),
            managed_by_green_switch: managed,
        });
    }
    records.sort_by(|a, b| a.file_name.cmp(&b.file_name));
    records
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_resolver_dir_distinguishes_managed_from_user_files() {
        let dir = std::env::temp_dir().join(format!("gs_resolver_scan_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        assert!(fs::create_dir_all(&dir).is_ok());

        let user_file = dir.join("corp.local");
        let gs_file = dir.join("discord.com");
        assert!(fs::write(&user_file, "nameserver 10.0.0.53\n").is_ok());
        assert!(
            fs::write(
                &gs_file,
                format!("{RESOLVER_MANAGED_MARKER}\nnameserver 198.18.0.1\n")
            )
            .is_ok()
        );

        let scanned = scan_resolver_dir(&dir);
        assert_eq!(scanned.len(), 2);
        assert_eq!(scanned[0].file_name, "corp.local");
        assert!(!scanned[0].managed_by_green_switch);
        assert_eq!(scanned[1].file_name, "discord.com");
        assert!(scanned[1].managed_by_green_switch);

        let _ = fs::remove_dir_all(&dir);
    }
}

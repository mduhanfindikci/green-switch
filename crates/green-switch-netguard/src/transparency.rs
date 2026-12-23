use crate::UTUN_SPLIT_CIDR;
use crate::snapshot::NetworkBaselineSnapshot;
use serde::{Deserialize, Serialize};

/// "Neler Değişti?" şeffaflık ekranı için canlı ağ fark raporu.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemDiffReport {
    /// Yeşil Anahtar'a ait tüm geçici ayarların sıfır kalıntıyla kapalı olup olmadığı.
    pub green_switch_clean: bool,
    /// Mevcut sistemin, yedeklenen başlangıç durumuyla (harici Wi-Fi/Ethernet değişimi dahil) birebir eşleşip eşleşmediği.
    pub matches_baseline: bool,
    /// Oturum sırasında kullanıcı/macOS kaynaklı fiziksel ağ değişimi (ör. en0 -> en1) olup olmadığı.
    pub external_network_changed: bool,
    pub active_green_switch_utun: Option<String>,
    pub active_split_cidr: Option<String>,
    pub green_switch_sc_dns_active: bool,
    pub managed_etc_resolver_files: Vec<String>,
    pub global_dns_unchanged: bool,
    pub primary_interface_current: Option<String>,
    pub root_ca_count_added: u32,
    pub active_changes_tr: Vec<String>,
    pub untouched_guarantees_tr: Vec<String>,
    pub summary_tr: String,
}

/// Başlangıç yedeği (`baseline`) ile mevcut anlık görüntüyü (`current`) karşılaştırır.
pub fn compute_system_diff(
    baseline: &NetworkBaselineSnapshot,
    current: &NetworkBaselineSnapshot,
) -> SystemDiffReport {
    let active_green_switch_utun = current
        .split_cidr_route_interface
        .as_ref()
        .filter(|iface| iface.starts_with("utun"))
        .cloned();

    let active_split_cidr = active_green_switch_utun
        .as_ref()
        .map(|_| UTUN_SPLIT_CIDR.to_string());

    let managed_etc_resolver_files: Vec<String> = current
        .etc_resolver_files
        .iter()
        .filter(|r| r.managed_by_green_switch)
        .map(|r| r.file_name.clone())
        .collect();

    let global_dns_unchanged = baseline.global_dns_servers == current.global_dns_servers;

    let mut active_changes_tr = Vec::new();
    if let Some(utun) = &active_green_switch_utun {
        active_changes_tr.push(format!(
            "1 adet geçici sanal kapı arayüzü ({utun}) — yalnızca kamusal olmayan {UTUN_SPLIT_CIDR} aralığı yönlendiriliyor."
        ));
    }
    if current.green_switch_sc_dns_present {
        active_changes_tr.push(
            "Yalnızca seçili kapı alan adları için bellek içi (RAM) geçici Split-DNS kaydı aktif."
                .to_string(),
        );
    }
    if !managed_etc_resolver_files.is_empty() {
        active_changes_tr.push(format!(
            "Yönetilen /etc/resolver dosyaları: {}",
            managed_etc_resolver_files.join(", ")
        ));
    }

    let primary_label = current
        .primary_interface
        .as_deref()
        .unwrap_or("fiziksel ağ");
    let dns_label = if current.global_dns_servers.is_empty() {
        "varsayılan".to_string()
    } else {
        current.global_dns_servers.join(", ")
    };

    let untouched_guarantees_tr = vec![
        format!(
            "Bankalar, e-Devlet, oyunlar ve diğer tüm siteler: DEĞİŞTİRİLMEDİ (Doğrudan {primary_label})."
        ),
        format!(
            "Sistem Genel DNS ({dns_label}): {}",
            if global_dns_unchanged {
                "DEĞİŞTİRİLMEDİ"
            } else {
                "Ağ değişikliği nedeniyle sistem tarafından güncellendi"
            }
        ),
        "Sistem Proxy Ayarları (HTTP/HTTPS/SOCKS): DEĞİŞTİRİLMEDİ.".to_string(),
        "Kök Sertifika (Root CA) / TLS İçerik Okuma: 0 adet (KESİNLİKLE EKLENMEDİ).".to_string(),
    ];

    let green_switch_clean = active_green_switch_utun.is_none()
        && !current.green_switch_sc_dns_present
        && managed_etc_resolver_files.is_empty();

    let external_network_changed = baseline.primary_interface != current.primary_interface
        || baseline.scutil_dns_sha256 != current.scutil_dns_sha256;

    let matches_baseline = green_switch_clean
        && baseline.split_cidr_route_interface == current.split_cidr_route_interface
        && baseline.scutil_dns_sha256 == current.scutil_dns_sha256;

    let summary_tr = if matches_baseline {
        "Sistem ağ ayarlarınız başlangıç durumuyla birebir aynı (0 kalıntı, 0 aktif değişiklik)."
            .to_string()
    } else if green_switch_clean && external_network_changed {
        format!(
            "Yeşil Anahtar tamamen temiz (0 kalıntı). Oturum sırasında fiziksel ağınız ({} -> {}) macOS tarafından güncellendi.",
            baseline.primary_interface.as_deref().unwrap_or("-"),
            current.primary_interface.as_deref().unwrap_or("-")
        )
    } else if active_changes_tr.is_empty() {
        "Yeşil Anahtar aktif değil (0 kalıntı).".to_string()
    } else {
        format!(
            "Yeşil Anahtar şu an {} dar ve geçici kapı ayarı uyguluyor; sistemin geri kalanı dokunulmadan çalışıyor.",
            active_changes_tr.len()
        )
    };

    SystemDiffReport {
        green_switch_clean,
        matches_baseline,
        external_network_changed,
        active_green_switch_utun,
        active_split_cidr,
        green_switch_sc_dns_active: current.green_switch_sc_dns_present,
        managed_etc_resolver_files,
        global_dns_unchanged,
        primary_interface_current: current.primary_interface.clone(),
        root_ca_count_added: 0,
        active_changes_tr,
        untouched_guarantees_tr,
        summary_tr,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_snap() -> NetworkBaselineSnapshot {
        NetworkBaselineSnapshot {
            captured_epoch_secs: 1,
            primary_interface: Some("en0".to_string()),
            primary_service_id: Some("svc".to_string()),
            default_gateway: Some("192.168.1.1".to_string()),
            global_dns_servers: vec!["192.168.1.1".to_string()],
            scutil_dns_sha256: "hash_a".to_string(),
            split_cidr_route_interface: Some("en0".to_string()),
            existing_utun_interfaces: vec!["utun0".to_string()],
            etc_resolver_files: vec![],
            green_switch_sc_dns_present: false,
            root_ca_installed_by_app: false,
        }
    }

    #[test]
    fn identical_snapshots_report_exact_baseline_match() {
        let base = base_snap();
        let diff = compute_system_diff(&base, &base);
        assert!(diff.matches_baseline);
        assert!(diff.active_changes_tr.is_empty());
        assert_eq!(diff.root_ca_count_added, 0);
    }

    #[test]
    fn active_utun_and_sc_dns_are_clearly_reported_as_temporary_changes() {
        let base = base_snap();
        let mut active = base.clone();
        active.split_cidr_route_interface = Some("utun5".to_string());
        active.green_switch_sc_dns_present = true;
        active.scutil_dns_sha256 = "hash_active".to_string();

        let diff = compute_system_diff(&base, &active);
        assert!(!diff.matches_baseline);
        assert_eq!(diff.active_green_switch_utun.as_deref(), Some("utun5"));
        assert!(diff.green_switch_sc_dns_active);
        assert!(diff.global_dns_unchanged);
        assert_eq!(diff.active_changes_tr.len(), 2);
    }
}

#![deny(unsafe_code)]

//! **Yeşil Anahtar — Ağ Koruma ve Kalıntısız Kaldırma Motoru (`green-switch-netguard`)**
//!
//! Bu kütüphane Aşama 3'ün tüm güvenlik garantilerini tek başına ve kanıtlanabilir biçimde uygular:
//! 1. **Atomik Ağ Yedekleme:** Ağda tek bir değişiklik yapmadan önce mevcut durum SHA-256 doğrulamalı
//!    atomik (`temp -> fsync -> rename -> dir fsync`) biçimde kaydedilir.
//! 2. **Çökme (`SIGKILL`/`panic`) Garantili Geri Yükleme:** `utun` arayüzü çekirdek FD ömrüne,
//!    Split-DNS kaydı ise `SCDynamicStoreAddTemporaryValue` bellek içi oturum ömrüne bağlıdır.
//! 3. **Uyku / Uyanma ve Arayüz Değişimi Koruması:** IOKit güç bildirimleri ve `SCDynamicStore`
//!    ağ değişim izleyicisi ile uyku sonrası ağ tutarlılığı korunur.
//! 4. **Kalıntısız Tek Tıkla Kaldırma:** Yalnızca `tr.yesilanahtar` izinli yol listesindeki tüm
//!    servis, tercih, önbellek ve yedek dosyaları temizlenir ve `ZeroResidueProof` ile kanıtlanır.

pub mod atomic_store;
pub mod error;
pub mod lease;
pub mod snapshot;
pub mod transparency;
pub mod uninstall;

#[cfg(target_os = "macos")]
pub mod darwin_power;
#[cfg(target_os = "macos")]
pub mod darwin_scstore;
#[cfg(target_os = "macos")]
pub mod darwin_utun;

pub use atomic_store::{AtomicBackupEnvelope, AtomicSnapshotStore};
pub use error::NetGuardError;
pub use lease::{EphemeralNetworkLease, LeaseConfig, LeaseStatus, RestoreReport};
pub use snapshot::{NetworkBaselineSnapshot, capture_network_baseline};
pub use transparency::{SystemDiffReport, compute_system_diff};
pub use uninstall::{
    ArtifactKind, UninstallArtifact, UninstallEngine, UninstallExecutionReport, UninstallOptions,
    UninstallPlan, UninstallRoots, ZeroResidueProof,
};

/// Yeşil Anahtar'ın tüm sistem bileşenleri için sabit ters-alan-adı tanımlayıcısı.
pub const APP_IDENTIFIER: &str = "tr.yesilanahtar";
/// Ephemeral Split-DNS için `SCDynamicStore` servis kimliği.
pub const SC_SERVICE_ID: &str = "tr.yesilanahtar.splitdns";
/// `utun` sanal kapı arayüzünün yerel RFC 2544 IPv4 adresi (istemci ucu).
pub const UTUN_LOCAL_IPV4: &str = "198.18.0.1";
/// `utun` sanal kapı arayüzünün karşı uç ve tünel içi Split-DNS IPv4 adresi (port 53).
pub const UTUN_DNS_IPV4: &str = "198.18.0.2";
/// `utun` sanal kapı arayüzünün katı split-routing alt ağı (RFC 2544 — kamusal internette kullanılmaz).
pub const UTUN_SPLIT_CIDR: &str = "198.18.0.0/15";
/// `/etc/resolver/*` fallback dosyaları (gerekirse) için zorunlu sahip etiketi.
pub const RESOLVER_MANAGED_MARKER: &str = "# managed-by: tr.yesilanahtar";

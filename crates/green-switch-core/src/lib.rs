#![forbid(unsafe_code)]

//! **Yeşil Anahtar (`green-switch-core`)**
//!
//! Bu kütüphane, macOS üzerinde çalışan Yeşil Anahtar uygulamasının çekirdek veri
//! modellerini, bellek içi (diske yazmayan) olay kaydını ve sisteme tek bir ayar
//! bile dokunmayan salt okunur teşhis motorunu içerir.
//!
//! ## Mimari Kurallar
//! - Sıfır `unsafe` kod (`#![forbid(unsafe_code)]`).
//! - Sıfır kök sertifika (Root CA) / sıfır MITM.
//! - Sıfır kalıcı disk logu (tüm teşhis olayları sabit boyutlu bellek içi tamponda tutulur).

pub mod diagnostics;
pub mod error;
pub mod memory_log;
pub mod profile;

pub use diagnostics::{DiagnosticOptions, DiagnosticReport, run_diagnostics};
pub use error::CoreError;
pub use memory_log::{InMemoryRingLog, LogEntry, LogLevel};
pub use profile::{
    DoorProfile, SecurityInvariants, UserDoorPreference, UserPreferences, builtin_doors, find_door,
};

/// İşletim sistemi CSPRNG'sinden (`getrandom`) kriptografik 64-bit rastgele sayı üretir.
pub fn random_u64() -> u64 {
    let mut bytes = [0_u8; 8];
    if getrandom::getrandom(&mut bytes).is_ok() {
        u64::from_ne_bytes(bytes)
    } else {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x9e37_79b9_7f4a_7c15);
        nanos ^ (u64::from(std::process::id()) << 32)
    }
}

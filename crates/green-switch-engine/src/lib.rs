#![deny(unsafe_code)]

//! **Yeşil Anahtar — Çekirdek Yönlendirme Motoru (`green-switch-engine`)**
//!
//! ## Mimari Sınırlar (Değiştirilemez)
//! - **Sıfır MITM / Sıfır Root CA:** TLS trafiği asla çözülmez; yalnızca ilk `ClientHello`
//!   kaydı RFC 8446 uyumlu biçimde 2 geçerli TLS kaydına bölünür, geri kalan şifreli akış
//!   bayt-bayt dokunulmadan gerçek hedefe aktarılır.
//! - **Katı Split-Routing:** Yalnızca aktif kapı profilinin (MVP: Discord) alan adları
//!   `198.18.0.0/15` (RFC 2544) Fake-IP aralığına eşlenir ve `utun` üzerinden işlenir.
//!   Bankacılık, e-Devlet, oyunlar ve sistemin geri kalanı `en0` üzerinden dokunulmadan akar.
//! - **Sıfır Telemetri / Sıfır Disk Logu:** Yalnızca bellek içi atomik sayaçlar tutulur.

pub mod dns_server;
pub mod engine;
pub mod error;
pub mod fake_ip;
pub mod tcp_outbound;
pub mod tunnel;
pub mod udp_bridge;

#[cfg(target_os = "macos")]
pub mod utun_io;

pub use engine::{EngineConfig, EngineHandle, EngineStatsSnapshot, RunningEngine};
pub use error::EngineError;
pub use fake_ip::{FakeIpEntry, FakeIpTable};

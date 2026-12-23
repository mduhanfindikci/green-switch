#![forbid(unsafe_code)]

//! Yetki ayrıştırılmış `green-switch-helper` IPC protokolü ve istemci kütüphanesi.
//!
//! Standart kullanıcı yetkisiyle çalışan Tauri v2 arayüzü, bu modüldeki sabit tipli
//! istekler (`HelperRequest`) üzerinden minimal ayrıcalıklı yardımcı ile haberleşir.
//! Dışarıdan keyfi komut, betik veya alan adı listesi kabul edilmez.

pub mod client;
pub mod protocol;

pub use client::{HelperClient, HelperClientError, default_socket_path};
pub use protocol::{DEFAULT_SOCKET_PATH, HelperRequest, HelperResponse};

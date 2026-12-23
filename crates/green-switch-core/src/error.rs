use thiserror::Error;

/// Çekirdek kütüphanesinde oluşabilecek yapılandırılmış hatalar.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("Kapı profili bulunamadı: {0}")]
    DoorNotFound(String),

    #[error("Güvenlik kuralı ihlali: {0}")]
    SecurityInvariantViolation(String),

    #[error("TLS kök sertifika deposu yüklenemedi: {0}")]
    TlsRootStoreLoad(String),

    #[error("Geçersiz alan adı: {0}")]
    InvalidDomainName(String),

    #[error("Rastgele sayı üretilemedi: {0}")]
    EntropyUnavailable(String),

    #[error("Ağ işlemi başarısız oldu: {0}")]
    NetworkIo(#[from] std::io::Error),
}

impl CoreError {
    /// Teknik hata yerine son kullanıcıya gösterilecek sade, korkutmayan Türkçe açıklama.
    pub fn user_message_tr(&self) -> String {
        match self {
            Self::DoorNotFound(id) => {
                format!("'{id}' adlı kapı profili bu sürümde tanımlı değil.")
            }
            Self::SecurityInvariantViolation(_) => {
                "Güvenlik kontrolü geçilemediği için işlem durduruldu. Ağ ayarlarınıza dokunulmadı."
                    .to_string()
            }
            Self::TlsRootStoreLoad(_) => {
                "macOS sistem güvenlik sertifikaları okunamadı. Sistem ayarlarınıza dokunulmadı."
                    .to_string()
            }
            Self::InvalidDomainName(host) => {
                format!("'{host}' geçerli bir internet adresi değil.")
            }
            Self::EntropyUnavailable(_) => {
                "Sistem güvenlik üreteci geçici olarak yanıt vermedi. Lütfen tekrar deneyin."
                    .to_string()
            }
            Self::NetworkIo(_) => {
                "Bağlantı testi sırasında geçici bir ağ hatası oluştu. İnternet bağlantınızı kontrol edip tekrar deneyin."
                    .to_string()
            }
        }
    }
}

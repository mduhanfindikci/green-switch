use green_switch_core::CoreError;
use green_switch_netguard::NetGuardError;
use thiserror::Error;

/// Çekirdek yönlendirme motoru hataları.
#[derive(Debug, Error)]
pub enum EngineError {
    #[error("Çekirdek hatası: {0}")]
    Core(#[from] CoreError),

    #[error("Ağ koruma / kiralama hatası: {0}")]
    NetGuard(#[from] NetGuardError),

    #[error("Yerel Split-DNS sunucusu başlatılamadı: {0}")]
    DnsBind(String),

    #[error("utun G/Ç hatası: {0}")]
    UtunIo(String),

    #[error("Bu platform desteklenmiyor (yalnızca macOS)")]
    UnsupportedPlatform,

    #[error("G/Ç hatası: {0}")]
    Io(#[from] std::io::Error),
}

impl EngineError {
    /// Son kullanıcıya gösterilecek sade, korkutmayan Türkçe açıklama.
    pub fn user_message_tr(&self) -> String {
        match self {
            Self::Core(err) => err.user_message_tr(),
            Self::NetGuard(err) => err.user_message_tr(),
            Self::DnsBind(_) => {
                "Yerel kapı DNS hizmeti başlatılamadı. Ağ ayarlarınız güvenle ilk haline alındı."
                    .to_string()
            }
            Self::UtunIo(_) | Self::Io(_) => {
                "Sanal kapı bağlantısı sırasında bir sorun oluştu. Ağ ayarlarınız ilk haline döndürüldü."
                    .to_string()
            }
            Self::UnsupportedPlatform => {
                "Yeşil Anahtar yalnızca macOS için tasarlanmıştır.".to_string()
            }
        }
    }
}

use thiserror::Error;

/// Ağ koruma, yedekleme, kiralama ve kaldırma motoruna ait hatalar.
#[derive(Debug, Error)]
pub enum NetGuardError {
    #[error("Bu işlem yalnızca macOS üzerinde desteklenir")]
    UnsupportedPlatform,

    #[error("Yönetici (root) yetkisi gerekiyor: {0}")]
    PrivilegeRequired(String),

    #[error("Atomik yedekleme/okuma hatası: {0}")]
    AtomicStore(String),

    #[error("Yedek bütünlük doğrulaması (SHA-256) başarısız: {0}")]
    IntegrityMismatch(String),

    #[error("utun arayüzü oluşturulamadı veya yapılandırılamadı: {0}")]
    UtunError(String),

    #[error("SCDynamicStore işlemi başarısız: {0}")]
    DynamicStoreError(String),

    #[error("Sistem komutu başarısız ({command}): {detail}")]
    SystemCommandFailed { command: String, detail: String },

    #[error("Güvenli kaldırma yol koruyucusu reddetti: {0}")]
    UnsafeUninstallPath(String),

    #[error("G/Ç hatası: {0}")]
    Io(#[from] std::io::Error),
}

impl NetGuardError {
    /// Son kullanıcıya gösterilecek sade, korkutmayan Türkçe açıklama.
    pub fn user_message_tr(&self) -> String {
        match self {
            Self::UnsupportedPlatform => {
                "Yeşil Anahtar yalnızca macOS için tasarlanmıştır.".to_string()
            }
            Self::PrivilegeRequired(_) => {
                "Sanal kapı arayüzünü oluşturmak için tek seferlik macOS yönetici izni gerekiyor. İzin verilmezse hiçbir ağ ayarına dokunulmaz."
                    .to_string()
            }
            Self::AtomicStore(_) | Self::IntegrityMismatch(_) => {
                "Ağ yedek dosyası doğrulanamadı; güvenliğiniz için ağ ayarlarında değişiklik yapılmadı."
                    .to_string()
            }
            Self::UtunError(_) | Self::DynamicStoreError(_) | Self::SystemCommandFailed { .. } => {
                "Ağ arayüzü hazırlanırken bir sorun oluştu. Tüm ayarlar otomatik olarak ilk haline geri alındı."
                    .to_string()
            }
            Self::UnsafeUninstallPath(_) => {
                "Güvenlik koruması, Yeşil Anahtar'a ait olmayan bir dosyanın silinmesini engelledi."
                    .to_string()
            }
            Self::Io(_) => {
                "Dosya veya sistem okuma sırasında geçici bir hata oluştu. Ağı İlk Haline Döndür seçeneği ile durumu kontrol edebilirsiniz."
                    .to_string()
            }
        }
    }
}

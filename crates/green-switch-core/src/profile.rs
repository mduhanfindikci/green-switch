use crate::error::CoreError;
use serde::{Deserialize, Serialize};

/// Kullanıcının arayüzde değiştirebildiği yalın tercih modeli.
///
/// Sıfır teknik jargon ilkesi gereği burada DNS, port, IP veya SNI ayarı yer almaz.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserDoorPreference {
    pub door_id: String,
    pub enabled: bool,
    pub only_when_app_running: bool,
}

/// Kullanıcının sakladığı tüm kullanıcı tercihlerinin şeması.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserPreferences {
    pub schema_version: u32,
    #[serde(default = "default_language")]
    pub language: String,
    pub doors: Vec<UserDoorPreference>,
}

fn default_language() -> String {
    "tr".to_string()
}

impl UserPreferences {
    pub const CURRENT_SCHEMA_VERSION: u32 = 1;

    /// İlk kurulum için güvenli, kapalı varsayılan tercihler.
    pub fn default_mvp() -> Self {
        Self {
            schema_version: Self::CURRENT_SCHEMA_VERSION,
            language: default_language(),
            doors: vec![UserDoorPreference {
                door_id: "discord".to_string(),
                enabled: false,
                only_when_app_running: false,
            }],
        }
    }
}

/// Arayüzde kullanıcıya gösterilecek sade Türkçe metinler.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoorUiMetadata {
    pub title_tr: String,
    pub subtitle_tr: String,
    pub browser_hint_tr: String,
}

/// "Sadece ilgili uygulama açıkken çalıştır" özelliği için macOS uygulama kimlikleri.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppPresenceConfig {
    pub macos_bundle_ids: Vec<String>,
    pub detection_method: String,
}

/// Ses/UDP trafiği için katı split-routing stratejisi.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VoiceUdpStrategy {
    pub voice_domain_suffixes: Vec<String>,
    pub udp_port_start: u16,
    pub udp_port_end: u16,
    /// ISS UDP'yi engellemiyorsa ses paketleri doğrudan fiziksel arayüzden (0 ms ek gecikme) akar.
    pub activate_udp_route_only_if_blocked: bool,
}

/// Kapının yönlendirme kapsamı (yalnızca bu alan adları ve ilgili ses/UDP uç noktaları).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutingScope {
    pub domains: Vec<String>,
    pub voice_udp: Option<VoiceUdpStrategy>,
}

/// Teşhis hedefi (alan adı + port).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostPortTarget {
    pub host: String,
    pub port: u16,
}

/// Salt okunur teşhis aracının bu kapı için kullanacağı hedefler.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticsTargets {
    pub dns_probes: Vec<String>,
    pub tls_sni_probes: Vec<HostPortTarget>,
    pub voice_signaling_probes: Vec<HostPortTarget>,
    pub stun_probes: Vec<HostPortTarget>,
}

/// Değiştirilemez güvenlik ve mahremiyet kuralları (kod düzeyinde zorunlu doğrulanır).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityInvariants {
    pub allow_root_ca_or_mitm: bool,
    pub strict_split_only: bool,
    pub allow_external_relay: bool,
    pub persist_traffic_logs: bool,
}

impl SecurityInvariants {
    pub const fn strict_default() -> Self {
        Self {
            allow_root_ca_or_mitm: false,
            strict_split_only: true,
            allow_external_relay: false,
            persist_traffic_logs: false,
        }
    }

    pub fn validate(&self) -> Result<(), CoreError> {
        if self.allow_root_ca_or_mitm {
            return Err(CoreError::SecurityInvariantViolation(
                "Root CA veya MITM etkinleştirilemez".to_string(),
            ));
        }
        if !self.strict_split_only {
            return Err(CoreError::SecurityInvariantViolation(
                "Katı split-routing devre dışı bırakılamaz".to_string(),
            ));
        }
        if self.allow_external_relay {
            return Err(CoreError::SecurityInvariantViolation(
                "Üçüncü parti dış yönlendirme sunucusu yasaktır".to_string(),
            ));
        }
        if self.persist_traffic_logs {
            return Err(CoreError::SecurityInvariantViolation(
                "Varsayılan kalıcı trafik loglaması yasaktır".to_string(),
            ));
        }
        Ok(())
    }
}

/// Derleme zamanında uygulamaya gömülü, denetlenebilir Kapı (Profil) tanımı.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoorProfile {
    pub id: String,
    pub version: u32,
    pub ui: DoorUiMetadata,
    pub app_presence: AppPresenceConfig,
    pub routing_scope: RoutingScope,
    pub diagnostics: DiagnosticsTargets,
    pub security_invariants: SecurityInvariants,
}

impl DoorProfile {
    /// İlk MVP Kapısı: Discord (Yazı ve Ses).
    pub fn discord_mvp() -> Self {
        Self {
            id: "discord".to_string(),
            version: 1,
            ui: DoorUiMetadata {
                title_tr: "Discord (Yazı ve Ses)".to_string(),
                subtitle_tr: "Mesajlaşma, sesli kanallar ve ekran paylaşımı".to_string(),
                browser_hint_tr: "Discord'u tarayıcıdan (Safari/Chrome) kullanıyorsanız 'Sadece seçili uygulama açıkken çalıştır' seçeneğini kapalı bırakın.".to_string(),
            },
            app_presence: AppPresenceConfig {
                macos_bundle_ids: vec![
                    "com.hnc.Discord".to_string(),
                    "com.hnc.DiscordPTB".to_string(),
                    "com.hnc.DiscordCanary".to_string(),
                ],
                detection_method: "NSWorkspaceNotifications".to_string(),
            },
            routing_scope: RoutingScope {
                domains: vec![
                    "discord.com".to_string(),
                    "discord.gg".to_string(),
                    "discordapp.com".to_string(),
                    "discordapp.net".to_string(),
                    "discord.media".to_string(),
                    "discord.co".to_string(),
                    "discord.app".to_string(),
                    "discordstatus.com".to_string(),
                    "discordcdn.com".to_string(),
                ],
                voice_udp: Some(VoiceUdpStrategy {
                    voice_domain_suffixes: vec!["discord.media".to_string()],
                    udp_port_start: 50000,
                    udp_port_end: 65535,
                    activate_udp_route_only_if_blocked: true,
                }),
            },
            diagnostics: DiagnosticsTargets {
                dns_probes: vec![
                    "discord.com".to_string(),
                    "gateway.discord.gg".to_string(),
                    "cdn.discordapp.com".to_string(),
                    "media.discordapp.net".to_string(),
                ],
                tls_sni_probes: vec![
                    HostPortTarget {
                        host: "discord.com".to_string(),
                        port: 443,
                    },
                    HostPortTarget {
                        host: "gateway.discord.gg".to_string(),
                        port: 443,
                    },
                    HostPortTarget {
                        host: "cdn.discordapp.com".to_string(),
                        port: 443,
                    },
                ],
                voice_signaling_probes: vec![
                    HostPortTarget {
                        host: "gateway.discord.gg".to_string(),
                        port: 443,
                    },
                    HostPortTarget {
                        host: "media.discordapp.net".to_string(),
                        port: 443,
                    },
                ],
                stun_probes: vec![
                    HostPortTarget {
                        host: "stun.cloudflare.com".to_string(),
                        port: 3478,
                    },
                    HostPortTarget {
                        host: "stun.l.google.com".to_string(),
                        port: 19302,
                    },
                ],
            },
            security_invariants: SecurityInvariants::strict_default(),
        }
    }

    pub fn validate(&self) -> Result<(), CoreError> {
        self.security_invariants.validate()?;
        if self.routing_scope.domains.is_empty() {
            return Err(CoreError::SecurityInvariantViolation(
                "Kapı profili en az bir alan adı içermelidir".to_string(),
            ));
        }
        Ok(())
    }
}

/// Uygulamaya gömülü tüm doğrulanmış kapı profillerini döndürür.
pub fn builtin_doors() -> Vec<DoorProfile> {
    vec![DoorProfile::discord_mvp()]
}

/// Kimliğine göre gömülü bir kapı profilini bulur.
pub fn find_door(id: &str) -> Option<DoorProfile> {
    builtin_doors().into_iter().find(|door| door.id == id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discord_mvp_passes_all_security_invariants() {
        let profile = DoorProfile::discord_mvp();
        assert!(profile.validate().is_ok());
        assert!(!profile.security_invariants.allow_root_ca_or_mitm);
        assert!(profile.security_invariants.strict_split_only);
        assert!(!profile.security_invariants.allow_external_relay);
        assert!(!profile.security_invariants.persist_traffic_logs);
    }

    #[test]
    fn security_invariants_reject_mitm_or_full_tunnel() {
        let mut inv = SecurityInvariants::strict_default();
        inv.allow_root_ca_or_mitm = true;
        assert!(inv.validate().is_err());

        let mut inv2 = SecurityInvariants::strict_default();
        inv2.strict_split_only = false;
        assert!(inv2.validate().is_err());

        let mut inv3 = SecurityInvariants::strict_default();
        inv3.allow_external_relay = true;
        assert!(inv3.validate().is_err());
    }

    #[test]
    fn user_preferences_roundtrip_json() {
        let prefs = UserPreferences::default_mvp();
        let serialized = serde_json::to_string(&prefs);
        assert!(serialized.is_ok());
        if let Ok(json) = serialized {
            let parsed: Result<UserPreferences, _> = serde_json::from_str(&json);
            assert_eq!(parsed.ok(), Some(prefs));
        }
    }
}

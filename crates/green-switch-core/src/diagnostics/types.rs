use crate::memory_log::LogEntry;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

/// Salt okunur teşhis çalıştırma seçenekleri.
#[derive(Debug, Clone)]
pub struct DiagnosticOptions {
    pub door_id: String,
    pub timeout_ms: u64,
    /// İsteğe bağlı: Canlı bir Discord ses sunucusu UDP uç noktası (ör. 66.22.244.12:50012).
    pub voice_udp_target: Option<SocketAddr>,
    /// İsteğe bağlı: Canlı bir Discord ses sinyalleşme alan adı (ör. rotterdam10000.discord.media).
    pub voice_host_override: Option<String>,
    /// Mahremiyet gereği STUN yanıtındaki genel IP adresini raporda maskeler (varsayılan: true).
    pub redact_public_ip: bool,
}

impl Default for DiagnosticOptions {
    fn default() -> Self {
        Self {
            door_id: "discord".to_string(),
            timeout_ms: 4_000,
            voice_udp_target: None,
            voice_host_override: None,
            redact_public_ip: true,
        }
    }
}

/// Katman 0: Genel internet sağlığı (kontrol grubu).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineReport {
    pub internet_reachable: bool,
    pub control_dns_ok: bool,
    pub control_dns_rtt_ms: Option<u64>,
    pub control_tls_ok: bool,
    pub control_tls_rtt_ms: Option<u64>,
    pub summary_tr: String,
}

/// Tek bir DNS çözümleyici sorgusunun sonucu.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SingleDnsQueryResult {
    pub resolver_label: String,
    pub ok: bool,
    pub ipv4_addresses: Vec<Ipv4Addr>,
    pub rcode: Option<String>,
    pub rtt_ms: Option<u64>,
    pub error: Option<String>,
}

/// Alan adı bazlı DNS karşılaştırma sınıflandırması.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsClassification {
    Clean,
    BlockedOrTimeout,
    PoisonedSinkhole,
    PoisonedRedirect,
    DohUnavailable,
}

/// Tek bir alan adının 3 yollu DNS izolasyon sonucu.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DomainDnsProbe {
    pub domain: String,
    pub system_dns: SingleDnsQueryResult,
    pub plain_udp53: SingleDnsQueryResult,
    pub encrypted_doh: SingleDnsQueryResult,
    pub classification: DnsClassification,
    pub transparent_udp53_hijack: bool,
}

/// Katman 1: DNS izolasyon raporu.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsLayerReport {
    pub doh_provider_used: Option<String>,
    pub any_dns_blocked_or_poisoned: bool,
    pub transparent_udp53_hijack_detected: bool,
    pub probes: Vec<DomainDnsProbe>,
    pub summary_tr: String,
}

/// Saf TCP 3-way handshake sonucu.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum TcpConnectOutcome {
    Connected { rtt_ms: u64 },
    TimedOut,
    Refused,
    Reset,
    Error { detail: String },
}

/// TLS el sıkışma sonucu (standart veya parçalanmış).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum TlsProbeOutcome {
    Success {
        tls_version: String,
        cipher_suite: String,
        rtt_ms: u64,
    },
    TcpReset {
        rtt_ms: u64,
    },
    TimedOut,
    UnexpectedEof {
        rtt_ms: u64,
    },
    CertificateMismatch {
        detail: String,
    },
    OtherError {
        detail: String,
    },
}

impl TlsProbeOutcome {
    pub const fn is_success(&self) -> bool {
        matches!(self, Self::Success { .. })
    }
}

/// Salt okunur lokal ClientHello parçalama stratejisi.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientHelloSplitMode {
    /// Tek TLS kaydını SNI ortasından 2 ayrı TCP segmenti olarak gönderir.
    TcpSegmentSplitSni,
    /// ClientHello'yu SNI ortasından 2 geçerli RFC 8446 TLS kaydına böler.
    TlsRecordFragmentSni,
    /// ClientHello'yu ilk 2 bayttan sonra 2 geçerli RFC 8446 TLS kaydına böler.
    TlsRecordFragmentTinyFirst,
}

impl ClientHelloSplitMode {
    pub const fn label_tr(self) -> &'static str {
        match self {
            Self::TcpSegmentSplitSni => "TCP Segment Bölme (SNI ortasından)",
            Self::TlsRecordFragmentSni => "RFC 8446 TLS Kayıt Parçalama (SNI ortasından)",
            Self::TlsRecordFragmentTinyFirst => "RFC 8446 TLS Kayıt Parçalama (2 bayt başlangıç)",
        }
    }
}

/// Lokal ClientHello parçalama denemesi sonucu.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalSplitProbeResult {
    pub mode: ClientHelloSplitMode,
    pub outcome: TlsProbeOutcome,
}

/// Katman 2 hedef sınıflandırması.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TcpTlsClassification {
    Clean,
    DpiBlockedLocalSplitWorks,
    DpiBlockedStrict,
    HardIpOrPortBlocked,
    NoResolvedIp,
}

/// Tek bir hedef için izole TCP + TLS/SNI + Lokal Split raporu.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetTcpTlsProbe {
    pub host: String,
    pub port: u16,
    pub target_ip: Option<IpAddr>,
    pub tcp_connect: Option<TcpConnectOutcome>,
    pub standard_tls: Option<TlsProbeOutcome>,
    pub local_split_probes: Vec<LocalSplitProbeResult>,
    pub working_split_mode: Option<ClientHelloSplitMode>,
    pub classification: TcpTlsClassification,
}

/// Katman 2: TCP ve TLS/SNI (DPI) raporu.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TcpTlsLayerReport {
    pub any_hard_ip_block: bool,
    pub any_dpi_block: bool,
    pub local_split_bypass_confirmed: bool,
    pub recommended_split_mode: Option<ClientHelloSplitMode>,
    pub probes: Vec<TargetTcpTlsProbe>,
    pub summary_tr: String,
}

/// RFC 5389 STUN UDP testi sonucu.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StunProbeResult {
    pub server_host: String,
    pub server_port: u16,
    pub resolved_ip: Option<Ipv4Addr>,
    pub reachable: bool,
    pub rtt_ms: Option<u64>,
    pub mapped_endpoint_display: Option<String>,
    pub error: Option<String>,
}

/// Discord 74-bayt Voice IP Discovery UDP testi sonucu (isteğe bağlı canlı ses sunucusu).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VoiceIpDiscoveryResult {
    pub target: SocketAddr,
    pub reachable: bool,
    pub rtt_ms: Option<u64>,
    pub mapped_endpoint_display: Option<String>,
    pub error: Option<String>,
}

/// Katman 3: UDP / Ses ve Ses Sinyalleşme raporu.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UdpVoiceLayerReport {
    pub general_udp_stun_ok: bool,
    pub stun_probes: Vec<StunProbeResult>,
    pub voice_signaling_probes: Vec<TargetTcpTlsProbe>,
    pub voice_ip_discovery: Option<VoiceIpDiscoveryResult>,
    pub summary_tr: String,
}

/// Genel teşhis karar kodu.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OverallVerdictCode {
    InternetOffline,
    NoBlockDetected,
    DnsBlockOnly,
    TlsDpiLocalBypassWorks,
    DnsAndTlsDpiLocalBypassWorks,
    StrictDpiNeedsAdvancedDesync,
    HardIpBlockDetected,
}

/// Son kullanıcıya ve geliştiriciye dönen net teşhis kararı.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticVerdict {
    pub code: OverallVerdictCode,
    pub local_bypass_feasible: bool,
    pub headline_tr: String,
    pub details_tr: String,
    pub next_step_tr: String,
}

/// Tam salt okunur teşhis raporu (Aşama 2 CLI + Aşama 5 Tauri UI doğrudan kullanır).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiagnosticReport {
    pub door_id: String,
    pub door_title_tr: String,
    pub read_only_guarantee: bool,
    pub disk_writes_performed: u64,
    pub duration_ms: u64,
    pub baseline: BaselineReport,
    pub dns: DnsLayerReport,
    pub tcp_tls: TcpTlsLayerReport,
    pub udp_voice: UdpVoiceLayerReport,
    pub verdict: DiagnosticVerdict,
    pub events: Vec<LogEntry>,
}

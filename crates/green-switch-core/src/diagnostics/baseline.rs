use crate::diagnostics::dns::{
    build_native_tls_config, query_doh_ipv4_direct, query_system_dns_ipv4,
};
use crate::diagnostics::tcp_tls::probe_tls_handshake;
use crate::diagnostics::types::BaselineReport;
use crate::memory_log::{DiagnosticLayer, InMemoryRingLog};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

const CONTROL_DOMAIN: &str = "example.com";
const CLOUDFLARE_DOH_IP: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);

/// Katman 0: Genel internet erişimini engellenmemiş tarafsız hedeflerle doğrular.
pub async fn run_baseline_check(timeout: Duration, log: &InMemoryRingLog) -> BaselineReport {
    log.info(
        DiagnosticLayer::Baseline,
        "Katman 0 kontrol grubu başlatılıyor (genel internet sağlığı).",
    );

    let sys_dns = query_system_dns_ipv4(CONTROL_DOMAIN, timeout).await;
    let control_dns_ok = sys_dns.ok && !sys_dns.ipv4_addresses.is_empty();

    let tls_cfg = match build_native_tls_config() {
        Ok(cfg) => Arc::new(cfg),
        Err(err) => {
            log.error(
                DiagnosticLayer::Baseline,
                format!("Sistem TLS kök sertifikaları yüklenemedi: {err}"),
            );
            return BaselineReport {
                internet_reachable: control_dns_ok,
                control_dns_ok,
                control_dns_rtt_ms: sys_dns.rtt_ms,
                control_tls_ok: false,
                control_tls_rtt_ms: None,
                summary_tr:
                    "Sistem güvenlik sertifikaları okunamadığı için kontrol testi tamamlanamadı."
                        .to_string(),
            };
        }
    };

    // Doğrudan 1.1.1.1:443 (SNI: cloudflare-dns.com) TLS kontrolü — sistem DNS bozuk olsa bile interneti ölçer.
    let tls_outcome = probe_tls_handshake(
        IpAddr::V4(CLOUDFLARE_DOH_IP),
        443,
        "cloudflare-dns.com",
        Arc::clone(&tls_cfg),
        timeout,
    )
    .await;

    let (control_tls_ok, control_tls_rtt_ms) = match &tls_outcome {
        crate::diagnostics::types::TlsProbeOutcome::Success { rtt_ms, .. } => (true, Some(*rtt_ms)),
        _ => {
            // 1.1.1.1:443 ulaşılamıyorsa example.com'un çözülen IP'sini dene
            if let Some(ip) = sys_dns.ipv4_addresses.first().copied() {
                let fallback = probe_tls_handshake(
                    IpAddr::V4(ip),
                    443,
                    CONTROL_DOMAIN,
                    Arc::clone(&tls_cfg),
                    timeout,
                )
                .await;
                match fallback {
                    crate::diagnostics::types::TlsProbeOutcome::Success { rtt_ms, .. } => {
                        (true, Some(rtt_ms))
                    }
                    _ => (false, None),
                }
            } else {
                // Son kontrol: DoH ile example.com sorgusu
                let doh_check = query_doh_ipv4_direct(CONTROL_DOMAIN, tls_cfg, timeout).await;
                (doh_check.0.ok, doh_check.0.rtt_ms)
            }
        }
    };

    let internet_reachable = control_dns_ok || control_tls_ok;
    let summary_tr = if control_dns_ok && control_tls_ok {
        format!(
            "Genel internet bağlantısı sağlıklı (Kontrol DNS: {} ms, Kontrol TLS: {} ms).",
            sys_dns.rtt_ms.unwrap_or(0),
            control_tls_rtt_ms.unwrap_or(0)
        )
    } else if internet_reachable {
        "İnternet erişimi var ancak kontrol grubunun bir bölümü yavaş veya kısıtlı yanıt verdi."
            .to_string()
    } else {
        "Genel internet bağlantısı kurulamıyor. Lütfen Wi-Fi veya Ethernet bağlantınızı kontrol edin."
            .to_string()
    };

    log.info(DiagnosticLayer::Baseline, &summary_tr);

    BaselineReport {
        internet_reachable,
        control_dns_ok,
        control_dns_rtt_ms: sys_dns.rtt_ms,
        control_tls_ok,
        control_tls_rtt_ms,
        summary_tr,
    }
}

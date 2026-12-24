pub mod baseline;
pub mod dns;
pub mod tcp_tls;
pub mod types;
pub mod udp_voice;

pub use types::{
    BaselineReport, ClientHelloSplitMode, DiagnosticOptions, DiagnosticReport, DiagnosticVerdict,
    DnsClassification, DnsLayerReport, DomainDnsProbe, LocalSplitProbeResult, OverallVerdictCode,
    SingleDnsQueryResult, StunProbeResult, TargetTcpTlsProbe, TcpConnectOutcome,
    TcpTlsClassification, TcpTlsLayerReport, TlsProbeOutcome, UdpVoiceLayerReport,
    VoiceIpDiscoveryResult,
};

use crate::diagnostics::baseline::run_baseline_check;
use crate::diagnostics::dns::{build_native_tls_config, run_dns_layer};
use crate::diagnostics::tcp_tls::run_tcp_tls_layer;
use crate::diagnostics::udp_voice::{UdpVoiceLayerInput, run_udp_voice_layer};
use crate::error::CoreError;
use crate::memory_log::{DiagnosticLayer, InMemoryRingLog};
use crate::profile::find_door;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Sisteme tek bir ayar bile dokunmadan, diske tek bayt log yazmadan tam katman bazlı teşhis çalıştırır.
pub async fn run_diagnostics(options: DiagnosticOptions) -> Result<DiagnosticReport, CoreError> {
    let started = Instant::now();
    let profile = find_door(&options.door_id).ok_or(CoreError::DoorNotFound(options.door_id))?;
    profile.validate()?;

    let log = InMemoryRingLog::default();
    log.info(
        DiagnosticLayer::Summary,
        format!(
            "Salt okunur teşhis başladı: '{}' (sistem ayarı değiştirilmeyecek, diske log yazılmayacak).",
            profile.ui.title_tr
        ),
    );

    let step_timeout = Duration::from_millis(options.timeout_ms.clamp(1_000, 15_000));
    let tls_config = Arc::new(build_native_tls_config()?);

    // Katman 0: Kontrol Grubu
    let baseline = run_baseline_check(step_timeout, &log).await;

    // Katman 1: DNS İzolasyonu (Sistem vs UDP/53 vs DoH)
    let (dns, doh_map) = run_dns_layer(
        &profile.diagnostics.dns_probes,
        Arc::clone(&tls_config),
        step_timeout,
        &log,
    )
    .await;

    // Katman 2: TCP + TLS/SNI + Salt Okunur Lokal Parçalama (DoH IP'leriyle izole)
    let tcp_tls = run_tcp_tls_layer(
        &profile.diagnostics.tls_sni_probes,
        &doh_map,
        Arc::clone(&tls_config),
        step_timeout,
        &log,
    )
    .await;

    // Katman 3: UDP / STUN / Ses Sinyalleşme
    let udp_voice = run_udp_voice_layer(
        UdpVoiceLayerInput {
            stun_targets: &profile.diagnostics.stun_probes,
            voice_signaling_targets: &profile.diagnostics.voice_signaling_probes,
            voice_host_override: options.voice_host_override.as_deref(),
            voice_udp_target: options.voice_udp_target,
            doh_resolved_map: &doh_map,
            tls_config: Arc::clone(&tls_config),
            max_wait: step_timeout,
            redact_public_ip: options.redact_public_ip,
        },
        &log,
    )
    .await;

    let verdict = compute_verdict(&baseline, &dns, &tcp_tls, &udp_voice);
    log.info(
        DiagnosticLayer::Summary,
        format!(
            "Teşhis kararı: {:?} — {}",
            verdict.code, verdict.headline_tr
        ),
    );

    let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);

    Ok(DiagnosticReport {
        door_id: profile.id,
        door_title_tr: profile.ui.title_tr,
        read_only_guarantee: true,
        disk_writes_performed: 0,
        duration_ms,
        baseline,
        dns,
        tcp_tls,
        udp_voice,
        verdict,
        events: log.snapshot(),
    })
}

/// Tüm katman ölçümlerini sentezleyip dürüst ve anlaşılır Türkçe sonuç üretir.
pub fn compute_verdict(
    baseline: &BaselineReport,
    dns: &DnsLayerReport,
    tcp_tls: &TcpTlsLayerReport,
    udp_voice: &UdpVoiceLayerReport,
) -> DiagnosticVerdict {
    if !baseline.internet_reachable {
        return DiagnosticVerdict {
            code: OverallVerdictCode::InternetOffline,
            local_bypass_feasible: false,
            headline_tr: "İnternet bağlantısı tespit edilemedi.".to_string(),
            details_tr: "Kontrol hedeflerine de ulaşılamadı; sorun ISS engelinden değil mevcut internet bağlantınızdan kaynaklanıyor görünüyor.".to_string(),
            next_step_tr: "Wi-Fi veya Ethernet bağlantınızı kontrol edip testi tekrar çalıştırın.".to_string(),
        };
    }

    if tcp_tls.any_hard_ip_block {
        return DiagnosticVerdict {
            code: OverallVerdictCode::HardIpBlockDetected,
            local_bypass_feasible: false,
            headline_tr: "IP seviyesinde doğrudan engel (Hard IP Block) tespit edildi.".to_string(),
            details_tr: "DoH ile alınan gerçek Discord IP adreslerine saf TCP bağlantısı bile kurulamıyor. Bu durum yalnızca DNS veya TLS parçalama ile aşılamayabilir.".to_string(),
            next_step_tr: "Dürüstlük ilkemiz gereği gizli bir sunucuya yönlendirme yapmıyoruz. Aşama 4 öncesinde bu ISS için stratejiyi birlikte değerlendirmeliyiz.".to_string(),
        };
    }

    let udp_note = if udp_voice.general_udp_stun_ok {
        "Genel UDP/STUN trafiği açık."
    } else {
        "Uyarı: Genel UDP/STUN trafiği kısıtlı görünüyor; sesli kanallar için ek kontrol gerekebilir."
    };

    if tcp_tls.any_dpi_block && tcp_tls.local_split_bypass_confirmed {
        let mode_label = tcp_tls
            .recommended_split_mode
            .map(ClientHelloSplitMode::label_tr)
            .unwrap_or("Yerel TLS parçalama");

        if dns.any_dns_blocked_or_poisoned {
            DiagnosticVerdict {
                code: OverallVerdictCode::DnsAndTlsDpiLocalBypassWorks,
                local_bypass_feasible: true,
                headline_tr: "Hem DNS hem TLS (SNI) engeli var — yerel yöntemle %100 açılabiliyor!"
                    .to_string(),
                details_tr: format!(
                    "ISS hem DNS yanıtlarını engelliyor/zehirliyor hem de TLS SNI üzerinden bağlantıyı kesiyor. Ancak '{mode_label}' yöntemiyle hiçbir VPN veya 3. parti sunucu kullanmadan gerçek Discord TLS el sıkışması başarıyla tamamlandı. {udp_note}"
                ),
                next_step_tr: "Önerilen Hibrit B mimarisi (Ephemeral Split-DNS + 198.18.0.0/15 utun + yerel TLS parçalama) bu ISS için tam uygundur.".to_string(),
            }
        } else {
            DiagnosticVerdict {
                code: OverallVerdictCode::TlsDpiLocalBypassWorks,
                local_bypass_feasible: true,
                headline_tr: "TLS (SNI) engeli var — yerel parçalama ile %100 açılabiliyor!"
                    .to_string(),
                details_tr: format!(
                    "DNS yanıtları temiz ancak ISS TLS SNI aşamasında bağlantıyı kesiyor. '{mode_label}' yöntemiyle doğrudan gerçek Discord sunucusuna şifreli bağlantı kuruldu. {udp_note}"
                ),
                next_step_tr: "Aşama 4 yönlendirme motoru yalnızca yerel TLS parçalama ile VPN'siz çalışabilir.".to_string(),
            }
        }
    } else if tcp_tls.any_dpi_block {
        DiagnosticVerdict {
            code: OverallVerdictCode::StrictDpiNeedsAdvancedDesync,
            local_bypass_feasible: false,
            headline_tr: "Sıkı TLS (DPI) engeli tespit edildi — basit parçalama yetmedi.".to_string(),
            details_tr: format!(
                "Saf TCP açılıyor ancak hem standart TLS hem de kullanıcı alanı TCP/TLS parçalama denemeleri ISS DPI tarafından durduruldu. {udp_note}"
            ),
            next_step_tr: "Bu ISS (ör. sıkı stateful DPI) için Aşama 4'te düşük TTL sahte paket / gelişmiş desync stratejisini değerlendirmeliyiz.".to_string(),
        }
    } else if dns.any_dns_blocked_or_poisoned {
        DiagnosticVerdict {
            code: OverallVerdictCode::DnsBlockOnly,
            local_bypass_feasible: true,
            headline_tr: "Yalnızca DNS engeli tespit edildi — yerel şifreli Split-DNS yeterli!"
                .to_string(),
            details_tr: format!(
                "Sistem DNS engelli/zehirli olsa da gerçek Discord IP'lerine doğrudan standart TLS 1.3 bağlantısı sorunsuz kurulabiliyor. {udp_note}"
            ),
            next_step_tr: "Yalnızca Discord alan adları için Ephemeral Split-DNS ile sıfır hız kaybıyla tam erişim sağlanabilir.".to_string(),
        }
    } else {
        DiagnosticVerdict {
            code: OverallVerdictCode::NoBlockDetected,
            local_bypass_feasible: true,
            headline_tr: "Mevcut ağda Discord için herhangi bir engel tespit edilmedi.".to_string(),
            details_tr: format!(
                "DNS, TLS 1.3 el sıkışması ve ses sinyalleşme testlerinin tamamı doğrudan başarılı oldu. {udp_note}"
            ),
            next_step_tr: "Ağınız şu an engelsiz (veya başka bir DNS/tünel aktif). Engelli bir Türkiye ISS hattında testi tekrarlayarak karşılaştırabilirsiniz.".to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_baseline(online: bool) -> BaselineReport {
        BaselineReport {
            internet_reachable: online,
            control_dns_ok: online,
            control_dns_rtt_ms: Some(12),
            control_tls_ok: online,
            control_tls_rtt_ms: Some(25),
            summary_tr: String::new(),
        }
    }

    fn mk_dns(blocked: bool) -> DnsLayerReport {
        DnsLayerReport {
            doh_provider_used: Some("Cloudflare DoH".to_string()),
            any_dns_blocked_or_poisoned: blocked,
            transparent_udp53_hijack_detected: blocked,
            probes: vec![],
            summary_tr: String::new(),
        }
    }

    fn mk_tls(hard_ip: bool, dpi: bool, split_ok: bool) -> TcpTlsLayerReport {
        TcpTlsLayerReport {
            any_hard_ip_block: hard_ip,
            any_dpi_block: dpi,
            local_split_bypass_confirmed: split_ok,
            recommended_split_mode: split_ok.then_some(ClientHelloSplitMode::TlsRecordFragmentSni),
            probes: vec![],
            summary_tr: String::new(),
        }
    }

    fn mk_udp(stun_ok: bool) -> UdpVoiceLayerReport {
        UdpVoiceLayerReport {
            general_udp_stun_ok: stun_ok,
            stun_probes: vec![],
            voice_signaling_probes: vec![],
            voice_ip_discovery: None,
            summary_tr: String::new(),
        }
    }

    #[test]
    fn verdict_matrix_classifies_all_isp_scenarios_accurately() {
        let offline = compute_verdict(
            &mk_baseline(false),
            &mk_dns(true),
            &mk_tls(true, false, false),
            &mk_udp(false),
        );
        assert_eq!(offline.code, OverallVerdictCode::InternetOffline);

        let hard_ip = compute_verdict(
            &mk_baseline(true),
            &mk_dns(true),
            &mk_tls(true, false, false),
            &mk_udp(true),
        );
        assert_eq!(hard_ip.code, OverallVerdictCode::HardIpBlockDetected);
        assert!(!hard_ip.local_bypass_feasible);

        let dns_and_dpi_ok = compute_verdict(
            &mk_baseline(true),
            &mk_dns(true),
            &mk_tls(false, true, true),
            &mk_udp(true),
        );
        assert_eq!(
            dns_and_dpi_ok.code,
            OverallVerdictCode::DnsAndTlsDpiLocalBypassWorks
        );
        assert!(dns_and_dpi_ok.local_bypass_feasible);

        let strict_dpi = compute_verdict(
            &mk_baseline(true),
            &mk_dns(true),
            &mk_tls(false, true, false),
            &mk_udp(true),
        );
        assert_eq!(
            strict_dpi.code,
            OverallVerdictCode::StrictDpiNeedsAdvancedDesync
        );
        assert!(!strict_dpi.local_bypass_feasible);

        let dns_only = compute_verdict(
            &mk_baseline(true),
            &mk_dns(true),
            &mk_tls(false, false, false),
            &mk_udp(true),
        );
        assert_eq!(dns_only.code, OverallVerdictCode::DnsBlockOnly);
        assert!(dns_only.local_bypass_feasible);

        let clean = compute_verdict(
            &mk_baseline(true),
            &mk_dns(false),
            &mk_tls(false, false, false),
            &mk_udp(true),
        );
        assert_eq!(clean.code, OverallVerdictCode::NoBlockDetected);
    }
}

#![forbid(unsafe_code)]

use clap::Parser;
use green_switch_core::diagnostics::{
    DiagnosticOptions, DiagnosticReport, DnsClassification, TcpConnectOutcome,
    TcpTlsClassification, TlsProbeOutcome, run_diagnostics,
};
use std::net::SocketAddr;
use std::process::ExitCode;

/// Yeşil Anahtar — Salt Okunur Ağ Teşhis Aracı (Aşama 2)
///
/// Sisteme tek bir ayar bile yazmaz, yönetici (sudo) yetkisi istemez ve diske log bırakmaz.
#[derive(Debug, Parser)]
#[command(name = "green-switch-diag", version, about)]
struct Cli {
    /// Test edilecek gömülü kapı profili (varsayılan: discord)
    #[arg(long, default_value = "discord")]
    door: String,

    /// Her ağ adımı için zaman aşımı (milisaniye)
    #[arg(long, default_value_t = 4000)]
    timeout_ms: u64,

    /// İsteğe bağlı: Canlı bir Discord ses sunucusu UDP adresi (ör. 66.22.244.12:50012)
    #[arg(long)]
    voice_udp: Option<SocketAddr>,

    /// İsteğe bağlı: Canlı bir Discord ses sunucusu alan adı (ör. rotterdam10000.discord.media)
    #[arg(long)]
    voice_host: Option<String>,

    /// Sonucu ham JSON olarak yazdırır (UI / otomasyon doğrulaması için)
    #[arg(long)]
    json: bool,

    /// Bellek içi olay izini (in-memory ring log) ekrana döker (diske yazılmaz)
    #[arg(long)]
    trace: bool,

    /// STUN yanıtındaki genel IP adresini maskelemeden gösterir
    #[arg(long)]
    show_public_ip: bool,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();

    let options = DiagnosticOptions {
        door_id: cli.door,
        timeout_ms: cli.timeout_ms,
        voice_udp_target: cli.voice_udp,
        voice_host_override: cli.voice_host,
        redact_public_ip: !cli.show_public_ip,
    };

    match run_diagnostics(options).await {
        Ok(report) => {
            if cli.json {
                match serde_json::to_string_pretty(&report) {
                    Ok(json) => println!("{json}"),
                    Err(err) => {
                        eprintln!("JSON serileştirme hatası: {err}");
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                print_human_report(&report, cli.trace);
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("Hata: {}", err.user_message_tr());
            eprintln!("Teknik ayrıntı: {err}");
            ExitCode::FAILURE
        }
    }
}

fn print_human_report(report: &DiagnosticReport, show_trace: bool) {
    println!("================================================================");
    println!("  YEŞİL ANAHTAR — SALT OKUNUR TEŞHİS RAPORU (Aşama 2)");
    println!("================================================================");
    println!(
        "Kapı Profili       : {} ({})",
        report.door_title_tr, report.door_id
    );
    println!(
        "Güvenlik Garantisi : Salt okunur={} | Disk yazımı={} bayt | Root CA=YOK",
        if report.read_only_guarantee {
            "EVET"
        } else {
            "HAYIR"
        },
        report.disk_writes_performed
    );
    println!("Toplam Süre        : {} ms", report.duration_ms);
    println!();

    println!("[0] KONTROL GRUBU (Genel İnternet)");
    println!("  Durum: {}", report.baseline.summary_tr);
    println!();

    println!("[1] DNS İZOLASYONU (Sistem DNS vs Düz UDP/53 vs Şifreli DoH)");
    println!(
        "  Referans DoH : {}",
        report
            .dns
            .doh_provider_used
            .as_deref()
            .unwrap_or("Ulaşılamadı")
    );
    for p in &report.dns.probes {
        let cls = match p.classification {
            DnsClassification::Clean => "TEMİZ",
            DnsClassification::BlockedOrTimeout => "ENGELLİ/ZAMAN AŞIMI",
            DnsClassification::PoisonedSinkhole => "ZEHİRLİ (SINKHOLE)",
            DnsClassification::PoisonedRedirect => "ZEHİRLİ (YÖNLENDİRME)",
            DnsClassification::DohUnavailable => "DoH YOK",
        };
        let hijack = if p.transparent_udp53_hijack {
            "EVET"
        } else {
            "Hayır"
        };
        println!(
            "  - {:<22} | {:<20} | Sistem={:?} | UDP53={:?} | DoH={:?} | UDP53 Müdahale={}",
            p.domain,
            cls,
            p.system_dns.ipv4_addresses,
            p.plain_udp53.ipv4_addresses,
            p.encrypted_doh.ipv4_addresses,
            hijack
        );
    }
    println!("  Özet: {}", report.dns.summary_tr);
    println!();

    println!("[2] TCP & TLS/SNI (DPI) İZOLASYONU (DoH Gerçek IP'leri Üzerinden)");
    for p in &report.tcp_tls.probes {
        let ip_disp = p
            .target_ip
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| "-".to_string());
        let tcp_disp = match &p.tcp_connect {
            Some(TcpConnectOutcome::Connected { rtt_ms }) => format!("AÇIK ({rtt_ms} ms)"),
            Some(TcpConnectOutcome::TimedOut) => "ZAMAN AŞIMI".to_string(),
            Some(TcpConnectOutcome::Refused) => "REDDEDİLDİ".to_string(),
            Some(TcpConnectOutcome::Reset) => "RST".to_string(),
            Some(TcpConnectOutcome::Error { detail }) => format!("HATA ({detail})"),
            None => "-".to_string(),
        };
        let tls_disp = format_tls_outcome(p.standard_tls.as_ref());
        let cls = match p.classification {
            TcpTlsClassification::Clean => "TEMİZ",
            TcpTlsClassification::DpiBlockedLocalSplitWorks => "DPI VAR -> YEREL PARÇALAMA ÇALIŞTI",
            TcpTlsClassification::DpiBlockedStrict => "SIKI DPI (BASİT PARÇALAMA YETMEDİ)",
            TcpTlsClassification::HardIpOrPortBlocked => "IP/PORT ENGELİ",
            TcpTlsClassification::NoResolvedIp => "IP ÇÖZÜLEMEDİ",
        };
        println!(
            "  - {:<22} ({:<15}) | TCP: {:<15} | Standart TLS: {:<22} | {}",
            p.host, ip_disp, tcp_disp, tls_disp, cls
        );
        for split in &p.local_split_probes {
            println!(
                "      ↳ Lokal Prob [{}]: {}",
                split.mode.label_tr(),
                format_tls_outcome(Some(&split.outcome))
            );
        }
    }
    println!("  Özet: {}", report.tcp_tls.summary_tr);
    println!();

    println!("[3] UDP / STUN & SES SİNYALLEŞME İZOLASYONU");
    for s in &report.udp_voice.stun_probes {
        let status = if s.reachable {
            format!(
                "AÇIK ({} ms, NAT: {})",
                s.rtt_ms.unwrap_or(0),
                s.mapped_endpoint_display.as_deref().unwrap_or("-")
            )
        } else {
            format!("ULAŞILAMADI ({})", s.error.as_deref().unwrap_or("hata"))
        };
        println!("  - STUN {}:{} -> {}", s.server_host, s.server_port, status);
    }
    for sig in &report.udp_voice.voice_signaling_probes {
        let split_label = if matches!(sig.classification, TcpTlsClassification::Clean) {
            "Gerekmedi (Standart TLS temiz)"
        } else {
            sig.working_split_mode
                .map(|m| m.label_tr())
                .unwrap_or("Başarısız")
        };
        println!(
            "  - Ses Sinyalleşme {}:{} -> Standart TLS: {}, Lokal Split: {}",
            sig.host,
            sig.port,
            format_tls_outcome(sig.standard_tls.as_ref()),
            split_label
        );
    }
    if let Some(disc) = &report.udp_voice.voice_ip_discovery {
        println!(
            "  - Discord UDP IP Discovery ({}) -> {}",
            disc.target,
            if disc.reachable {
                format!(
                    "AÇIK ({} ms, {})",
                    disc.rtt_ms.unwrap_or(0),
                    disc.mapped_endpoint_display.as_deref().unwrap_or("-")
                )
            } else {
                format!("ULAŞILAMADI ({})", disc.error.as_deref().unwrap_or("hata"))
            }
        );
    }
    println!("  Özet: {}", report.udp_voice.summary_tr);
    println!();

    println!("================================================================");
    println!("  KARAR: {}", report.verdict.headline_tr);
    println!("================================================================");
    println!("Ayrıntı    : {}", report.verdict.details_tr);
    println!("Sonraki Adım: {}", report.verdict.next_step_tr);

    if show_trace {
        println!();
        println!(
            "--- BELLEK İÇİ OLAY İZİ (Diske Yazılmadı, {} kayıt) ---",
            report.events.len()
        );
        for ev in &report.events {
            println!(
                "  +{:>5} ms [{:?}/{:?}] {}",
                ev.elapsed_ms, ev.layer, ev.level, ev.message
            );
        }
    }
}

fn format_tls_outcome(outcome: Option<&TlsProbeOutcome>) -> String {
    match outcome {
        Some(TlsProbeOutcome::Success {
            tls_version,
            rtt_ms,
            ..
        }) => format!("BAŞARILI ({tls_version}, {rtt_ms} ms)"),
        Some(TlsProbeOutcome::TcpReset { rtt_ms }) => format!("TCP RST ({rtt_ms} ms - DPI)"),
        Some(TlsProbeOutcome::TimedOut) => "ZAMAN AŞIMI (Sessiz DPI)".to_string(),
        Some(TlsProbeOutcome::UnexpectedEof { rtt_ms }) => format!("ANİ KAPATMA ({rtt_ms} ms)"),
        Some(TlsProbeOutcome::CertificateMismatch { .. }) => {
            "SERTİFİKA UYUMSUZ (Engel/MITM)".to_string()
        }
        Some(TlsProbeOutcome::OtherError { detail }) => format!("HATA ({detail})"),
        None => "-".to_string(),
    }
}

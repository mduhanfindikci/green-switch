#![forbid(unsafe_code)]

use clap::Parser;
use green_switch_core::diagnostics::types::ClientHelloSplitMode;
use green_switch_core::find_door;
use green_switch_engine::{EngineConfig, RunningEngine};
use std::process::ExitCode;
use std::time::Duration;

/// Yeşil Anahtar — Aşama 4 Çekirdek Yönlendirme Motoru (MVP Kapısı: Discord)
///
/// Yalnızca seçili kapının (Discord) trafiğini yerel olarak açar; sıfır Root CA, sıfır MITM,
/// sıfır üçüncü parti sunucu. Diğer tüm siteler/oyunlar doğrudan Wi-Fi/Ethernet üzerinden akar.
#[derive(Debug, Parser)]
#[command(name = "green-switch-engine", version, about)]
struct Cli {
    /// Açılacak gömülü kapı profili (varsayılan: discord)
    #[arg(long, default_value = "discord")]
    door: String,

    /// TLS parçalama yöntemi: tiny-record (varsayılan, en hızlı/güvenilir), sni-record, tcp-split
    #[arg(long, default_value = "tiny-record")]
    split_mode: String,

    /// Otomatik kapanma süresi (saniye, 0 = Ctrl+C / SIGTERM beklenir)
    #[arg(long, default_value_t = 0)]
    duration_secs: u64,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();

    let Some(door) = find_door(&cli.door) else {
        eprintln!("Hata: '{}' kapı profili bulunamadı.", cli.door);
        return ExitCode::FAILURE;
    };

    let split_mode = match cli.split_mode.as_str() {
        "tiny-record" => ClientHelloSplitMode::TlsRecordFragmentTinyFirst,
        "sni-record" => ClientHelloSplitMode::TlsRecordFragmentSni,
        "tcp-split" => ClientHelloSplitMode::TcpSegmentSplitSni,
        other => {
            eprintln!("Geçersiz --split-mode '{other}'. Geçerliler: tiny-record, sni-record, tcp-split");
            return ExitCode::FAILURE;
        }
    };

    let mut config = EngineConfig::for_door(door);
    config.split_mode = split_mode;

    let engine = match RunningEngine::start(config).await {
        Ok(e) => e,
        Err(err) => {
            eprintln!("Hata: {}", err.user_message_tr());
            eprintln!("Teknik ayrıntı: {err}");
            return ExitCode::FAILURE;
        }
    };

    tokio::time::sleep(Duration::from_millis(250)).await;

    println!("================================================================");
    println!("  YEŞİL ANAHTAR — ÇEKİRDEK YÖNLENDİRME MOTORU AKTİF (Aşama 4)");
    println!("================================================================");
    if let Ok(status) = engine.inspect_lease_status() {
        println!("Kapı Profili            : {}", cli.door);
        println!("utun Arayüzü            : {} ({})", status.utun_interface, status.utun_local_ipv4);
        println!("Katı Split-Routing Ağı  : {}", status.split_cidr);
        println!("Normal Trafik (1.1.1.1) : {:?} (DOKUNULMADI)", status.normal_traffic_interface);
        println!(
            "Sistem Genel DNS        : {}",
            if status.primary_dns_untouched {
                "DEĞİŞTİRİLMEDİ"
            } else {
                "DEĞİŞTİ"
            }
        );
        println!(
            "scutil --dns Görünürlük : {}",
            if status.scutil_sees_scoped_domains {
                "EVET (Scoped Split-DNS aktif)"
            } else {
                "HAYIR"
            }
        );
        println!("TLS DPI Yöntemi         : {}", split_mode.label_tr());
        println!("Root CA / MITM          : YOK (0 adet — şifreli içerik okunamaz)");
    }
    println!();
    println!("Yalnızca Discord açık. Banka, e-Devlet, oyun ve diğer tüm bağlantılarınız normal.");
    println!("Durdurup ağı ilk haline döndürmek için Ctrl+C'ye basın...");
    println!();

    let mut stats_tick = tokio::time::interval(Duration::from_secs(5));
    stats_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let _ = stats_tick.tick().await;

    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();

    let stop_after = async {
        if cli.duration_secs == 0 {
            std::future::pending::<()>().await;
        } else {
            tokio::time::sleep(Duration::from_secs(cli.duration_secs)).await;
        }
    };
    tokio::pin!(stop_after);

    loop {
        tokio::select! {
            _ = &mut stop_after => {
                println!("\nTest süresi doldu; motor kapatılıyor...");
                break;
            }
            _ = tokio::signal::ctrl_c() => {
                println!("\nCtrl+C alındı; motor durduruluyor ve ağ ilk haline döndürülüyor...");
                break;
            }
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                println!("\nSIGTERM alındı; motor durduruluyor ve ağ ilk haline döndürülüyor...");
                break;
            }
            _ = stats_tick.tick() => {
                let s = engine.stats_snapshot();
                println!(
                    "[Durum] DNS={} (reddedilen={}) | FakeIP={} | TCP açılan={} (aktif={}) | UDP={} | ↑ {} KB / ↓ {} KB",
                    s.dns_queries_handled,
                    s.dns_queries_refused,
                    s.fake_ip_mappings_count,
                    s.tcp_connections_opened,
                    s.tcp_connections_active,
                    s.udp_datagrams_relayed,
                    s.bytes_uplink / 1024,
                    s.bytes_downlink / 1024,
                );
            }
        }
    }

    let final_stats = engine.stats_snapshot();
    match engine.stop().await {
        Ok(report) => {
            println!(
                "Oturum Özeti            : DNS={} | TCP={} | UDP={} | ↑ {} KB / ↓ {} KB",
                final_stats.dns_queries_handled,
                final_stats.tcp_connections_opened,
                final_stats.udp_datagrams_relayed,
                final_stats.bytes_uplink / 1024,
                final_stats.bytes_downlink / 1024,
            );
            println!("Geri Yükleme Sonucu     : {}", report.summary_tr);
            println!(
                "Başlangıçla Birebir Aynı: {}",
                if report.baseline_verified_after_restore {
                    "EVET (0 kalıntı)"
                } else {
                    "FARKLILIK VAR"
                }
            );
            if report.baseline_verified_after_restore {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(err) => {
            eprintln!("Kapanış hatası: {}", err.user_message_tr());
            eprintln!("Teknik ayrıntı: {err}");
            ExitCode::FAILURE
        }
    }
}

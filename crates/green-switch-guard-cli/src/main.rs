#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
use green_switch_core::find_door;
use green_switch_netguard::{
    AtomicSnapshotStore, EphemeralNetworkLease, LeaseConfig, UninstallEngine, UninstallOptions,
    capture_network_baseline, compute_system_diff,
};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

/// Yeşil Anahtar — Aşama 3 Ağ Koruma, Geri Yükleme ve Kalıntısız Kaldırma Test Aracı
#[derive(Debug, Parser)]
#[command(name = "green-switch-guard", version, about)]
struct Cli {
    /// Özel yedek dosya yolu (belirtilmezse standart tr.yesilanahtar yolu kullanılır)
    #[arg(long, global = true)]
    backup_path: Option<PathBuf>,

    /// Çıktıyı ham JSON olarak yazdırır
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Mevcut ağ durumunun salt okunur temel anlık görüntüsünü alır (isteğe bağlı atomik kaydeder)
    Snapshot {
        /// Anlık görüntüyü SHA-256 doğrulamalı atomik yedek dosyasına kaydeder
        #[arg(long)]
        save: bool,
    },

    /// "Neler Değişti?" şeffaflık raporunu başlangıç yedeğiyle karşılaştırarak gösterir
    Diff,

    /// Canlı ephemeral utun + bellek içi Split-DNS + uyku/uyanma izleyicisi testi başlatır (sudo gerektirir)
    LeaseTest {
        /// Test edilecek kapı profili (varsayılan: discord)
        #[arg(long, default_value = "discord")]
        door: String,

        /// Otomatik kapanmadan önce kaç saniye açık kalacağı (0 = Ctrl+C / SIGKILL beklenir)
        #[arg(long, default_value_t = 15)]
        duration_secs: u64,
    },

    /// Çökme, yeniden başlatma veya "Ağı İlk Haline Döndür" senaryosunda ağı doğrulanmış biçimde geri yükler
    Restore,

    /// Kalıntısız kaldırma planını gösterir (hiçbir şey silmez)
    UninstallPlan {
        /// /Applications/YesilAnahtar.app paketini de plana dahil eder
        #[arg(long)]
        include_app: bool,
    },

    /// Kalıntısız tek tıkla kaldırma motorunu çalıştırır (varsayılan dry-run; gerçek silme için --confirm)
    Uninstall {
        /// Gerçek silme işlemini onaylar (verilmezse yalnızca önizleme yapar)
        #[arg(long)]
        confirm: bool,

        /// /Applications/YesilAnahtar.app paketini de siler
        #[arg(long)]
        include_app: bool,
    },

    /// Sistemde Yeşil Anahtar'a ait 0 kalıntı olduğunu kanıtlar (ZeroResidueProof)
    VerifyZeroResidue {
        #[arg(long)]
        include_app: bool,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let backup_path = cli
        .backup_path
        .unwrap_or_else(AtomicSnapshotStore::default_path);

    match cli.command {
        Commands::Snapshot { save } => cmd_snapshot(&backup_path, save, cli.json),
        Commands::Diff => cmd_diff(&backup_path, cli.json),
        Commands::LeaseTest {
            door,
            duration_secs,
        } => cmd_lease_test(&backup_path, &door, duration_secs, cli.json).await,
        Commands::Restore => cmd_restore(&backup_path, cli.json),
        Commands::UninstallPlan { include_app } => cmd_uninstall_plan(include_app, cli.json),
        Commands::Uninstall {
            confirm,
            include_app,
        } => cmd_uninstall(confirm, include_app, cli.json),
        Commands::VerifyZeroResidue { include_app } => {
            cmd_verify_zero_residue(include_app, cli.json)
        }
    }
}

fn cmd_snapshot(backup_path: &std::path::Path, save: bool, as_json: bool) -> ExitCode {
    let snap = match capture_network_baseline() {
        Ok(s) => s,
        Err(err) => {
            eprintln!("Hata: {}", err.user_message_tr());
            eprintln!("Teknik ayrıntı: {err}");
            return ExitCode::FAILURE;
        }
    };

    if save {
        let store = AtomicSnapshotStore::new(backup_path.to_path_buf());
        match store.write_atomic(&snap) {
            Ok(env) => {
                if !as_json {
                    println!("Atomik yedek kaydedildi : {}", store.path().display());
                    println!("SHA-256 Bütünlük Özeti  : {}", env.payload_sha256_hex);
                }
            }
            Err(err) => {
                eprintln!("Hata: {}", err.user_message_tr());
                eprintln!("Teknik ayrıntı: {err}");
                return ExitCode::FAILURE;
            }
        }
    }

    if as_json {
        print_json(&snap)
    } else {
        println!("================================================================");
        println!("  YEŞİL ANAHTAR — AĞ TEMEL ANLIK GÖRÜNTÜSÜ (Aşama 3)");
        println!("================================================================");
        println!(
            "Birincil Arayüz         : {}",
            snap.primary_interface.as_deref().unwrap_or("-")
        );
        println!(
            "Varsayılan Ağ Geçidi    : {}",
            snap.default_gateway.as_deref().unwrap_or("-")
        );
        println!("Sistem Genel DNS        : {:?}", snap.global_dns_servers);
        println!("scutil --dns SHA-256    : {}", snap.scutil_dns_sha256);
        println!(
            "198.18.0.1 Rota Arayüzü : {}",
            snap.split_cidr_route_interface.as_deref().unwrap_or("-")
        );
        println!(
            "Mevcut utun Arayüzleri  : {:?}",
            snap.existing_utun_interfaces
        );
        println!(
            "Yeşil Anahtar SC-DNS    : {}",
            if snap.green_switch_sc_dns_present {
                "AKTİF"
            } else {
                "YOK"
            }
        );
        println!(
            "Root CA Eklendi mi?     : {}",
            if snap.root_ca_installed_by_app {
                "EVET"
            } else {
                "HAYIR (0 adet)"
            }
        );
        ExitCode::SUCCESS
    }
}

fn cmd_diff(backup_path: &std::path::Path, as_json: bool) -> ExitCode {
    let store = AtomicSnapshotStore::new(backup_path.to_path_buf());
    let current = match capture_network_baseline() {
        Ok(c) => c,
        Err(err) => {
            eprintln!("Hata: {}", err.user_message_tr());
            return ExitCode::FAILURE;
        }
    };

    let baseline = match store.read_verified() {
        Ok(Some(b)) => b,
        Ok(None) => {
            // Standart kullanıcı olarak çalışırken root yardımcının aldığı yedeği de salt okunur kontrol et
            let sys_store = AtomicSnapshotStore::new(AtomicSnapshotStore::system_backup_path());
            match sys_store.read_verified() {
                Ok(Some(b)) => b,
                _ => current.clone(),
            }
        }
        Err(err) => {
            eprintln!("Hata: {}", err.user_message_tr());
            eprintln!("Teknik ayrıntı: {err}");
            return ExitCode::FAILURE;
        }
    };

    let diff = compute_system_diff(&baseline, &current);
    if as_json {
        print_json(&diff)
    } else {
        println!("================================================================");
        println!("  NELER DEĞİŞTİ? — CANLI ŞEFFAFLIK RAPORU");
        println!("================================================================");
        println!(
            "Başlangıçla Birebir Eşleşme: {}",
            if diff.matches_baseline {
                "EVET (Ağ orijinal halinde)"
            } else {
                "HAYIR (Aktif geçici ayar var)"
            }
        );
        println!("Özet: {}", diff.summary_tr);
        println!();
        if diff.active_changes_tr.is_empty() {
            println!("Aktif Değişiklikler: YOK (0)");
        } else {
            println!("Aktif Geçici Değişiklikler:");
            for item in &diff.active_changes_tr {
                println!("  • {item}");
            }
        }
        println!();
        println!("Dokunulmayan Sistem Garantileri:");
        for item in &diff.untouched_guarantees_tr {
            println!("  ✓ {item}");
        }
        ExitCode::SUCCESS
    }
}

async fn cmd_lease_test(
    backup_path: &std::path::Path,
    door_id: &str,
    duration_secs: u64,
    as_json: bool,
) -> ExitCode {
    let Some(door) = find_door(door_id) else {
        eprintln!("Hata: '{door_id}' kapı profili bulunamadı.");
        return ExitCode::FAILURE;
    };

    let config = LeaseConfig {
        door,
        backup_path: backup_path.to_path_buf(),
    };

    let lease = match EphemeralNetworkLease::acquire(config) {
        Ok(l) => l,
        Err(err) => {
            eprintln!("Hata: {}", err.user_message_tr());
            eprintln!("Teknik ayrıntı: {err}");
            return ExitCode::FAILURE;
        }
    };

    // macOS'un `configd` güncellemelerini `scutil --dns`'e yansıtması için kısa bekleme
    tokio::time::sleep(Duration::from_millis(250)).await;

    let status = match lease.inspect_status() {
        Ok(s) => s,
        Err(err) => {
            eprintln!("Durum okunamadı: {err}");
            return ExitCode::FAILURE;
        }
    };

    if as_json {
        let _ = print_json(&status);
    } else {
        println!("================================================================");
        println!("  EPHEMERAL KİRALAMA AKTİF (PID: {})", std::process::id());
        println!("================================================================");
        println!(
            "utun Arayüzü            : {} ({})",
            status.utun_interface, status.utun_local_ipv4
        );
        println!("Split-Routing Alt Ağı   : {}", status.split_cidr);
        println!(
            "198.18.0.1 Rotası       : {:?}",
            status.split_traffic_interface
        );
        println!(
            "Normal Trafik (1.1.1.1) : {:?} (DOKUNULMADI)",
            status.normal_traffic_interface
        );
        println!(
            "Genel Sistem DNS        : {}",
            if status.primary_dns_untouched {
                "DEĞİŞTİRİLMEDİ"
            } else {
                "DEĞİŞTİ"
            }
        );
        println!("SCDynamicStore Anahtarı : {}", status.sc_dns_key);
        println!(
            "scutil --dns Görünürlük : {}",
            if status.scutil_sees_scoped_domains {
                "EVET (Scoped Split-DNS aktif)"
            } else {
                "HAYIR (macOS configd incelenmeli)"
            }
        );
        println!("Atomik Yedek            : {}", status.backup_path.display());
        println!();
        if duration_secs == 0 {
            println!(
                "Çökme testi için başka bir terminalden `sudo kill -9 {}` gönderebilir,",
                std::process::id()
            );
            println!(
                "Mac'i uyutup uyandırabilir veya temiz çıkış için Ctrl+C'ye basabilirsiniz..."
            );
        } else {
            println!(
                "{duration_secs} saniye boyunca uyku/uyanma + ağ olayları dinleniyor (Ctrl+C ile erken çıkılabilir)..."
            );
        }
    }

    #[cfg(target_os = "macos")]
    let (mut watcher, mut power_rx) =
        green_switch_netguard::darwin_power::PowerNetworkWatcher::start();

    let sleep_fut = async {
        if duration_secs == 0 {
            std::future::pending::<()>().await;
        } else {
            tokio::time::sleep(Duration::from_secs(duration_secs)).await;
        }
    };
    tokio::pin!(sleep_fut);

    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();

    loop {
        tokio::select! {
            _ = &mut sleep_fut => {
                if !as_json {
                    println!("Süre doldu; kiralama temiz biçimde kapatılıyor...");
                }
                break;
            }
            _ = tokio::signal::ctrl_c() => {
                if !as_json {
                    println!("\nSIGINT (Ctrl+C) alındı; kiralama temiz biçimde kapatılıyor...");
                }
                break;
            }
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                if !as_json {
                    println!("\nSIGTERM alındı; kiralama temiz biçimde kapatılıyor...");
                }
                break;
            }
            Some(ev) = power_rx.recv() => {
                if !as_json {
                    println!("[Güç/Ağ Olayı] {ev:?}");
                }
                if matches!(
                    ev,
                    green_switch_netguard::darwin_power::PowerNetworkEvent::SystemDidWake
                        | green_switch_netguard::darwin_power::PowerNetworkEvent::PrimaryNetworkChanged { .. }
                ) {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    match lease.heal_after_wake_or_network_change() {
                        Ok((route_healed, dns_healed)) => {
                            if !as_json {
                                println!(
                                    "[Öz-Onarım] Uyanma/ağ değişimi sonrası kontrol tamamlandı (rota yenilendi={route_healed}, DNS yenilendi={dns_healed})."
                                );
                            }
                        }
                        Err(err) => {
                            eprintln!("[Öz-Onarım Uyarısı] {err}");
                        }
                    }
                }
            }
        }
    }

    #[cfg(target_os = "macos")]
    watcher.stop();

    match lease.release_and_verify() {
        Ok(report) => {
            if as_json {
                print_json(&report)
            } else {
                println!("Kapanış Doğrulaması     : {}", report.summary_tr);
                println!(
                    "Başlangıçla Birebir Aynı: {}",
                    if report.baseline_verified_after_restore {
                        "EVET"
                    } else {
                        "HAYIR"
                    }
                );
                if report.baseline_verified_after_restore {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::FAILURE
                }
            }
        }
        Err(err) => {
            eprintln!("Kapanış doğrulama hatası: {err}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_restore(backup_path: &std::path::Path, as_json: bool) -> ExitCode {
    match green_switch_netguard::lease::restore_network_to_baseline(backup_path) {
        Ok(report) => {
            if as_json {
                print_json(&report)
            } else {
                println!("================================================================");
                println!("  AĞI İLK HALİNE DÖNDÜRME RAPORU");
                println!("================================================================");
                println!("Özet                       : {}", report.summary_tr);
                println!(
                    "SC-DNS Anahtarı Temizlendi : {}",
                    report.removed_sc_dns_keys
                );
                println!(
                    "Split Rota Temizlendi      : {}",
                    report.removed_split_route
                );
                println!(
                    "Yönetilen /etc/resolver    : {:?}",
                    report.removed_managed_resolver_files
                );
                println!(
                    "Yedek Dosyası Temizlendi   : {}",
                    report.removed_backup_file
                );
                println!(
                    "Başlangıç Doğrulaması      : {}",
                    if report.baseline_verified_after_restore {
                        "BAŞARILI (0 kalıntı)"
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
        }
        Err(err) => {
            eprintln!("Hata: {}", err.user_message_tr());
            eprintln!("Teknik ayrıntı: {err}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_uninstall_plan(include_app: bool, as_json: bool) -> ExitCode {
    let opts = UninstallOptions {
        dry_run: true,
        include_app_bundle: include_app,
        ..UninstallOptions::default()
    };
    let plan = UninstallEngine::inspect(&opts);
    if as_json {
        return print_json(&plan);
    }

    println!("================================================================");
    println!("  KALINTISIZ KALDIRMA PLANI (Önizleme — Hiçbir Şey Silinmedi)");
    println!("================================================================");
    println!("Mevcut Kalıntı Sayısı  : {}", plan.existing_count);
    println!("System Extension İzi   : YOK (kullanılmıyor)");
    println!("Kök Sertifika (Root CA): YOK (0 adet)");
    println!();
    for item in &plan.artifacts {
        let state = if item.exists { "MEVCUT" } else { "yok   " };
        let perm = if item.requires_root { "root" } else { "user" };
        println!("  [{state}] ({perm}) {}", item.path.display());
    }
    ExitCode::SUCCESS
}

fn cmd_uninstall(confirm: bool, include_app: bool, as_json: bool) -> ExitCode {
    let opts = UninstallOptions {
        dry_run: !confirm,
        include_app_bundle: include_app,
        ..UninstallOptions::default()
    };
    match UninstallEngine::execute(&opts) {
        Ok(report) => {
            if as_json {
                return print_json(&report);
            }
            println!("================================================================");
            if report.dry_run {
                println!("  KALDIRMA ÖNİZLEMESİ (--confirm verilmedi, hiçbir dosya silinmedi)");
            } else {
                println!("  KALINTISIZ KALDIRMA TAMAMLANDI");
            }
            println!("================================================================");
            println!(
                "Silinen Yollar             : {}",
                report.removed_paths.len()
            );
            for p in &report.removed_paths {
                println!("  - {}", p.display());
            }
            if !report.skipped_permission_denied.is_empty() {
                println!("Yetki Gerektiren Yollar (sudo ile tekrarlayın):");
                for p in &report.skipped_permission_denied {
                    println!("  ! {}", p.display());
                }
            }
            println!("Sıfır Kalıntı Doğrulaması  : {}", report.proof.summary_tr);
            if report.dry_run || report.proof.clean {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(err) => {
            eprintln!("Hata: {}", err.user_message_tr());
            eprintln!("Teknik ayrıntı: {err}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_verify_zero_residue(include_app: bool, as_json: bool) -> ExitCode {
    let opts = UninstallOptions {
        dry_run: true,
        include_app_bundle: include_app,
        ..UninstallOptions::default()
    };
    let proof = UninstallEngine::verify_zero_residue(&opts);
    if as_json {
        return print_json(&proof);
    }
    println!("================================================================");
    println!("  SIFIR KALINTI KANITI (ZeroResidueProof)");
    println!("================================================================");
    println!(
        "Durum      : {}",
        if proof.clean {
            "TEMİZ (0 kalıntı)"
        } else {
            "KALINTI VAR"
        }
    );
    println!("Özet       : {}", proof.summary_tr);
    if !proof.residual_files.is_empty() {
        println!("Kalan Dosyalar:");
        for f in &proof.residual_files {
            println!("  ! {}", f.display());
        }
    }
    if proof.clean {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn print_json<T: serde::Serialize>(val: &T) -> ExitCode {
    match serde_json::to_string_pretty(val) {
        Ok(s) => {
            println!("{s}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("JSON hatası: {err}");
            ExitCode::FAILURE
        }
    }
}

use crate::dns_server::{LocalSplitDnsContext, run_local_split_dns_server};
use crate::error::EngineError;
use crate::fake_ip::FakeIpTable;
use crate::tunnel::{TunnelCounters, run_utun_tunnel};
use green_switch_core::diagnostics::dns::build_native_tls_config;
use green_switch_core::diagnostics::types::ClientHelloSplitMode;
use green_switch_core::profile::DoorProfile;
use green_switch_netguard::{
    AtomicSnapshotStore, EphemeralNetworkLease, LeaseConfig, LeaseStatus, RestoreReport,
};
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::sync::watch;

/// Yönlendirme motoru başlangıç yapılandırması.
#[derive(Debug, Clone)]
pub struct EngineConfig {
    pub door: DoorProfile,
    pub split_mode: ClientHelloSplitMode,
    pub backup_path: PathBuf,
}

impl EngineConfig {
    pub fn for_door(door: DoorProfile) -> Self {
        Self {
            door,
            // Aşama 2 M4 canlı testinde %100 güvenilir + 0 ms ek gecikme kanıtlanan varsayılan yöntem
            split_mode: ClientHelloSplitMode::TlsRecordFragmentTinyFirst,
            backup_path: AtomicSnapshotStore::default_path(),
        }
    }
}

/// Motorun anlık bellek içi sayaç özeti (sıfır PII, sıfır URL/içerik kaydı).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineStatsSnapshot {
    pub door_id: String,
    pub utun_interface: String,
    pub split_mode: ClientHelloSplitMode,
    pub fake_ip_mappings_count: usize,
    pub dns_queries_handled: u64,
    pub dns_queries_refused: u64,
    pub tcp_connections_opened: u64,
    pub tcp_connections_active: u64,
    pub udp_datagrams_relayed: u64,
    pub bytes_uplink: u64,
    pub bytes_downlink: u64,
}

/// Motoru dışarıdan sorgulamak ve durdurmak için hafif tutamak (Aşama 5 UI için hazır).
#[derive(Debug, Clone)]
pub struct EngineHandle {
    door_id: String,
    utun_interface: String,
    split_mode: ClientHelloSplitMode,
    fake_ip_table: Arc<FakeIpTable>,
    dns_queries_handled: Arc<AtomicU64>,
    dns_queries_refused: Arc<AtomicU64>,
    counters: Arc<TunnelCounters>,
    shutdown_tx: watch::Sender<bool>,
}

impl EngineHandle {
    pub fn stats_snapshot(&self) -> EngineStatsSnapshot {
        EngineStatsSnapshot {
            door_id: self.door_id.clone(),
            utun_interface: self.utun_interface.clone(),
            split_mode: self.split_mode,
            fake_ip_mappings_count: self.fake_ip_table.len(),
            dns_queries_handled: self.dns_queries_handled.load(Ordering::Relaxed),
            dns_queries_refused: self.dns_queries_refused.load(Ordering::Relaxed),
            tcp_connections_opened: self.counters.tcp_connections_opened.load(Ordering::Relaxed),
            tcp_connections_active: self.counters.tcp_connections_active.load(Ordering::Relaxed),
            udp_datagrams_relayed: self.counters.udp_datagrams_relayed.load(Ordering::Relaxed),
            bytes_uplink: self.counters.bytes_uplink.load(Ordering::Relaxed),
            bytes_downlink: self.counters.bytes_downlink.load(Ordering::Relaxed),
        }
    }

    pub fn request_shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

/// Çalışmakta olan tam Yeşil Anahtar yönlendirme motoru.
#[cfg(target_os = "macos")]
#[derive(Debug)]
pub struct RunningEngine {
    lease: Arc<Mutex<Option<EphemeralNetworkLease>>>,
    backup_path: PathBuf,
    handle: EngineHandle,
    dns_task: tokio::task::JoinHandle<Result<(), EngineError>>,
    tunnel_task: tokio::task::JoinHandle<()>,
    power_task: tokio::task::JoinHandle<()>,
    power_watcher: green_switch_netguard::darwin_power::PowerNetworkWatcher,
}

#[cfg(target_os = "macos")]
impl RunningEngine {
    /// Atomik ağ yedeğini alır, `utun` + bellek içi Split-DNS + `smoltcp` TLS parçalama motorunu başlatır.
    pub async fn start(config: EngineConfig) -> Result<Self, EngineError> {
        config.door.validate()?;
        let tls_config = Arc::new(build_native_tls_config()?);

        // 1. Atomik yedekleme + `utun` + ephemeral `SCDynamicStore` Split-DNS kiralamasını al
        let raw_lease = EphemeralNetworkLease::acquire(LeaseConfig {
            door: config.door.clone(),
            backup_path: config.backup_path.clone(),
        })?;
        let utun_interface_name = raw_lease.utun_interface().to_string();
        let utun_raw_fd = raw_lease.utun_raw_fd();
        let lease = Arc::new(Mutex::new(Some(raw_lease)));

        let fake_ip_table = Arc::new(FakeIpTable::default());
        let dns_queries_handled = Arc::new(AtomicU64::new(0));
        let dns_queries_refused = Arc::new(AtomicU64::new(0));
        let counters = Arc::new(TunnelCounters::default());
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        // 2. `198.18.0.1:53` yerel Split-DNS sunucusunu başlat (yalnızca aktif kapı alan adları!)
        let dns_ctx = Arc::new(LocalSplitDnsContext {
            allowed_domains: config.door.routing_scope.domains.clone(),
            fake_ip_table: Arc::clone(&fake_ip_table),
            tls_config,
            queries_handled: Arc::clone(&dns_queries_handled),
            queries_refused: Arc::clone(&dns_queries_refused),
        });
        let dns_rx = shutdown_rx.clone();
        let dns_task = tokio::spawn(run_local_split_dns_server(
            Ipv4Addr::new(198, 18, 0, 1),
            53,
            dns_ctx,
            dns_rx,
        ));

        // 3. `utun` asenkron `kqueue` tüneli (`smoltcp` + RFC 8446 2-bayt TLS parçalama + UDP NAT)
        let utun_io = crate::utun_io::AsyncUtunIo::from_duplicated_fd(utun_raw_fd)?;
        let tunnel_table = Arc::clone(&fake_ip_table);
        let tunnel_counters = Arc::clone(&counters);
        let tunnel_rx = shutdown_rx.clone();
        let split_mode = config.split_mode;
        let tunnel_task = tokio::spawn(run_utun_tunnel(
            utun_io,
            tunnel_table,
            split_mode,
            tunnel_counters,
            tunnel_rx,
        ));

        // 4. Uyku/uyanma + fiziksel ağ değişimi öz-onarım izleyicisi
        let (power_watcher, mut power_rx) =
            green_switch_netguard::darwin_power::PowerNetworkWatcher::start();
        let power_lease = Arc::clone(&lease);
        let mut power_shutdown = shutdown_rx.clone();
        let power_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = power_shutdown.changed() => {
                        if *power_shutdown.borrow() {
                            break;
                        }
                    }
                    Some(ev) = power_rx.recv() => {
                        if matches!(
                            ev,
                            green_switch_netguard::darwin_power::PowerNetworkEvent::SystemDidWake
                                | green_switch_netguard::darwin_power::PowerNetworkEvent::PrimaryNetworkChanged { .. }
                        ) {
                            tokio::time::sleep(Duration::from_millis(500)).await;
                            if let Ok(guard) = power_lease.lock()
                                && let Some(ref active) = *guard
                            {
                                let _ = active.heal_after_wake_or_network_change();
                            }
                        }
                    }
                }
            }
        });

        // 5. macOS önbelleğindeki eski zehirli (`195.175.254.2`) DNS kayıtlarını temizle
        flush_macos_dns_cache_best_effort();

        let handle = EngineHandle {
            door_id: config.door.id,
            utun_interface: utun_interface_name,
            split_mode,
            fake_ip_table,
            dns_queries_handled,
            dns_queries_refused,
            counters,
            shutdown_tx,
        };

        Ok(Self {
            lease,
            backup_path: config.backup_path,
            handle,
            dns_task,
            tunnel_task,
            power_task,
            power_watcher,
        })
    }

    pub fn handle(&self) -> EngineHandle {
        self.handle.clone()
    }

    pub fn stats_snapshot(&self) -> EngineStatsSnapshot {
        self.handle.stats_snapshot()
    }

    pub fn inspect_lease_status(&self) -> Result<LeaseStatus, EngineError> {
        let guard = self
            .lease
            .lock()
            .map_err(|_| EngineError::UtunIo("Kiralama kilidi alınamadı".to_string()))?;
        let active = guard
            .as_ref()
            .ok_or_else(|| EngineError::UtunIo("Kiralama zaten kapatılmış".to_string()))?;
        Ok(active.inspect_status()?)
    }

    /// Motoru temiz biçimde durdurur, çoğaltılmış `utun` FD'sini kapatır, ağı başlangıç haline
    /// döndürür ve 0 kalıntıyı doğrular.
    pub async fn stop(mut self) -> Result<RestoreReport, EngineError> {
        self.handle.request_shutdown();
        self.power_watcher.stop();

        // Önce tünel ve DNS görevlerinin bitmesini bekle (çoğaltılmış utun FD'si burada kapanır!)
        let _ = tokio::time::timeout(Duration::from_secs(2), &mut self.tunnel_task).await;
        self.tunnel_task.abort();
        let _ = tokio::time::timeout(Duration::from_secs(2), &mut self.dns_task).await;
        self.dns_task.abort();
        let _ = tokio::time::timeout(Duration::from_secs(1), &mut self.power_task).await;
        self.power_task.abort();

        let owned_lease = self
            .lease
            .lock()
            .ok()
            .and_then(|mut guard| guard.take());

        let report = match owned_lease {
            Some(lease) => lease.release_and_verify()?,
            None => green_switch_netguard::lease::restore_network_to_baseline(&self.backup_path)?,
        };

        // 5 saniyelik Fake-IP DNS önbelleğini anında temizle
        flush_macos_dns_cache_best_effort();
        Ok(report)
    }
}

fn flush_macos_dns_cache_best_effort() {
    let _ = Command::new("/usr/bin/dscacheutil")
        .arg("-flushcache")
        .output();
    let _ = Command::new("/usr/bin/killall")
        .args(["-HUP", "mDNSResponder"])
        .output();
}

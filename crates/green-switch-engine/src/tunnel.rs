use crate::dns_server::{LocalSplitDnsContext, handle_dns_wire_packet};
use crate::fake_ip::FakeIpTable;
use crate::tcp_outbound::{
    DOWNLINK_BUDGET_BYTES, DownlinkEvent, OutboundTcpParams, run_outbound_tcp_bridge,
};
use crate::udp_bridge::{UdpNatBridge, build_ipv4_udp_packet, parse_ipv4_udp_ref};
use crate::utun_io::AsyncUtunIo;
use green_switch_core::diagnostics::types::ClientHelloSplitMode;
use smoltcp::iface::{Config as SmolConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{
    Socket as TcpSocket, SocketBuffer as TcpSocketBuffer, State as TcpState,
};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpListenEndpoint, Ipv4Address};
use std::collections::{HashMap, VecDeque};
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};

const UTUN_MTU: usize = 1500;
/// `smoltcp::socket::tcp::SocketBuffer` RX (uplink: istemci -> Discord) tamponu: 64 KiB (B3).
pub const TCP_RX_BUFFER_SIZE: usize = 65_536;
/// `smoltcp::socket::tcp::SocketBuffer` TX (downlink: Discord -> istemci) tamponu: 256 KiB (B3).
/// 50 ms RTT'de ~42 Mbps tek-akış BDP sağlayarak ekran paylaşımı ve CDN indirmesini akıcı tutar.
pub const TCP_TX_BUFFER_SIZE: usize = 262_144;
/// Eşzamanlı TCP bağlantı üst sınırı (B3):
/// 256 bağlantıda sabit `smoltcp` tampon tavanı 256 × 320 KiB = 80 MiB (önceki 512 × 512 KiB = 256 MiB'dan %68.75 düşüş),
/// `pending_downlink` (1 MiB/bağlantı) dahil mutlak teorik tavan 336 MiB'dır.
pub const MAX_CONCURRENT_TCP_CONNS: usize = 256;
const UTUN_RX_BATCH_SIZE: usize = 32;
/// Tek döngüde işlenecek azami TCP indirme olayı (P1): büyük CDN indirmesinde gerçek zamanlı
/// ses/ekran paylaşımı UDP paketlerinin açlık (starvation) yaşamasını önler.
const MAX_DOWNLINK_DRAIN_PER_TICK: usize = 64;
/// Tek döngüde `utun`'a yazılacak azami UDP medya paketi (P1).
const MAX_UDP_REPLY_DRAIN_PER_TICK: usize = 64;
/// `smoltcp` zamanlayıcı tabanı (200 µs — meşgul döngü olmadan düşük gecikme).
const SMOLTCP_MIN_POLL_DELAY_MICROS: u64 = 200;
/// Yarı açık (Listen/SynReceived) kalan soketler için temizleme süresi.
const HALF_OPEN_TCP_TIMEOUT: Duration = Duration::from_secs(15);
const IN_TUNNEL_DNS_IP: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);
const IN_TUNNEL_DNS_PORT: u16 = 53;
/// Tünel içi eşzamanlı DNS görev sınırı (Faz 3: sınırsız `tokio::spawn` önleme).
const MAX_IN_FLIGHT_TUNNEL_DNS: usize = 64;

/// Tünelin paylaştığı atomik sayaçlar (yalnızca bellek içi, sıfır PII).
#[derive(Debug, Default)]
pub struct TunnelCounters {
    pub tcp_connections_opened: Arc<AtomicU64>,
    pub tcp_connections_active: Arc<AtomicU64>,
    pub udp_datagrams_relayed: Arc<AtomicU64>,
    pub bytes_uplink: Arc<AtomicU64>,
    pub bytes_downlink: Arc<AtomicU64>,
}

/// `smoltcp` için bellek içi L3 (`Medium::Ip`) sanal cihazı.
struct UtunPhyDevice {
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
}

impl UtunPhyDevice {
    fn new() -> Self {
        Self {
            rx_queue: VecDeque::with_capacity(64),
            tx_queue: VecDeque::with_capacity(64),
        }
    }
}

struct VecRxToken(Vec<u8>);

impl RxToken for VecRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct VecTxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl TxToken for VecTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0_u8; len];
        let result = f(&mut buf);
        self.0.push_back(buf);
        result
    }
}

impl Device for UtunPhyDevice {
    type RxToken<'a> = VecRxToken;
    type TxToken<'a> = VecTxToken<'a>;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((VecRxToken(pkt), VecTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(VecTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = UTUN_MTU;
        caps
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TcpFourTuple {
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
}

/// Tek bir geri basınçlı indirme parçası: izin yalnızca `smoltcp` baytları kabul ettiğinde bırakılır.
struct DownlinkChunk {
    data: Vec<u8>,
    offset: usize,
    permit: Option<OwnedSemaphorePermit>,
}

/// Bağlantı başına byte-bazlı geri basınçlı `pending_downlink` kuyruğu (B1).
///
/// - Toplam bekleyen veri `DOWNLINK_BUDGET_BYTES` (~1 MiB) semaforuyla sınırlıdır.
/// - Kısmi `smoltcp` yazmalarında yalnızca kabul edilen `sent` bayt kadar izin
///   `OwnedSemaphorePermit::split(sent)` ile serbest bırakılır; kalan izin korunur.
/// - Bağlantı kapandığında (`Drop`) tüm parçalar ve izinler bırakılır, semafor kapatılır.
struct DownlinkQueue {
    chunks: VecDeque<DownlinkChunk>,
    queued_bytes: usize,
    budget: Arc<Semaphore>,
}

impl DownlinkQueue {
    fn new(budget: Arc<Semaphore>) -> Self {
        Self {
            chunks: VecDeque::new(),
            queued_bytes: 0,
            budget,
        }
    }

    fn push(&mut self, data: Vec<u8>, permit: OwnedSemaphorePermit) {
        if data.is_empty() {
            drop(permit);
            return;
        }
        self.queued_bytes = self.queued_bytes.saturating_add(data.len());
        self.chunks.push_back(DownlinkChunk {
            data,
            offset: 0,
            permit: Some(permit),
        });
    }

    fn is_empty(&self) -> bool {
        self.chunks.is_empty()
    }

    #[cfg(test)]
    fn queued_bytes(&self) -> usize {
        self.queued_bytes
    }

    /// Kuyruktaki baytları `try_send` (`smoltcp::socket::tcp::Socket::send_slice`) içine aktarır.
    /// İzin YALNIZCA `try_send` baytları kabul ettiğinde iade edilir; kısmi yazmada kalan izin korunur.
    fn drain_with<F>(&mut self, mut try_send: F)
    where
        F: FnMut(&[u8]) -> Result<usize, ()>,
    {
        while let Some(front) = self.chunks.front_mut() {
            let remaining = &front.data[front.offset..];
            if remaining.is_empty() {
                self.chunks.pop_front();
                continue;
            }
            match try_send(remaining) {
                Ok(0) | Err(()) => break,
                Ok(sent) => {
                    let accepted = sent.min(remaining.len());
                    self.queued_bytes = self.queued_bytes.saturating_sub(accepted);
                    front.offset += accepted;
                    if front.offset >= front.data.len() {
                        // Tüm parça kabul edildi -> `pop_front` ile kalan permit drop olup serbest kalır.
                        self.chunks.pop_front();
                    } else if let Some(ref mut permit) = front.permit {
                        // Kısmi yazma: YALNIZCA kabul edilen `accepted` baytın iznini serbest bırak,
                        // geri kalan `remaining.len() - accepted` baytın iznini koru!
                        let _released = permit.split(accepted);
                    }
                }
            }
        }
    }
}

impl Drop for DownlinkQueue {
    fn drop(&mut self) {
        self.chunks.clear();
        self.queued_bytes = 0;
        self.budget.close();
    }
}

struct ActiveTcpBridge {
    tuple: TcpFourTuple,
    created_at: Instant,
    uplink_tx: Option<mpsc::Sender<Vec<u8>>>,
    pending_downlink: DownlinkQueue,
    remote_eof: bool,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for ActiveTcpBridge {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// `utun` <-> tünel içi Split-DNS (`198.18.0.2:53`) + `smoltcp` (TCP + RFC 8446 parçalama) + UDP NAT olay döngüsü.
pub async fn run_utun_tunnel(
    utun_io: AsyncUtunIo,
    fake_ip_table: Arc<FakeIpTable>,
    dns_ctx: Arc<LocalSplitDnsContext>,
    split_mode: ClientHelloSplitMode,
    counters: Arc<TunnelCounters>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let started_at = Instant::now();
    let mut device = UtunPhyDevice::new();

    let mut cfg = SmolConfig::new(HardwareAddress::Ip);
    cfg.random_seed = green_switch_core::random_u64();

    let mut iface = Interface::new(cfg, &mut device, smol_now(started_at));
    iface.set_any_ip(true);
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::v4(198, 18, 0, 1), 15));
    });
    let _ = iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(198, 18, 0, 1));

    let mut sockets = SocketSet::new(Vec::new());
    let mut bridges: HashMap<SocketHandle, ActiveTcpBridge> = HashMap::new();
    let mut tuple_index: HashMap<TcpFourTuple, SocketHandle> = HashMap::new();

    let (downlink_tx, mut downlink_rx) = mpsc::channel::<DownlinkEvent>(512);
    let (udp_reply_tx, mut udp_reply_rx) = mpsc::channel::<Vec<u8>>(512);
    // Split-DNS yanıtları ayrı ve güvenilir kanalda taşınır; yoğun ses/ekran paylaşımı
    // UDP akışı sırasında bile DNS yanıtı asla düşmez (P1).
    let (dns_reply_tx, mut dns_reply_rx) = mpsc::channel::<Vec<u8>>(128);

    let mut udp_bridge = UdpNatBridge::new(
        Arc::clone(&fake_ip_table),
        udp_reply_tx,
        Arc::clone(&counters.udp_datagrams_relayed),
        Arc::clone(&counters.bytes_uplink),
        Arc::clone(&counters.bytes_downlink),
    );

    let mut cleanup_tick = tokio::time::interval(Duration::from_secs(15));
    cleanup_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut rx_batch: Vec<Vec<u8>> = Vec::with_capacity(UTUN_RX_BATCH_SIZE);
    let mut scratch_handles: Vec<SocketHandle> = Vec::with_capacity(64);
    let mut scratch_to_remove: Vec<SocketHandle> = Vec::with_capacity(16);
    let dns_slots = Arc::new(Semaphore::new(MAX_IN_FLIGHT_TUNNEL_DNS));
    let mut dns_tasks: tokio::task::JoinSet<()> = tokio::task::JoinSet::new();

    loop {
        while dns_tasks.try_join_next().is_some() {}
        let poll_delay = if bridges.is_empty() {
            None
        } else {
            iface.poll_delay(smol_now(started_at), &sockets)
        };

        let timer_fut = async {
            match poll_delay {
                Some(d) => {
                    let micros = d.total_micros().max(SMOLTCP_MIN_POLL_DELAY_MICROS);
                    tokio::time::sleep(Duration::from_micros(micros)).await;
                }
                None => {
                    std::future::pending::<()>().await;
                }
            }
        };

        rx_batch.clear();
        let mut tcp_dirty = false;

        // Öncelik sırası (P1): Kapatma -> Split-DNS yanıtı -> Gerçek zamanlı ses/video UDP ->
        // `utun` giriş paketi -> Toplu TCP indirme -> `smoltcp` zamanlayıcısı -> Temizlik.
        tokio::select! {
            biased;
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            Some(dns_pkt) = dns_reply_rx.recv() => {
                let _ = utun_io.write_ipv4_packet(&dns_pkt).await;
                while let Ok(more_dns) = dns_reply_rx.try_recv() {
                    let _ = utun_io.write_ipv4_packet(&more_dns).await;
                }
            }
            Some(udp_reply_pkt) = udp_reply_rx.recv() => {
                let _ = utun_io.write_ipv4_packet(&udp_reply_pkt).await;
                for _ in 1..MAX_UDP_REPLY_DRAIN_PER_TICK {
                    match udp_reply_rx.try_recv() {
                        Ok(more_pkt) => {
                            let _ = utun_io.write_ipv4_packet(&more_pkt).await;
                        }
                        Err(_) => break,
                    }
                }
            }
            read_res = utun_io.read_ipv4_batch(&mut rx_batch, UTUN_RX_BATCH_SIZE) => {
                if read_res.is_err() {
                    continue;
                }
                for pkt in rx_batch.drain(..) {
                    if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
                        continue;
                    }
                    match pkt[9] {
                        // TCP
                        6 => {
                            maybe_prepare_tcp_listener(
                                &pkt,
                                &fake_ip_table,
                                split_mode,
                                &counters,
                                &downlink_tx,
                                &mut sockets,
                                &mut bridges,
                                &mut tuple_index,
                            );
                            device.rx_queue.push_back(pkt);
                            tcp_dirty = true;
                        }
                        // UDP: 198.18.0.2:53 -> tünel içi Split-DNS, diğer Fake-IP UDP -> sıfır-kopya NAT (B6)
                        17 => {
                            if let Some(parsed) = parse_ipv4_udp_ref(&pkt) {
                                if parsed.dst_ip == IN_TUNNEL_DNS_IP
                                    && parsed.dst_port == IN_TUNNEL_DNS_PORT
                                {
                                    if let Ok(permit) = Arc::clone(&dns_slots).try_acquire_owned() {
                                        let dns_query = parsed.payload.to_vec();
                                        let dst_ip = parsed.dst_ip;
                                        let dst_port = parsed.dst_port;
                                        let src_ip = parsed.src_ip;
                                        let src_port = parsed.src_port;
                                        let ctx = Arc::clone(&dns_ctx);
                                        let reply_tx = dns_reply_tx.clone();
                                        dns_tasks.spawn(async move {
                                            let _permit = permit;
                                            if let Some(dns_reply) =
                                                handle_dns_wire_packet(&dns_query, &ctx).await
                                                && let Some(ip_reply) = build_ipv4_udp_packet(
                                                    dst_ip,
                                                    dst_port,
                                                    src_ip,
                                                    src_port,
                                                    &dns_reply,
                                                )
                                            {
                                                let _ = reply_tx.send(ip_reply).await;
                                            }
                                        });
                                    }
                                } else {
                                    udp_bridge.handle_uplink_parsed(parsed).await;
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            Some(dl_event) = downlink_rx.recv() => {
                apply_downlink_event(dl_event, &mut sockets, &mut bridges);
                tcp_dirty = true;
                // Sınırlı toplu toplama: yoğun indirmede ses UDP paketlerinin araya girmesine izin ver (P1).
                for _ in 1..MAX_DOWNLINK_DRAIN_PER_TICK {
                    match downlink_rx.try_recv() {
                        Ok(ev) => apply_downlink_event(ev, &mut sockets, &mut bridges),
                        Err(_) => break,
                    }
                }
            }
            _ = timer_fut => {
                tcp_dirty = true;
            }
            _ = cleanup_tick.tick() => {
                udp_bridge.reap_idle_flows();
                reap_stale_half_open_tcp(&mut sockets, &mut bridges, &mut tuple_index, &counters);
            }
        }

        // Yalnızca TCP olayı veya zamanlayıcı tetiklendiyse `smoltcp` durum makinesini çalıştır (P1):
        // saf UDP ses/ekran paylaşımı paketlerinde gereksiz çift `iface.poll` yükü sıfırlanır.
        if tcp_dirty {
            let poll_time = smol_now(started_at);
            iface.poll(poll_time, &mut device, &mut sockets);
            pump_tcp_bridges(
                &mut sockets,
                &mut bridges,
                &mut tuple_index,
                &counters,
                &mut scratch_handles,
                &mut scratch_to_remove,
            );
            iface.poll(smol_now(started_at), &mut device, &mut sockets);

            while let Some(tx_pkt) = device.tx_queue.pop_front() {
                let _ = utun_io.write_ipv4_packet(&tx_pkt).await;
            }
        }
    }

    // Temiz kapanış: tüm aktif dış görevleri ve bekleyen tünel içi DNS görevlerini sonlandır
    dns_tasks.abort_all();
    while dns_tasks.join_next().await.is_some() {}
    udp_bridge.shutdown_all();
    for (_, bridge) in bridges.drain() {
        bridge.task.abort();
    }
    counters.tcp_connections_active.store(0, Ordering::Relaxed);
}

#[allow(clippy::too_many_arguments)]
fn maybe_prepare_tcp_listener(
    pkt: &[u8],
    fake_ip_table: &FakeIpTable,
    split_mode: ClientHelloSplitMode,
    counters: &TunnelCounters,
    downlink_tx: &mpsc::Sender<DownlinkEvent>,
    sockets: &mut SocketSet<'static>,
    bridges: &mut HashMap<SocketHandle, ActiveTcpBridge>,
    tuple_index: &mut HashMap<TcpFourTuple, SocketHandle>,
) {
    let Some((tuple, is_pure_syn)) = parse_ipv4_tcp_syn(pkt) else {
        return;
    };
    if !is_pure_syn {
        return;
    }
    if tuple_index.contains_key(&tuple) || bridges.len() >= MAX_CONCURRENT_TCP_CONNS {
        return;
    }

    // Yalnızca aktif kapı profilinin Fake-IP'lerini kabul et!
    let Some(entry) = fake_ip_table.lookup_by_fake_ip(tuple.dst_ip) else {
        return;
    };

    let rx_buf = TcpSocketBuffer::new(vec![0_u8; TCP_RX_BUFFER_SIZE]);
    let tx_buf = TcpSocketBuffer::new(vec![0_u8; TCP_TX_BUFFER_SIZE]);
    let mut sock = TcpSocket::new(rx_buf, tx_buf);
    sock.set_nagle_enabled(false);
    // Yerel `utun` üzerinde 10 ms varsayılan Delayed-ACK gecikmesini kapat (P1):
    // Discord mesaj/Gateway etkileşimlerinde gereksiz +10 ms ek gecikmeyi ortadan kaldırır.
    sock.set_ack_delay(None);
    sock.set_keep_alive(Some(smoltcp::time::Duration::from_secs(30)));

    let listen_ep = IpListenEndpoint {
        addr: Some(IpAddress::Ipv4(tuple.dst_ip)),
        port: tuple.dst_port,
    };
    if sock.listen(listen_ep).is_err() {
        return;
    }

    let handle = sockets.add(sock);
    let (uplink_tx, uplink_rx) = mpsc::channel::<Vec<u8>>(64);
    let downlink_budget = Arc::new(Semaphore::new(DOWNLINK_BUDGET_BYTES));

    let params = OutboundTcpParams {
        handle,
        domain: entry.domain,
        real_ips: entry.real_ips,
        dst_port: tuple.dst_port,
        split_mode,
        bytes_uplink: Arc::clone(&counters.bytes_uplink),
        bytes_downlink: Arc::clone(&counters.bytes_downlink),
        downlink_budget: Arc::clone(&downlink_budget),
    };

    let task = tokio::spawn(run_outbound_tcp_bridge(
        params,
        uplink_rx,
        downlink_tx.clone(),
    ));

    counters
        .tcp_connections_opened
        .fetch_add(1, Ordering::Relaxed);
    counters.tcp_connections_active.store(
        u64::try_from(bridges.len() + 1).unwrap_or(0),
        Ordering::Relaxed,
    );

    tuple_index.insert(tuple, handle);
    bridges.insert(
        handle,
        ActiveTcpBridge {
            tuple,
            created_at: Instant::now(),
            uplink_tx: Some(uplink_tx),
            pending_downlink: DownlinkQueue::new(downlink_budget),
            remote_eof: false,
            task,
        },
    );
}

/// 15 saniyeden uzun süre yarı açık (Listen/SynReceived) kalan soketleri temizleyerek
/// bağlantı tablosunun gereksiz dolmasını önler.
fn reap_stale_half_open_tcp(
    sockets: &mut SocketSet<'static>,
    bridges: &mut HashMap<SocketHandle, ActiveTcpBridge>,
    tuple_index: &mut HashMap<TcpFourTuple, SocketHandle>,
    counters: &TunnelCounters,
) {
    let stale: Vec<SocketHandle> = bridges
        .iter()
        .filter_map(|(&handle, bridge)| {
            if bridge.created_at.elapsed() < HALF_OPEN_TCP_TIMEOUT {
                return None;
            }
            let state = sockets.get::<TcpSocket>(handle).state();
            if matches!(state, TcpState::Listen | TcpState::SynReceived) {
                Some(handle)
            } else {
                None
            }
        })
        .collect();

    for handle in stale {
        sockets.get_mut::<TcpSocket>(handle).abort();
        if let Some(bridge) = bridges.remove(&handle) {
            tuple_index.remove(&bridge.tuple);
            bridge.task.abort();
        }
        sockets.remove(handle);
    }

    counters
        .tcp_connections_active
        .store(u64::try_from(bridges.len()).unwrap_or(0), Ordering::Relaxed);
}

fn apply_downlink_event(
    event: DownlinkEvent,
    sockets: &mut SocketSet<'static>,
    bridges: &mut HashMap<SocketHandle, ActiveTcpBridge>,
) {
    match event {
        DownlinkEvent::Data {
            handle,
            bytes,
            permit,
        } => {
            if let Some(bridge) = bridges.get_mut(&handle) {
                bridge.pending_downlink.push(bytes, permit);
            }
            // Eğer bağlantı kapandıysa `permit` burada otomatik drop edilerek iade edilir.
        }
        DownlinkEvent::Eof { handle } => {
            if let Some(bridge) = bridges.get_mut(&handle) {
                bridge.remote_eof = true;
            }
        }
        DownlinkEvent::Abort { handle } => {
            if bridges.contains_key(&handle) {
                let sock = sockets.get_mut::<TcpSocket>(handle);
                sock.abort();
            }
        }
    }
}

fn pump_tcp_bridges(
    sockets: &mut SocketSet<'static>,
    bridges: &mut HashMap<SocketHandle, ActiveTcpBridge>,
    tuple_index: &mut HashMap<TcpFourTuple, SocketHandle>,
    counters: &TunnelCounters,
    scratch_handles: &mut Vec<SocketHandle>,
    scratch_to_remove: &mut Vec<SocketHandle>,
) {
    if bridges.is_empty() {
        return;
    }
    scratch_to_remove.clear();
    scratch_handles.clear();
    scratch_handles.extend(bridges.keys().copied());

    for &handle in scratch_handles.iter() {
        let Some(bridge) = bridges.get_mut(&handle) else {
            continue;
        };
        let sock = sockets.get_mut::<TcpSocket>(handle);

        // 1. Uplink: smoltcp RX -> dış TCP kanalı (geri basınçlı!)
        while sock.can_recv() {
            let Some(ref tx) = bridge.uplink_tx else {
                break;
            };
            let Ok(permit) = tx.try_reserve() else {
                // Kanal dolu -> smoltcp RX tamponunda bırak, TCP penceresi doğal olarak daralsın
                break;
            };
            let mut chunk = Vec::new();
            let _ = sock.recv(|data| {
                let take = data.len().min(16_384);
                chunk.extend_from_slice(&data[..take]);
                (take, ())
            });
            if chunk.is_empty() {
                break;
            }
            permit.send(chunk);
        }

        // İstemci tarafı FIN gönderdiyse ve RX boşsa dış TCP'ye yarı-kapanış (EOF) bildir
        if matches!(
            sock.state(),
            TcpState::CloseWait | TcpState::LastAck | TcpState::Closing | TcpState::TimeWait
        ) && !sock.can_recv()
        {
            bridge.uplink_tx = None;
        }

        // 2. Downlink: dış TCP kuyruğu -> smoltcp TX (izin yalnızca kabul edilen bayt için iade edilir)
        if sock.can_send() && !bridge.pending_downlink.is_empty() {
            bridge.pending_downlink.drain_with(|slice| {
                if !sock.can_send() {
                    return Ok(0);
                }
                sock.send_slice(slice).map_err(|_| ())
            });
        }

        if bridge.remote_eof && bridge.pending_downlink.is_empty() && sock.may_send() {
            sock.close();
        }

        if sock.state() == TcpState::Closed {
            scratch_to_remove.push(handle);
        }
    }

    for &handle in scratch_to_remove.iter() {
        if let Some(bridge) = bridges.remove(&handle) {
            tuple_index.remove(&bridge.tuple);
            bridge.task.abort();
        }
        sockets.remove(handle);
    }

    counters
        .tcp_connections_active
        .store(u64::try_from(bridges.len()).unwrap_or(0), Ordering::Relaxed);
}

/// Ham IPv4 + TCP paketinden 4-demeti ve saf `SYN` (`SYN=1, ACK=0`) bayrağını çıkarır.
pub fn parse_ipv4_tcp_syn(packet: &[u8]) -> Option<(TcpFourTuple, bool)> {
    if packet.len() < 40 {
        return None;
    }
    if (packet[0] >> 4) != 4 || packet[9] != 6 {
        return None;
    }
    let ihl = usize::from(packet[0] & 0x0f) * 4;
    if ihl < 20 || packet.len() < ihl + 20 {
        return None;
    }

    let src_ip = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let dst_ip = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    let tcp = &packet[ihl..];
    let src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
    let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
    let flags = tcp[13];
    let is_pure_syn = (flags & 0x02) != 0 && (flags & 0x10) == 0;

    Some((
        TcpFourTuple {
            src_ip,
            src_port,
            dst_ip,
            dst_port,
        },
        is_pure_syn,
    ))
}

fn smol_now(started_at: Instant) -> SmolInstant {
    let micros = i64::try_from(started_at.elapsed().as_micros()).unwrap_or(i64::MAX);
    SmolInstant::from_micros(micros)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipv4_tcp_pure_syn_and_ignores_syn_ack() {
        let mut pkt = vec![0_u8; 40];
        pkt[0] = 0x45; // IPv4, IHL=20
        pkt[9] = 6; // TCP
        pkt[12..16].copy_from_slice(&[198, 18, 0, 1]);
        pkt[16..20].copy_from_slice(&[198, 18, 0, 16]);
        pkt[20..22].copy_from_slice(&54321_u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&443_u16.to_be_bytes());
        pkt[33] = 0x02; // SYN only

        let parsed = parse_ipv4_tcp_syn(&pkt);
        assert_eq!(
            parsed,
            Some((
                TcpFourTuple {
                    src_ip: Ipv4Addr::new(198, 18, 0, 1),
                    src_port: 54321,
                    dst_ip: Ipv4Addr::new(198, 18, 0, 16),
                    dst_port: 443,
                },
                true
            ))
        );

        pkt[33] = 0x12; // SYN + ACK
        assert_eq!(parse_ipv4_tcp_syn(&pkt).map(|(_, syn)| syn), Some(false));
    }

    #[tokio::test]
    async fn b1_partial_write_preserves_remaining_permits_and_early_close_releases_all() {
        let budget = Arc::new(Semaphore::new(DOWNLINK_BUDGET_BYTES));
        let mut queue = DownlinkQueue::new(Arc::clone(&budget));

        let p1 = Arc::clone(&budget).acquire_many_owned(16_384).await;
        assert!(p1.is_ok());
        if let Ok(permit) = p1 {
            queue.push(vec![0xaa_u8; 16_384], permit);
        }
        assert_eq!(queue.queued_bytes(), 16_384);
        assert_eq!(budget.available_permits(), DOWNLINK_BUDGET_BYTES - 16_384);

        // Kısmi yazma: smoltcp yalnızca 4096 bayt kabul edip sonra 0 döndürüyor
        let mut calls = 0usize;
        let mut accepted_buf = Vec::new();
        queue.drain_with(|slice| {
            calls += 1;
            if calls == 1 {
                let take = slice.len().min(4096);
                accepted_buf.extend_from_slice(&slice[..take]);
                Ok(take)
            } else {
                Ok(0)
            }
        });
        assert_eq!(accepted_buf.len(), 4096);
        assert_eq!(queue.queued_bytes(), 12_288);
        assert_eq!(
            budget.available_permits(),
            DOWNLINK_BUDGET_BYTES - 12_288,
            "only accepted bytes (4096) may be released; remaining 12288 must stay reserved"
        );

        // İkinci turda kalan 12288 bayt kabul edilince izinler %100 dönmeli
        queue.drain_with(|slice| {
            accepted_buf.extend_from_slice(slice);
            Ok(slice.len())
        });
        assert_eq!(accepted_buf.len(), 16_384);
        assert_eq!(queue.queued_bytes(), 0);
        assert_eq!(budget.available_permits(), DOWNLINK_BUDGET_BYTES);

        // Erken kapanış: dolu kuyruk drop edildiğinde tüm izinler serbest kalmalı ve semafor kapanmalı
        let p2 = Arc::clone(&budget).acquire_many_owned(65_536).await;
        assert!(p2.is_ok());
        if let Ok(permit) = p2 {
            queue.push(vec![0xbb_u8; 65_536], permit);
        }
        assert_eq!(budget.available_permits(), DOWNLINK_BUDGET_BYTES - 65_536);
        drop(queue);
        assert_eq!(budget.available_permits(), DOWNLINK_BUDGET_BYTES);
        assert!(
            budget.is_closed(),
            "closing connection must close budget semaphore to unblock waiting readers"
        );
    }

    #[tokio::test]
    async fn b1_multi_connection_and_sustained_cycles_stay_bounded_and_leak_free() {
        const CONNS: usize = 16;
        const CYCLES: usize = 32;
        let mut peak_total_queued = 0usize;

        for _cycle in 0..CYCLES {
            let mut queues: Vec<(Arc<Semaphore>, DownlinkQueue)> = (0..CONNS)
                .map(|_| {
                    let b = Arc::new(Semaphore::new(DOWNLINK_BUDGET_BYTES));
                    let q = DownlinkQueue::new(Arc::clone(&b));
                    (b, q)
                })
                .collect();

            // Her bağlantıya 64 KiB yükle (kısmi tüketimle 1 MiB sınırının altında kalır)
            for (b, q) in &mut queues {
                for _ in 0..4 {
                    if let Ok(p) = Arc::clone(b).try_acquire_many_owned(16_384) {
                        q.push(vec![0x11_u8; 16_384], p);
                    }
                }
                assert!(q.queued_bytes() <= DOWNLINK_BUDGET_BYTES);
            }

            let total_now: usize = queues.iter().map(|(_, q)| q.queued_bytes()).sum();
            peak_total_queued = peak_total_queued.max(total_now);
            assert!(total_now <= CONNS * DOWNLINK_BUDGET_BYTES);

            // Yarısını boşalt, yarısını erken kapat (drop)
            for (idx, (b, mut q)) in queues.into_iter().enumerate() {
                if idx % 2 == 0 {
                    q.drain_with(|s| Ok(s.len()));
                    assert_eq!(q.queued_bytes(), 0);
                }
                drop(q);
                assert_eq!(b.available_permits(), DOWNLINK_BUDGET_BYTES);
            }
        }

        assert_eq!(peak_total_queued, CONNS * 65_536);
    }

    #[test]
    fn b3_smoltcp_socket_buffers_are_64k_rx_256k_tx_and_combined_memory_is_bounded() {
        // 64 eşzamanlı bağlantıda gerçek smoltcp SocketBuffer (RX 64 KiB / TX 256 KiB) +
        // 1 MiB pending_downlink bütçesi bellek doğrulaması ve ölçümü.
        const CONNS: usize = 64;
        let mut sockets = SocketSet::new(Vec::new());
        let mut queues = Vec::with_capacity(CONNS);
        let mut total_smoltcp_buf_bytes = 0usize;

        for _ in 0..CONNS {
            let sock = TcpSocket::new(
                TcpSocketBuffer::new(vec![0_u8; TCP_RX_BUFFER_SIZE]),
                TcpSocketBuffer::new(vec![0_u8; TCP_TX_BUFFER_SIZE]),
            );
            assert_eq!(sock.recv_capacity(), 65_536);
            assert_eq!(sock.send_capacity(), 262_144);
            total_smoltcp_buf_bytes += sock.recv_capacity() + sock.send_capacity();
            let _handle = sockets.add(sock);

            let budget = Arc::new(Semaphore::new(DOWNLINK_BUDGET_BYTES));
            let mut q = DownlinkQueue::new(Arc::clone(&budget));
            // Her bağlantıya 256 KiB bekleyen veri yükle (gerçekçi yoğun indirme yükü)
            for _ in 0..16 {
                if let Ok(p) = Arc::clone(&budget).try_acquire_many_owned(16_384) {
                    q.push(vec![0_u8; 16_384], p);
                }
            }
            queues.push(q);
        }

        let total_downlink_bytes: usize = queues.iter().map(DownlinkQueue::queued_bytes).sum();
        assert_eq!(total_smoltcp_buf_bytes, CONNS * (65_536 + 262_144));
        assert_eq!(total_downlink_bytes, CONNS * 262_144);

        // Maksimum bağlantı sayısında (256) sabit smoltcp bellek tavanı <= 80 MiB olmalı
        let max_fixed_smoltcp_bytes =
            MAX_CONCURRENT_TCP_CONNS * (TCP_RX_BUFFER_SIZE + TCP_TX_BUFFER_SIZE);
        assert_eq!(max_fixed_smoltcp_bytes, 80 * 1024 * 1024);

        let max_worst_case_combined_bytes =
            max_fixed_smoltcp_bytes + MAX_CONCURRENT_TCP_CONNS * DOWNLINK_BUDGET_BYTES;
        assert_eq!(max_worst_case_combined_bytes, 336 * 1024 * 1024);

        eprintln!(
            "[B3 measurement] conns={CONNS} smoltcp_buf={} KiB (vs old {} KiB, -37.5%), \
             pending_downlink={} KiB, total={} KiB | cap={MAX_CONCURRENT_TCP_CONNS} \
             fixed_cap={} MiB, worst_case_cap={} MiB",
            total_smoltcp_buf_bytes / 1024,
            (CONNS * 524_288) / 1024,
            total_downlink_bytes / 1024,
            (total_smoltcp_buf_bytes + total_downlink_bytes) / 1024,
            max_fixed_smoltcp_bytes / (1024 * 1024),
            max_worst_case_combined_bytes / (1024 * 1024),
        );
    }

    #[test]
    fn p1_smoltcp_ack_delay_disabled_eliminates_10ms_local_utun_delay() {
        // Varsayılan smoltcp soketinde ACK gecikmesi 10 ms'dir; yerel utun üzerinde
        // `set_ack_delay(None)` bu yapay gecikmeyi 0 ms'ye indirir.
        let mut default_sock = TcpSocket::new(
            TcpSocketBuffer::new(vec![0_u8; TCP_RX_BUFFER_SIZE]),
            TcpSocketBuffer::new(vec![0_u8; TCP_TX_BUFFER_SIZE]),
        );
        let default_ack_delay = default_sock.ack_delay();
        assert_eq!(
            default_ack_delay,
            Some(smoltcp::time::Duration::from_millis(10)),
            "smoltcp default ack_delay should be 10 ms"
        );

        default_sock.set_nagle_enabled(false);
        default_sock.set_ack_delay(None);
        assert!(!default_sock.nagle_enabled());
        assert_eq!(default_sock.ack_delay(), None);
        eprintln!(
            "[P1 measurement] local utun smoltcp ack_delay: {:?} -> None (-10 ms interactive ACK floor)",
            default_ack_delay
        );
    }
}

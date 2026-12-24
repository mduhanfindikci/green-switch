use crate::fake_ip::FakeIpTable;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

const UDP_NAT_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_UDP_NAT_SESSIONS: usize = 256;

/// Sıfır-kopya ayrıştırılmış IPv4 + UDP paketi (B6 sıcak yol optimizasyonu).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedIpv4UdpRef<'a> {
    pub src_ip: Ipv4Addr,
    pub src_port: u16,
    pub dst_ip: Ipv4Addr,
    pub dst_port: u16,
    pub payload: &'a [u8],
}

/// Ham bir IPv4 paketinden UDP başlığı ve yükünü heap tahsisi ve kopya olmadan çıkarır (B6).
pub fn parse_ipv4_udp_ref(packet: &[u8]) -> Option<ParsedIpv4UdpRef<'_>> {
    if packet.len() < 28 {
        return None;
    }
    let version = packet[0] >> 4;
    if version != 4 {
        return None;
    }
    let ihl = usize::from(packet[0] & 0x0f) * 4;
    if ihl < 20 || packet.len() < ihl + 8 {
        return None;
    }
    // Protokol 17 = UDP
    if packet[9] != 17 {
        return None;
    }

    let src_ip = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
    let dst_ip = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);

    let udp = &packet[ihl..];
    let src_port = u16::from_be_bytes([udp[0], udp[1]]);
    let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
    let udp_len = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
    if udp_len < 8 || udp.len() < udp_len {
        return None;
    }

    Some(ParsedIpv4UdpRef {
        src_ip,
        src_port,
        dst_ip,
        dst_port,
        payload: &udp[8..udp_len],
    })
}

/// Ayrıştırılmış IPv4 + UDP paketi (sahipli).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedIpv4Udp {
    pub src_ip: Ipv4Addr,
    pub src_port: u16,
    pub dst_ip: Ipv4Addr,
    pub dst_port: u16,
    pub payload: Vec<u8>,
}

/// Ham bir IPv4 paketinden UDP başlığı ve yükünü çıkarır.
pub fn parse_ipv4_udp(packet: &[u8]) -> Option<ParsedIpv4Udp> {
    let r = parse_ipv4_udp_ref(packet)?;
    Some(ParsedIpv4Udp {
        src_ip: r.src_ip,
        src_port: r.src_port,
        dst_ip: r.dst_ip,
        dst_port: r.dst_port,
        payload: r.payload.to_vec(),
    })
}

/// RFC 791 IPv4 başlık sağlama toplamı + RFC 768 UDP sağlama toplamı ile geçerli IPv4+UDP paketi oluşturur.
pub fn build_ipv4_udp_packet(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let udp_len = u16::try_from(8 + payload.len()).ok()?;
    let total_len = u16::try_from(20 + usize::from(udp_len)).ok()?;

    let mut pkt = vec![0_u8; usize::from(total_len)];

    // IPv4 başlığı (20 bayt)
    pkt[0] = 0x45; // Version=4, IHL=5
    pkt[1] = 0x00;
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[4..6].copy_from_slice(&0_u16.to_be_bytes());
    pkt[6..8].copy_from_slice(&0x4000_u16.to_be_bytes()); // Don't Fragment
    pkt[8] = 64; // TTL
    pkt[9] = 17; // UDP
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());

    let ip_cksum = internet_checksum(&pkt[0..20]);
    pkt[10..12].copy_from_slice(&ip_cksum.to_be_bytes());

    // UDP başlığı + yük
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
    pkt[28..].copy_from_slice(payload);

    let udp_cksum = udp_ipv4_checksum(src_ip, dst_ip, &pkt[20..]);
    pkt[26..28].copy_from_slice(&udp_cksum.to_be_bytes());

    Some(pkt)
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (chunks, remainder) = data.as_chunks::<2>();
    for &pair in chunks {
        sum = sum.wrapping_add(u32::from(u16::from_be_bytes(pair)));
    }
    if let Some(&last) = remainder.first() {
        sum = sum.wrapping_add(u32::from(last) << 8);
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn udp_ipv4_checksum(src_ip: Ipv4Addr, dst_ip: Ipv4Addr, udp_segment: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let s = src_ip.octets();
    let d = dst_ip.octets();
    sum += u32::from(u16::from_be_bytes([s[0], s[1]]));
    sum += u32::from(u16::from_be_bytes([s[2], s[3]]));
    sum += u32::from(u16::from_be_bytes([d[0], d[1]]));
    sum += u32::from(u16::from_be_bytes([d[2], d[3]]));
    sum += 17_u32; // UDP protocol
    sum += u32::try_from(udp_segment.len()).unwrap_or(0);

    let (chunks, remainder) = udp_segment.as_chunks::<2>();
    for &pair in chunks {
        sum += u32::from(u16::from_be_bytes(pair));
    }
    if let Some(&last) = remainder.first() {
        sum += u32::from(last) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let result = !(sum as u16);
    if result == 0 { 0xffff } else { result }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct UdpFlowKey {
    client_ip: Ipv4Addr,
    client_port: u16,
    fake_dst_ip: Ipv4Addr,
    dst_port: u16,
}

#[derive(Debug)]
struct UdpFlowEntry {
    socket: Arc<UdpSocket>,
    /// Köprü başlangıcından beri son etkinlik saniyesi (hem uplink hem downlink günceller).
    last_active_secs: Arc<AtomicU64>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for UdpFlowEntry {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// `utun` üzerinden Fake-IP'ye gelen UDP paketleri için bellek içi bağlı (connected) NAT köprüsü.
///
/// Güvenlik & gecikme avantajı: Her NAT soketi `connect(real_dst)` ile hedef sunucuya bağlanır;
/// böylece macOS çekirdeği yetkisiz/sahte (spoofed) kaynak IP:port paketlerini daha kullanıcı
/// alanına çıkmadan düşürür ve rota önbelleğini (PCB) koruyarak ses gecikmesini azaltır.
#[derive(Debug)]
pub struct UdpNatBridge {
    started_at: Instant,
    flows: HashMap<UdpFlowKey, UdpFlowEntry>,
    fake_ip_table: Arc<FakeIpTable>,
    utun_tx: mpsc::Sender<Vec<u8>>,
    datagrams_relayed: Arc<AtomicU64>,
    bytes_uplink: Arc<AtomicU64>,
    bytes_downlink: Arc<AtomicU64>,
}

impl UdpNatBridge {
    pub fn new(
        fake_ip_table: Arc<FakeIpTable>,
        utun_tx: mpsc::Sender<Vec<u8>>,
        datagrams_relayed: Arc<AtomicU64>,
        bytes_uplink: Arc<AtomicU64>,
        bytes_downlink: Arc<AtomicU64>,
    ) -> Self {
        Self {
            started_at: Instant::now(),
            flows: HashMap::new(),
            fake_ip_table,
            utun_tx,
            datagrams_relayed,
            bytes_uplink,
            bytes_downlink,
        }
    }

    fn elapsed_secs(&self) -> u64 {
        self.started_at.elapsed().as_secs()
    }

    /// `utun`'dan gelen tek bir IPv4 UDP paketini sıfır-kopya ayrıştırarak gerçek hedefe iletir.
    pub async fn handle_uplink_packet(&mut self, packet: &[u8]) {
        let Some(parsed) = parse_ipv4_udp_ref(packet) else {
            return;
        };
        self.handle_uplink_parsed(parsed).await;
    }

    /// Önceden sıfır-kopya ayrıştırılmış UDP paketini ikinci kez parse etmeden iletir (B6).
    pub async fn handle_uplink_parsed(&mut self, parsed: ParsedIpv4UdpRef<'_>) {
        // 198.18.0.1 (yerel) ve 198.18.0.2:53 (tünel içi Split-DNS) NAT'a gönderilmez.
        if parsed.dst_ip == Ipv4Addr::new(198, 18, 0, 1)
            || parsed.dst_ip == Ipv4Addr::new(198, 18, 0, 2)
        {
            return;
        }

        let key = UdpFlowKey {
            client_ip: parsed.src_ip,
            client_port: parsed.src_port,
            fake_dst_ip: parsed.dst_ip,
            dst_port: parsed.dst_port,
        };
        let now_secs = self.elapsed_secs();

        if let Some(flow) = self.flows.get_mut(&key) {
            flow.last_active_secs.store(now_secs, Ordering::Relaxed);
            // Bağlı (connected) UDP soketinde hızlı non-blocking `try_send`; yalnızca Tokio
            // kqueue yazılabilirlik biti yeniden kurulacaksa en fazla 1 ms'lik `send` ile toparla.
            let sent_ok = match flow.socket.try_send(parsed.payload) {
                Ok(_) => true,
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    tokio::time::timeout(Duration::from_millis(1), flow.socket.send(parsed.payload))
                        .await
                        .is_ok_and(|r| r.is_ok())
                }
                Err(_) => false,
            };
            if sent_ok {
                self.datagrams_relayed.fetch_add(1, Ordering::Relaxed);
                self.bytes_uplink.fetch_add(
                    u64::try_from(parsed.payload.len()).unwrap_or(0),
                    Ordering::Relaxed,
                );
            }
            return;
        }

        // Yeni akış: Fake-IP tablosunda karşılığı yoksa (bilinmeyen hedef) kesinlikle düşür.
        let Some(entry) = self.fake_ip_table.lookup_by_fake_ip(parsed.dst_ip) else {
            return;
        };
        let Some(&real_ip) = entry.real_ips.first() else {
            return;
        };

        if self.flows.len() >= MAX_UDP_NAT_SESSIONS {
            self.reap_idle_flows();
            if self.flows.len() >= MAX_UDP_NAT_SESSIONS {
                return;
            }
        }

        let bind_addr = if real_ip.is_loopback() {
            "127.0.0.1:0"
        } else {
            "0.0.0.0:0"
        };
        let Ok(sock) = UdpSocket::bind(bind_addr).await else {
            return;
        };
        let real_dst = SocketAddr::new(IpAddr::V4(real_ip), parsed.dst_port);
        if sock.connect(real_dst).await.is_err() {
            return;
        }
        let socket = Arc::new(sock);

        if socket.send(parsed.payload).await.is_err() {
            return;
        }
        self.datagrams_relayed.fetch_add(1, Ordering::Relaxed);
        self.bytes_uplink.fetch_add(
            u64::try_from(parsed.payload.len()).unwrap_or(0),
            Ordering::Relaxed,
        );

        let rx_sock = Arc::clone(&socket);
        let tx_utun = self.utun_tx.clone();
        let dl_counter = Arc::clone(&self.bytes_downlink);
        let dgram_counter = Arc::clone(&self.datagrams_relayed);
        let last_active = Arc::new(AtomicU64::new(now_secs));
        let rx_last_active = Arc::clone(&last_active);
        let bridge_start = self.started_at;

        let task = tokio::spawn(async move {
            let mut buf = [0_u8; 2048];
            while let Ok(n) = rx_sock.recv(&mut buf).await {
                rx_last_active.store(bridge_start.elapsed().as_secs(), Ordering::Relaxed);
                if let Some(reply_pkt) = build_ipv4_udp_packet(
                    key.fake_dst_ip,
                    key.dst_port,
                    key.client_ip,
                    key.client_port,
                    &buf[..n],
                ) {
                    dl_counter.fetch_add(u64::try_from(n).unwrap_or(0), Ordering::Relaxed);
                    dgram_counter.fetch_add(1, Ordering::Relaxed);
                    // Gerçek zamanlı ses/ekran paylaşımı paketlerinde bufferbloat önlemek için
                    // kuyruk doluysa bayat paketi bekletmek yerine bırak; alıcı kapandıysa çık.
                    if let Err(mpsc::error::TrySendError::Closed(_)) = tx_utun.try_send(reply_pkt) {
                        break;
                    }
                }
            }
        });

        self.flows.insert(
            key,
            UdpFlowEntry {
                socket,
                last_active_secs: last_active,
                task,
            },
        );
    }

    pub fn reap_idle_flows(&mut self) {
        let now_secs = self.elapsed_secs();
        let timeout_secs = UDP_NAT_IDLE_TIMEOUT.as_secs();
        self.flows.retain(|_, flow| {
            let last = flow.last_active_secs.load(Ordering::Relaxed);
            let keep = now_secs.saturating_sub(last) < timeout_secs;
            if !keep {
                flow.task.abort();
            }
            keep
        });
    }

    pub fn shutdown_all(&mut self) {
        for (_, flow) in self.flows.drain() {
            flow.task.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_udp_packet_build_and_parse_roundtrip_with_valid_checksums() {
        let src_ip = Ipv4Addr::new(198, 18, 0, 42);
        let dst_ip = Ipv4Addr::new(198, 18, 0, 1);
        let payload = b"discord-voice-probe-74-bytes";

        let pkt = build_ipv4_udp_packet(src_ip, 50012, dst_ip, 54321, payload);
        assert!(pkt.is_some());
        let Some(pkt) = pkt else { return };

        // IPv4 başlık sağlama toplamı doğrulaması: tüm 20 bayt üzerinden checksum 0 olmalı
        assert_eq!(internet_checksum(&pkt[0..20]), 0);

        let parsed = parse_ipv4_udp(&pkt);
        assert_eq!(
            parsed,
            Some(ParsedIpv4Udp {
                src_ip,
                src_port: 50012,
                dst_ip,
                dst_port: 54321,
                payload: payload.to_vec(),
            })
        );
    }

    #[test]
    fn b6_packet_path_allocation_profile_udp_parse_and_utun_framing() {
        use std::hint::black_box;
        const ITERS: usize = 100_000;
        let payload = [0x42_u8; 1200];
        let pkt = build_ipv4_udp_packet(
            Ipv4Addr::new(198, 18, 0, 1),
            50012,
            Ipv4Addr::new(198, 18, 0, 42),
            50000,
            &payload,
        );
        assert!(pkt.is_some());
        let Some(pkt) = pkt else { return };

        // 1. Önce: çift owned parse_ipv4_udp (eski tunnel.rs + udp_bridge.rs yolu)
        let t0 = Instant::now();
        let mut old_bytes = 0usize;
        for _ in 0..ITERS {
            if let Some(p1) = parse_ipv4_udp(black_box(&pkt)) {
                old_bytes = old_bytes.wrapping_add(p1.payload.len());
            }
            if let Some(p2) = parse_ipv4_udp(black_box(&pkt)) {
                old_bytes = old_bytes.wrapping_add(p2.payload.len());
            }
        }
        let old_udp_dur = t0.elapsed();

        // 2. Sonra: tekil zero-copy parse_ipv4_udp_ref
        let t1 = Instant::now();
        let mut new_bytes = 0usize;
        for _ in 0..ITERS {
            if let Some(p) = parse_ipv4_udp_ref(black_box(&pkt)) {
                new_bytes = new_bytes.wrapping_add(p.payload.len());
            }
        }
        let new_udp_dur = t1.elapsed();

        // 3. utun TX framing: heap Vec vs stack [u8; 2048]
        let t2 = Instant::now();
        let mut heap_sum = 0usize;
        for _ in 0..ITERS {
            let mut framed = Vec::with_capacity(4 + pkt.len());
            framed.extend_from_slice(&[0, 0, 0, 2]);
            framed.extend_from_slice(black_box(&pkt));
            heap_sum = heap_sum.wrapping_add(framed.len());
        }
        let heap_frame_dur = t2.elapsed();

        let t3 = Instant::now();
        let mut stack_sum = 0usize;
        for _ in 0..ITERS {
            let mut framed = [0_u8; 2048];
            let total = 4 + pkt.len();
            framed[0..4].copy_from_slice(&[0, 0, 0, 2]);
            framed[4..total].copy_from_slice(black_box(&pkt));
            stack_sum = stack_sum.wrapping_add(black_box(&framed[..total]).len());
        }
        let stack_frame_dur = t3.elapsed();

        assert_eq!(old_bytes, ITERS * payload.len() * 2);
        assert_eq!(new_bytes, ITERS * payload.len());
        assert_eq!(heap_sum, stack_sum);

        eprintln!(
            "[B6 measurement] {ITERS} pkts (1200B UDP): \
             udp_parse old(2x owned)={old_udp_dur:?} -> new(1x zero-copy)={new_udp_dur:?} | \
             utun_tx_frame old(heap Vec)={heap_frame_dur:?} -> new(stack [u8;2048])={stack_frame_dur:?}"
        );
    }

    #[tokio::test]
    async fn connected_udp_nat_relays_peer_and_drops_spoofed_unsolicited_sender() {
        let Ok(legit_peer) = UdpSocket::bind("127.0.0.1:0").await else {
            return;
        };
        let Ok(legit_addr) = legit_peer.local_addr() else {
            return;
        };
        let Ok(attacker) = UdpSocket::bind("127.0.0.1:0").await else {
            return;
        };

        let table = Arc::new(FakeIpTable::default());
        let entry = table.assign_test_unfiltered("voice.discord.media", vec![Ipv4Addr::LOCALHOST]);
        assert!(entry.is_some());
        let Some(entry) = entry else { return };

        let (utun_tx, mut utun_rx) = mpsc::channel::<Vec<u8>>(16);
        let mut bridge = UdpNatBridge::new(
            table,
            utun_tx,
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicU64::new(0)),
            Arc::new(AtomicU64::new(0)),
        );

        let uplink = build_ipv4_udp_packet(
            Ipv4Addr::new(198, 18, 0, 1),
            55000,
            entry.fake_ip,
            legit_addr.port(),
            b"voice-hello",
        );
        assert!(uplink.is_some());
        if let Some(pkt) = uplink {
            bridge.handle_uplink_packet(&pkt).await;
        }

        // Gerçek hedef NAT soketinin adresini alır
        let mut peer_buf = [0_u8; 64];
        let recv_res =
            tokio::time::timeout(Duration::from_secs(2), legit_peer.recv_from(&mut peer_buf)).await;
        assert!(
            matches!(recv_res, Ok(Ok((11, _)))),
            "legit peer must receive uplink datagram: {recv_res:?}"
        );
        let Ok(Ok((_, nat_local_addr))) = recv_res else {
            return;
        };

        // 1. Saldırgan farklı bir kaynak porttan NAT soketine sahte paket yollar -> çekirdek düşürmeli!
        let _ = attacker.send_to(b"SPOOFED-PACKET", nat_local_addr).await;
        let spoof_check = tokio::time::timeout(Duration::from_millis(80), utun_rx.recv()).await;
        assert!(
            spoof_check.is_err(),
            "spoofed UDP packet from unauthorized source must NEVER be injected into utun"
        );

        // 2. Yalnızca gerçek hedef yanıt verdiğinde utun'a geçmeli
        assert!(
            legit_peer
                .send_to(b"voice-ok", nat_local_addr)
                .await
                .is_ok()
        );
        let legit_reply = tokio::time::timeout(Duration::from_secs(2), utun_rx.recv()).await;
        assert!(
            matches!(legit_reply, Ok(Some(_))),
            "legitimate peer reply must reach utun: {legit_reply:?}"
        );
        if let Ok(Some(pkt)) = legit_reply {
            let parsed = parse_ipv4_udp(&pkt);
            assert_eq!(
                parsed.as_ref().map(|p| p.payload.as_slice()),
                Some(&b"voice-ok"[..])
            );
            assert_eq!(parsed.map(|p| p.src_ip), Some(entry.fake_ip));
        }

        bridge.shutdown_all();
    }
}

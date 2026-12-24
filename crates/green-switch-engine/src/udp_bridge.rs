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

/// Ayrıştırılmış IPv4 + UDP paketi.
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

    Some(ParsedIpv4Udp {
        src_ip,
        src_port,
        dst_ip,
        dst_port,
        payload: udp[8..udp_len].to_vec(),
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
    let mut chunks = data.chunks_exact(2);
    for pair in &mut chunks {
        sum = sum.wrapping_add(u32::from(u16::from_be_bytes([pair[0], pair[1]])));
    }
    if let Some(&last) = chunks.remainder().first() {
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

    let mut chunks = udp_segment.chunks_exact(2);
    for pair in &mut chunks {
        sum += u32::from(u16::from_be_bytes([pair[0], pair[1]]));
    }
    if let Some(&last) = chunks.remainder().first() {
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
    real_dst: SocketAddr,
    last_active: Instant,
    task: tokio::task::JoinHandle<()>,
}

/// `utun` üzerinden Fake-IP'ye gelen UDP paketleri için bellek içi NAT köprüsü.
#[derive(Debug)]
pub struct UdpNatBridge {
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
            flows: HashMap::new(),
            fake_ip_table,
            utun_tx,
            datagrams_relayed,
            bytes_uplink,
            bytes_downlink,
        }
    }

    /// `utun`'dan gelen tek bir IPv4 UDP paketini gerçek hedefe iletir.
    pub async fn handle_uplink_packet(&mut self, packet: &[u8]) {
        let Some(parsed) = parse_ipv4_udp(packet) else {
            return;
        };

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

        if let Some(flow) = self.flows.get_mut(&key) {
            flow.last_active = Instant::now();
            if flow
                .socket
                .send_to(&parsed.payload, flow.real_dst)
                .await
                .is_ok()
            {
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

        let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await else {
            return;
        };
        let socket = Arc::new(sock);
        let real_dst = SocketAddr::new(IpAddr::V4(real_ip), parsed.dst_port);

        if socket.send_to(&parsed.payload, real_dst).await.is_err() {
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

        let task = tokio::spawn(async move {
            let mut buf = vec![0_u8; 2048];
            while let Ok((n, _from)) = rx_sock.recv_from(&mut buf).await {
                if let Some(reply_pkt) = build_ipv4_udp_packet(
                    key.fake_dst_ip,
                    key.dst_port,
                    key.client_ip,
                    key.client_port,
                    &buf[..n],
                ) {
                    dl_counter.fetch_add(u64::try_from(n).unwrap_or(0), Ordering::Relaxed);
                    dgram_counter.fetch_add(1, Ordering::Relaxed);
                    if tx_utun.send(reply_pkt).await.is_err() {
                        break;
                    }
                }
            }
        });

        self.flows.insert(
            key,
            UdpFlowEntry {
                socket,
                real_dst,
                last_active: Instant::now(),
                task,
            },
        );
    }

    pub fn reap_idle_flows(&mut self) {
        self.flows.retain(|_, flow| {
            let keep = flow.last_active.elapsed() < UDP_NAT_IDLE_TIMEOUT;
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
}

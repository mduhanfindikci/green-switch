use crate::diagnostics::dns::query_doh_ipv4_direct;
use crate::diagnostics::tcp_tls::probe_target_tcp_tls;
use crate::diagnostics::types::{
    StunProbeResult, TcpTlsClassification, UdpVoiceLayerReport, VoiceIpDiscoveryResult,
};
use crate::memory_log::{DiagnosticLayer, InMemoryRingLog};
use crate::profile::HostPortTarget;
use rustls::ClientConfig;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::time::timeout;

const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
const STUN_BINDING_REQUEST: u16 = 0x0001;
const STUN_BINDING_SUCCESS: u16 = 0x0101;
const STUN_ATTR_MAPPED_ADDRESS: u16 = 0x0001;
const STUN_ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

const DISCORD_IP_DISCOVERY_LEN: usize = 74;
const DISCORD_IP_DISCOVERY_REQUEST: u16 = 0x0001;
const DISCORD_IP_DISCOVERY_RESPONSE: u16 = 0x0002;
const DISCORD_IP_DISCOVERY_PAYLOAD_LEN: u16 = 70;

/// Saf Rust RFC 5389 STUN Binding Request paketi (20 bayt) oluşturur.
pub fn build_stun_binding_request(tx_id: [u8; 12]) -> [u8; 20] {
    let mut pkt = [0_u8; 20];
    pkt[0..2].copy_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
    pkt[2..4].copy_from_slice(&0_u16.to_be_bytes());
    pkt[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    pkt[8..20].copy_from_slice(&tx_id);
    pkt
}

/// Saf Rust RFC 5389 STUN Binding Success yanıtını doğrular ve eşlenen uç noktayı çıkarır.
pub fn parse_stun_binding_response(
    buf: &[u8],
    expected_tx_id: [u8; 12],
) -> Result<Option<SocketAddr>, String> {
    if buf.len() < 20 {
        return Err("STUN yanıtı 20 bayttan kısa".to_string());
    }
    let msg_type = u16::from_be_bytes([buf[0], buf[1]]);
    if msg_type != STUN_BINDING_SUCCESS {
        return Err(format!("Beklenmeyen STUN yanıt tipi: 0x{msg_type:04x}"));
    }
    let msg_len = usize::from(u16::from_be_bytes([buf[2], buf[3]]));
    let cookie = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    if cookie != STUN_MAGIC_COOKIE {
        return Err("STUN magic cookie eşleşmedi".to_string());
    }
    if buf[8..20] != expected_tx_id {
        return Err("STUN işlem kimliği (Transaction ID) eşleşmedi".to_string());
    }

    let end = (20 + msg_len).min(buf.len());
    let mut cursor = 20;
    let mut fallback_mapped: Option<SocketAddr> = None;

    while cursor + 4 <= end {
        let attr_type = u16::from_be_bytes([buf[cursor], buf[cursor + 1]]);
        let attr_len = usize::from(u16::from_be_bytes([buf[cursor + 2], buf[cursor + 3]]));
        cursor += 4;
        if cursor + attr_len > end {
            break;
        }
        let val = &buf[cursor..cursor + attr_len];

        if attr_type == STUN_ATTR_XOR_MAPPED_ADDRESS && val.len() >= 8 && val[1] == 0x01 {
            let xport = u16::from_be_bytes([val[2], val[3]]) ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
            let xip = u32::from_be_bytes([val[4], val[5], val[6], val[7]]) ^ STUN_MAGIC_COOKIE;
            return Ok(Some(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::from(xip)),
                xport,
            )));
        } else if attr_type == STUN_ATTR_MAPPED_ADDRESS && val.len() >= 8 && val[1] == 0x01 {
            let port = u16::from_be_bytes([val[2], val[3]]);
            let ip = Ipv4Addr::new(val[4], val[5], val[6], val[7]);
            fallback_mapped = Some(SocketAddr::new(IpAddr::V4(ip), port));
        }

        // RFC 5389 öznitelikleri 4 bayt sınırına hizalanır
        let padded = (attr_len + 3) & !3;
        cursor += padded;
    }

    Ok(fallback_mapped)
}

/// 74 baytlık Discord Voice IP Discovery istek paketi oluşturur.
pub fn build_discord_ip_discovery_request(ssrc: u32) -> [u8; DISCORD_IP_DISCOVERY_LEN] {
    let mut pkt = [0_u8; DISCORD_IP_DISCOVERY_LEN];
    pkt[0..2].copy_from_slice(&DISCORD_IP_DISCOVERY_REQUEST.to_be_bytes());
    pkt[2..4].copy_from_slice(&DISCORD_IP_DISCOVERY_PAYLOAD_LEN.to_be_bytes());
    pkt[4..8].copy_from_slice(&ssrc.to_be_bytes());
    pkt
}

/// 74 baytlık Discord Voice IP Discovery yanıt paketini doğrular.
pub fn parse_discord_ip_discovery_response(buf: &[u8]) -> Result<SocketAddr, String> {
    if buf.len() < DISCORD_IP_DISCOVERY_LEN {
        return Err(format!(
            "Discord IP Discovery yanıtı beklenenden kısa ({} bayt)",
            buf.len()
        ));
    }
    let packet_type = u16::from_be_bytes([buf[0], buf[1]]);
    if packet_type != DISCORD_IP_DISCOVERY_RESPONSE {
        return Err(format!(
            "Beklenmeyen Discord IP Discovery tipi: 0x{packet_type:04x}"
        ));
    }
    let ip_slice = &buf[8..72];
    let nul_pos = ip_slice
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(ip_slice.len());
    let ip_str = std::str::from_utf8(&ip_slice[..nul_pos])
        .map_err(|_| "Yanıt IP alanı geçerli UTF-8 değil".to_string())?;
    let ip: IpAddr = ip_str
        .parse()
        .map_err(|_| format!("Yanıt IP adresi geçersiz: {ip_str}"))?;
    let port = u16::from_be_bytes([buf[72], buf[73]]);
    Ok(SocketAddr::new(ip, port))
}

/// Tek bir STUN sunucusunu DoH üzerinden (DNS engelinden izole) test eder.
pub async fn probe_stun_server(
    host: &str,
    port: u16,
    tls_config: Arc<ClientConfig>,
    max_wait: Duration,
    redact_public_ip: bool,
) -> StunProbeResult {
    let (doh_res, _) = query_doh_ipv4_direct(host, tls_config, max_wait).await;
    let Some(ip) = doh_res.ipv4_addresses.first().copied() else {
        return StunProbeResult {
            server_host: host.to_string(),
            server_port: port,
            resolved_ip: None,
            reachable: false,
            rtt_ms: None,
            mapped_endpoint_display: None,
            error: Some("STUN sunucusu DoH ile çözülemedi".to_string()),
        };
    };

    let mut tx_id = [0_u8; 12];
    if let Err(err) = getrandom::getrandom(&mut tx_id) {
        return StunProbeResult {
            server_host: host.to_string(),
            server_port: port,
            resolved_ip: Some(ip),
            reachable: false,
            rtt_ms: None,
            mapped_endpoint_display: None,
            error: Some(err.to_string()),
        };
    }

    let request = build_stun_binding_request(tx_id);
    let dest = SocketAddr::new(IpAddr::V4(ip), port);
    let started = Instant::now();

    let res = timeout(max_wait, async {
        let socket = UdpSocket::bind("0.0.0.0:0").await?;
        let attempt_timeout = Duration::from_millis(1200).min(max_wait);
        let mut buf = [0_u8; 512];

        for _attempt in 0..2 {
            socket.send_to(&request, dest).await?;
            if let Ok(Ok((n, _))) = timeout(attempt_timeout, socket.recv_from(&mut buf)).await {
                return Ok::<Vec<u8>, std::io::Error>(buf[..n].to_vec());
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "STUN UDP yanıtı zaman aşımına uğradı",
        ))
    })
    .await;

    match res {
        Ok(Ok(bytes)) => match parse_stun_binding_response(&bytes, tx_id) {
            Ok(mapped) => StunProbeResult {
                server_host: host.to_string(),
                server_port: port,
                resolved_ip: Some(ip),
                reachable: true,
                rtt_ms: Some(elapsed_ms(started)),
                mapped_endpoint_display: mapped
                    .map(|addr| format_endpoint_for_report(addr, redact_public_ip)),
                error: None,
            },
            Err(err) => StunProbeResult {
                server_host: host.to_string(),
                server_port: port,
                resolved_ip: Some(ip),
                reachable: false,
                rtt_ms: Some(elapsed_ms(started)),
                mapped_endpoint_display: None,
                error: Some(err),
            },
        },
        Ok(Err(err)) => StunProbeResult {
            server_host: host.to_string(),
            server_port: port,
            resolved_ip: Some(ip),
            reachable: false,
            rtt_ms: None,
            mapped_endpoint_display: None,
            error: Some(err.to_string()),
        },
        Err(_) => StunProbeResult {
            server_host: host.to_string(),
            server_port: port,
            resolved_ip: Some(ip),
            reachable: false,
            rtt_ms: None,
            mapped_endpoint_display: None,
            error: Some("Zaman aşımı".to_string()),
        },
    }
}

/// İsteğe bağlı canlı bir Discord ses sunucusu IP:Port hedefine 74 baytlık IP Discovery gönderir.
pub async fn probe_discord_voice_ip_discovery(
    target: SocketAddr,
    max_wait: Duration,
    redact_public_ip: bool,
) -> VoiceIpDiscoveryResult {
    let request = build_discord_ip_discovery_request(1);
    let started = Instant::now();

    let res = timeout(max_wait, async {
        let bind_addr = match (target.is_ipv6(), target.ip().is_loopback()) {
            (true, true) => "[::1]:0",
            (true, false) => "[::]:0",
            (false, true) => "127.0.0.1:0",
            (false, false) => "0.0.0.0:0",
        };
        let socket = UdpSocket::bind(bind_addr).await?;
        socket.send_to(&request, target).await?;
        let mut buf = [0_u8; 256];
        let (n, _from) = socket.recv_from(&mut buf).await?;
        Ok::<Vec<u8>, std::io::Error>(buf[..n].to_vec())
    })
    .await;

    match res {
        Ok(Ok(bytes)) => match parse_discord_ip_discovery_response(&bytes) {
            Ok(mapped) => VoiceIpDiscoveryResult {
                target,
                reachable: true,
                rtt_ms: Some(elapsed_ms(started)),
                mapped_endpoint_display: Some(format_endpoint_for_report(mapped, redact_public_ip)),
                error: None,
            },
            Err(err) => VoiceIpDiscoveryResult {
                target,
                reachable: false,
                rtt_ms: Some(elapsed_ms(started)),
                mapped_endpoint_display: None,
                error: Some(err),
            },
        },
        Ok(Err(err)) => VoiceIpDiscoveryResult {
            target,
            reachable: false,
            rtt_ms: None,
            mapped_endpoint_display: None,
            error: Some(err.to_string()),
        },
        Err(_) => VoiceIpDiscoveryResult {
            target,
            reachable: false,
            rtt_ms: None,
            mapped_endpoint_display: None,
            error: Some("Zaman aşımı".to_string()),
        },
    }
}

/// Katman 3 orkestratörü giriş parametreleri.
#[derive(Debug)]
pub struct UdpVoiceLayerInput<'a> {
    pub stun_targets: &'a [HostPortTarget],
    pub voice_signaling_targets: &'a [HostPortTarget],
    pub voice_host_override: Option<&'a str>,
    pub voice_udp_target: Option<SocketAddr>,
    pub doh_resolved_map: &'a HashMap<String, Vec<Ipv4Addr>>,
    pub tls_config: Arc<ClientConfig>,
    pub max_wait: Duration,
    pub redact_public_ip: bool,
}

/// Katman 3 orkestratörü: Genel UDP/STUN + Ses Sinyalleşme (TLS/WSS) + İsteğe Bağlı Discord UDP IP Discovery.
pub async fn run_udp_voice_layer(
    input: UdpVoiceLayerInput<'_>,
    log: &InMemoryRingLog,
) -> UdpVoiceLayerReport {
    let UdpVoiceLayerInput {
        stun_targets,
        voice_signaling_targets,
        voice_host_override,
        voice_udp_target,
        doh_resolved_map,
        tls_config,
        max_wait,
        redact_public_ip,
    } = input;

    log.info(
        DiagnosticLayer::UdpVoice,
        "Katman 3 UDP / STUN ve Ses Sinyalleşme izolasyonu başlatılıyor.",
    );

    let mut stun_probes = Vec::with_capacity(stun_targets.len());
    for target in stun_targets {
        let res = probe_stun_server(
            &target.host,
            target.port,
            Arc::clone(&tls_config),
            max_wait,
            redact_public_ip,
        )
        .await;
        log.info(
            DiagnosticLayer::UdpVoice,
            format!(
                "STUN {}:{} -> erişilebilir={}, rtt={:?} ms",
                target.host, target.port, res.reachable, res.rtt_ms
            ),
        );
        stun_probes.push(res);
    }

    let mut voice_signaling_probes = Vec::new();
    for target in voice_signaling_targets {
        let ip = doh_resolved_map
            .get(&target.host)
            .and_then(|ips| ips.first().copied())
            .map(IpAddr::V4);
        let probe = probe_target_tcp_tls(
            &target.host,
            target.port,
            ip,
            Arc::clone(&tls_config),
            max_wait,
            log,
        )
        .await;
        voice_signaling_probes.push(probe);
    }

    if let Some(custom_voice_host) = voice_host_override {
        let (doh_res, _) =
            query_doh_ipv4_direct(custom_voice_host, Arc::clone(&tls_config), max_wait).await;
        let ip = doh_res.ipv4_addresses.first().copied().map(IpAddr::V4);
        let probe = probe_target_tcp_tls(
            custom_voice_host,
            443,
            ip,
            Arc::clone(&tls_config),
            max_wait,
            log,
        )
        .await;
        voice_signaling_probes.push(probe);
    }

    let voice_ip_discovery = if let Some(udp_addr) = voice_udp_target {
        let res = probe_discord_voice_ip_discovery(udp_addr, max_wait, redact_public_ip).await;
        log.info(
            DiagnosticLayer::UdpVoice,
            format!(
                "Discord Voice IP Discovery ({udp_addr}) -> erişilebilir={}, rtt={:?} ms",
                res.reachable, res.rtt_ms
            ),
        );
        Some(res)
    } else {
        None
    };

    let general_udp_stun_ok = stun_probes.iter().any(|s| s.reachable);
    let voice_sig_blocked = voice_signaling_probes.iter().any(|p| {
        matches!(
            p.classification,
            TcpTlsClassification::DpiBlockedLocalSplitWorks
                | TcpTlsClassification::DpiBlockedStrict
                | TcpTlsClassification::HardIpOrPortBlocked
        )
    });

    let summary_tr = match (&voice_ip_discovery, general_udp_stun_ok, voice_sig_blocked) {
        (Some(disc), _, _) if !disc.reachable => {
            "Belirtilen Discord ses sunucusu UDP portuna ulaşılamadı; Aşama 4'te ses sunucusu için dinamik UDP yolu gerekecek."
                .to_string()
        }
        (Some(disc), _, _) => format!(
            "Discord ses sunucusu UDP IP Discovery doğrudan yanıt verdi ({} ms); ses akışı ek tünel gecikmesi olmadan çalışabilir.",
            disc.rtt_ms.unwrap_or(0)
        ),
        (None, true, true) => {
            "Genel UDP/STUN açık; ancak Discord ses/medya sinyalleşme (TLS/443) katmanı engelli. Çoğu ISS'te DNS + TLS sinyalleşme açıldığında ses de doğrudan çalışır."
                .to_string()
        }
        (None, true, false) => {
            "Genel UDP/STUN ve ses sinyalleşme uç noktaları erişilebilir durumda.".to_string()
        }
        (None, false, _) => {
            "Genel UDP/STUN testleri yanıt vermedi (ağ güvenlik duvarı veya ISS UDP kısıtlaması olabilir)."
                .to_string()
        }
    };

    log.info(DiagnosticLayer::UdpVoice, &summary_tr);

    UdpVoiceLayerReport {
        general_udp_stun_ok,
        stun_probes,
        voice_signaling_probes,
        voice_ip_discovery,
        summary_tr,
    }
}

fn format_endpoint_for_report(addr: SocketAddr, redact: bool) -> String {
    if !redact {
        return addr.to_string();
    }
    match addr.ip() {
        IpAddr::V4(v4) => {
            let [a, _, _, d] = v4.octets();
            format!("{a}.*.*.{d}:{} (mahremiyet için maskelendi)", addr.port())
        }
        IpAddr::V6(_) => format!("IPv6:***:{}(mahremiyet için maskelendi)", addr.port()),
    }
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stun_xor_mapped_address_roundtrip() {
        let tx_id = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let req = build_stun_binding_request(tx_id);
        assert_eq!(req.len(), 20);
        assert_eq!(&req[4..8], &STUN_MAGIC_COOKIE.to_be_bytes());

        // Sentetik STUN Binding Success yanıtı: 203.0.113.5:54321
        let ip = Ipv4Addr::new(203, 0, 113, 5);
        let port: u16 = 54321;
        let xport = port ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
        let xip = u32::from(ip) ^ STUN_MAGIC_COOKIE;

        let mut resp = Vec::new();
        resp.extend_from_slice(&STUN_BINDING_SUCCESS.to_be_bytes());
        resp.extend_from_slice(&12_u16.to_be_bytes());
        resp.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
        resp.extend_from_slice(&tx_id);
        // XOR-MAPPED-ADDRESS attribute
        resp.extend_from_slice(&STUN_ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
        resp.extend_from_slice(&8_u16.to_be_bytes());
        resp.push(0x00);
        resp.push(0x01); // IPv4
        resp.extend_from_slice(&xport.to_be_bytes());
        resp.extend_from_slice(&xip.to_be_bytes());

        let parsed = parse_stun_binding_response(&resp, tx_id);
        assert_eq!(
            parsed.ok().flatten(),
            Some(SocketAddr::new(IpAddr::V4(ip), port))
        );
    }

    #[test]
    fn discord_voice_ip_discovery_packet_build_and_parse() {
        let req = build_discord_ip_discovery_request(0x1122_3344);
        assert_eq!(req.len(), 74);
        assert_eq!(u16::from_be_bytes([req[0], req[1]]), 0x0001);
        assert_eq!(u16::from_be_bytes([req[2], req[3]]), 70);

        let mut resp = [0_u8; 74];
        resp[0..2].copy_from_slice(&DISCORD_IP_DISCOVERY_RESPONSE.to_be_bytes());
        resp[2..4].copy_from_slice(&70_u16.to_be_bytes());
        resp[8..18].copy_from_slice(b"198.51.100");
        // Tam geçerli IP yazalım: "198.51.100.7"
        resp[8..20].copy_from_slice(b"198.51.100.7");
        resp[72..74].copy_from_slice(&51234_u16.to_be_bytes());

        let parsed = parse_discord_ip_discovery_response(&resp);
        assert_eq!(
            parsed.ok(),
            Some(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)),
                51234
            ))
        );
    }

    #[tokio::test]
    async fn discord_voice_ip_discovery_loopback_end_to_end() {
        let server = UdpSocket::bind("127.0.0.1:0").await;
        assert!(server.is_ok());
        let Ok(server) = server else {
            return;
        };
        let Ok(server_addr) = server.local_addr() else {
            return;
        };

        let responder = tokio::spawn(async move {
            let mut buf = [0_u8; 128];
            if let Ok((n, peer)) = server.recv_from(&mut buf).await
                && n == 74
            {
                let mut resp = [0_u8; 74];
                resp[0..2].copy_from_slice(&DISCORD_IP_DISCOVERY_RESPONSE.to_be_bytes());
                resp[2..4].copy_from_slice(&70_u16.to_be_bytes());
                let ip_str = peer.ip().to_string();
                resp[8..8 + ip_str.len()].copy_from_slice(ip_str.as_bytes());
                resp[72..74].copy_from_slice(&peer.port().to_be_bytes());
                let _ = server.send_to(&resp, peer).await;
            }
        });

        let result =
            probe_discord_voice_ip_discovery(server_addr, Duration::from_secs(2), false).await;
        assert!(
            result.reachable,
            "Discord Voice IP Discovery loopback testi başarısız: {:?}",
            result.error
        );
        assert!(result.mapped_endpoint_display.is_some());
        let _ = responder.await;
    }
}

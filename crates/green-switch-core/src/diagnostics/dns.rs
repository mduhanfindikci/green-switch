use crate::diagnostics::types::{
    DnsClassification, DnsLayerReport, DomainDnsProbe, SingleDnsQueryResult,
};
use crate::error::CoreError;
use crate::memory_log::{DiagnosticLayer, InMemoryRingLog};
use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RData, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

const MAX_DOH_RESPONSE_BYTES: usize = 65_536;

/// Sistem DNS'ine hiç dokunmadan doğrudan IP üzerinden ulaşılan referans DoH uç noktaları.
#[derive(Debug, Clone, Copy)]
struct DohEndpoint {
    label: &'static str,
    ip: Ipv4Addr,
    host: &'static str,
    path: &'static str,
}

const DOH_ENDPOINTS: &[DohEndpoint] = &[
    DohEndpoint {
        label: "Cloudflare DoH (1.1.1.1)",
        ip: Ipv4Addr::new(1, 1, 1, 1),
        host: "cloudflare-dns.com",
        path: "/dns-query",
    },
    DohEndpoint {
        label: "Quad9 DoH (9.9.9.9)",
        ip: Ipv4Addr::new(9, 9, 9, 9),
        host: "dns.quad9.net",
        path: "/dns-query",
    },
    DohEndpoint {
        label: "Google DoH (8.8.8.8)",
        ip: Ipv4Addr::new(8, 8, 8, 8),
        host: "dns.google",
        path: "/dns-query",
    },
];

/// macOS yerleşik sistem kök sertifikalarıyla (sıfır özel Root CA) `rustls::ClientConfig` oluşturur.
pub fn build_native_tls_config() -> Result<ClientConfig, CoreError> {
    let mut root_store = RootCertStore::empty();
    let cert_result = rustls_native_certs::load_native_certs();
    let (added, _ignored) = root_store.add_parsable_certificates(cert_result.certs);
    if added == 0 {
        let detail = cert_result
            .errors
            .first()
            .map(ToString::to_string)
            .unwrap_or_else(|| "geçerli kök sertifika bulunamadı".to_string());
        return Err(CoreError::TlsRootStoreLoad(detail));
    }

    // `ring` sağlayıcısı harici CMake bağımlılığı olmadan bireysel geliştiricilerin
    // M4 Mac'te tek komutla derlemesini sağlar (standart TLS 1.3 X25519 tam desteklenir).
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|err| CoreError::TlsRootStoreLoad(err.to_string()))
        .map(|builder| {
            builder
                .with_root_certificates(root_store)
                .with_no_client_auth()
        })
}

/// Sistemin mevcut DNS çözümleyicisi (`mDNSResponder` / `getaddrinfo`) ile IPv4 sorgular.
pub async fn query_system_dns_ipv4(domain: &str, max_wait: Duration) -> SingleDnsQueryResult {
    let started = Instant::now();
    let target = (domain, 443_u16);
    match timeout(max_wait, tokio::net::lookup_host(target)).await {
        Ok(Ok(addrs)) => {
            let rtt_ms = elapsed_ms(started);
            let mut ipv4s = Vec::new();
            for addr in addrs {
                if let IpAddr::V4(v4) = addr.ip()
                    && !ipv4s.contains(&v4)
                {
                    ipv4s.push(v4);
                }
            }
            SingleDnsQueryResult {
                resolver_label: "Sistem DNS (ISS/Yönlendirici)".to_string(),
                ok: !ipv4s.is_empty(),
                ipv4_addresses: ipv4s,
                rcode: Some("NOERROR".to_string()),
                rtt_ms: Some(rtt_ms),
                error: None,
            }
        }
        Ok(Err(err)) => SingleDnsQueryResult {
            resolver_label: "Sistem DNS (ISS/Yönlendirici)".to_string(),
            ok: false,
            ipv4_addresses: Vec::new(),
            rcode: None,
            rtt_ms: Some(elapsed_ms(started)),
            error: Some(err.to_string()),
        },
        Err(_) => SingleDnsQueryResult {
            resolver_label: "Sistem DNS (ISS/Yönlendirici)".to_string(),
            ok: false,
            ipv4_addresses: Vec::new(),
            rcode: Some("TIMEOUT".to_string()),
            rtt_ms: None,
            error: Some("Zaman aşımı".to_string()),
        },
    }
}

/// Şifresiz düz UDP/53 sorgusunu doğrudan `1.1.1.1:53` adresine gönderir.
///
/// ISS şeffaf DNS müdahalesi (transparent port 53 hijacking) yapıyorsa bu yanıt
/// DoH yanıtından sapar.
pub async fn query_plain_udp53_ipv4(domain: &str, max_wait: Duration) -> SingleDnsQueryResult {
    let label = "Düz UDP/53 (1.1.1.1:53)".to_string();
    let (query_id, wire) = match build_dns_a_query_wire(domain) {
        Ok(pair) => pair,
        Err(err) => {
            return SingleDnsQueryResult {
                resolver_label: label,
                ok: false,
                ipv4_addresses: Vec::new(),
                rcode: None,
                rtt_ms: None,
                error: Some(err.to_string()),
            };
        }
    };

    let started = Instant::now();
    let result = timeout(max_wait, async {
        let socket = UdpSocket::bind("0.0.0.0:0").await?;
        let dest = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53);
        socket.connect(dest).await?;
        socket.send(&wire).await?;
        let mut buf = vec![0_u8; 4096];
        let n = socket.recv(&mut buf).await?;
        buf.truncate(n);
        Ok::<Vec<u8>, std::io::Error>(buf)
    })
    .await;

    match result {
        Ok(Ok(resp_bytes)) => {
            parse_dns_wire_into_result(label, &resp_bytes, Some(query_id), elapsed_ms(started))
        }
        Ok(Err(err)) => SingleDnsQueryResult {
            resolver_label: label,
            ok: false,
            ipv4_addresses: Vec::new(),
            rcode: None,
            rtt_ms: Some(elapsed_ms(started)),
            error: Some(err.to_string()),
        },
        Err(_) => SingleDnsQueryResult {
            resolver_label: label,
            ok: false,
            ipv4_addresses: Vec::new(),
            rcode: Some("TIMEOUT".to_string()),
            rtt_ms: None,
            error: Some("Zaman aşımı".to_string()),
        },
    }
}

/// Sistem DNS'ini kullanmadan doğrudan IP üzerinden RFC 8484 DoH sorgusu yapar.
pub async fn query_doh_ipv4_direct(
    domain: &str,
    tls_config: Arc<ClientConfig>,
    max_wait: Duration,
) -> (SingleDnsQueryResult, Option<String>) {
    let mut last_error = String::from("Tüm DoH sağlayıcıları başarısız oldu");

    for endpoint in DOH_ENDPOINTS {
        let res =
            query_single_doh_endpoint(domain, *endpoint, Arc::clone(&tls_config), max_wait).await;
        if res.ok && !res.ipv4_addresses.is_empty() {
            return (res, Some(endpoint.label.to_string()));
        }
        if let Some(err) = &res.error {
            last_error = format!("{}: {err}", endpoint.label);
        }
    }

    (
        SingleDnsQueryResult {
            resolver_label: "Şifreli DoH".to_string(),
            ok: false,
            ipv4_addresses: Vec::new(),
            rcode: None,
            rtt_ms: None,
            error: Some(last_error),
        },
        None,
    )
}

async fn query_single_doh_endpoint(
    domain: &str,
    endpoint: DohEndpoint,
    tls_config: Arc<ClientConfig>,
    max_wait: Duration,
) -> SingleDnsQueryResult {
    let label = endpoint.label.to_string();
    let (query_id, wire) = match build_dns_a_query_wire(domain) {
        Ok(pair) => pair,
        Err(err) => {
            return SingleDnsQueryResult {
                resolver_label: label,
                ok: false,
                ipv4_addresses: Vec::new(),
                rcode: None,
                rtt_ms: None,
                error: Some(err.to_string()),
            };
        }
    };

    let server_name = match ServerName::try_from(endpoint.host.to_string()) {
        Ok(name) => name,
        Err(_) => {
            return SingleDnsQueryResult {
                resolver_label: label,
                ok: false,
                ipv4_addresses: Vec::new(),
                rcode: None,
                rtt_ms: None,
                error: Some("Geçersiz DoH sunucu adı".to_string()),
            };
        }
    };

    let started = Instant::now();
    let dest = SocketAddr::new(IpAddr::V4(endpoint.ip), 443);

    let io_res = timeout(max_wait, async {
        let tcp = TcpStream::connect(dest).await?;
        let _ = tcp.set_nodelay(true);
        let connector = TlsConnector::from(tls_config);
        let mut tls = connector.connect(server_name, tcp).await?;

        let header = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            endpoint.path,
            endpoint.host,
            wire.len()
        );
        tls.write_all(header.as_bytes()).await?;
        tls.write_all(&wire).await?;
        tls.flush().await?;

        let mut raw = Vec::with_capacity(1024);
        let mut buf = [0_u8; 2048];
        loop {
            let n = tls.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            let remaining = MAX_DOH_RESPONSE_BYTES.saturating_sub(raw.len());
            if remaining == 0 {
                break;
            }
            raw.extend_from_slice(&buf[..n.min(remaining)]);
        }
        Ok::<Vec<u8>, std::io::Error>(raw)
    })
    .await;

    match io_res {
        Ok(Ok(http_bytes)) => match extract_http_body(&http_bytes) {
            Ok(dns_body) => {
                parse_dns_wire_into_result(label, &dns_body, Some(query_id), elapsed_ms(started))
            }
            Err(err) => SingleDnsQueryResult {
                resolver_label: label,
                ok: false,
                ipv4_addresses: Vec::new(),
                rcode: None,
                rtt_ms: Some(elapsed_ms(started)),
                error: Some(err),
            },
        },
        Ok(Err(err)) => SingleDnsQueryResult {
            resolver_label: label,
            ok: false,
            ipv4_addresses: Vec::new(),
            rcode: None,
            rtt_ms: Some(elapsed_ms(started)),
            error: Some(err.to_string()),
        },
        Err(_) => SingleDnsQueryResult {
            resolver_label: label,
            ok: false,
            ipv4_addresses: Vec::new(),
            rcode: Some("TIMEOUT".to_string()),
            rtt_ms: None,
            error: Some("Zaman aşımı".to_string()),
        },
    }
}

/// Katman 1 orkestratörü: Profildeki tüm alan adlarını 3 yollu DNS izolasyonu ile ölçer
/// ve Katman 2/3'te kullanılmak üzere DoH'tan alınan gerçek IP haritasını da döndürür.
pub async fn run_dns_layer(
    domains: &[String],
    tls_config: Arc<ClientConfig>,
    max_wait: Duration,
    log: &InMemoryRingLog,
) -> (DnsLayerReport, HashMap<String, Vec<Ipv4Addr>>) {
    log.info(
        DiagnosticLayer::Dns,
        format!(
            "Katman 1 DNS izolasyonu başlatılıyor ({} alan adı).",
            domains.len()
        ),
    );

    let mut join_set = tokio::task::JoinSet::new();
    for (idx, domain) in domains.iter().cloned().enumerate() {
        let cfg = Arc::clone(&tls_config);
        join_set.spawn(async move {
            let (system_dns, plain_udp53, (encrypted_doh, provider)) = tokio::join!(
                query_system_dns_ipv4(&domain, max_wait),
                query_plain_udp53_ipv4(&domain, max_wait),
                query_doh_ipv4_direct(&domain, cfg, max_wait),
            );
            (
                idx,
                domain,
                system_dns,
                plain_udp53,
                encrypted_doh,
                provider,
            )
        });
    }

    let mut ordered_results = Vec::with_capacity(domains.len());
    while let Some(joined) = join_set.join_next().await {
        if let Ok(item) = joined {
            ordered_results.push(item);
        }
    }
    ordered_results.sort_by_key(|item| item.0);

    let mut probes = Vec::with_capacity(domains.len());
    let mut doh_resolved_map = HashMap::new();
    let mut doh_provider_used: Option<String> = None;

    for (_idx, domain, system_dns, plain_udp53, encrypted_doh, provider) in ordered_results {
        if doh_provider_used.is_none() && provider.is_some() {
            doh_provider_used = provider;
        }

        if encrypted_doh.ok && !encrypted_doh.ipv4_addresses.is_empty() {
            doh_resolved_map.insert(domain.clone(), encrypted_doh.ipv4_addresses.clone());
        }

        let (classification, transparent_udp53_hijack) =
            classify_dns_probe(&system_dns, &plain_udp53, &encrypted_doh);

        log.info(
            DiagnosticLayer::Dns,
            format!(
                "{domain}: sınıf={classification:?}, sistem={:?}, udp53={:?}, doh={:?}, udp53_hijack={transparent_udp53_hijack}",
                system_dns.ipv4_addresses, plain_udp53.ipv4_addresses, encrypted_doh.ipv4_addresses
            ),
        );

        probes.push(DomainDnsProbe {
            domain,
            system_dns,
            plain_udp53,
            encrypted_doh,
            classification,
            transparent_udp53_hijack,
        });
    }

    let any_dns_blocked_or_poisoned = probes.iter().any(|p| {
        matches!(
            p.classification,
            DnsClassification::BlockedOrTimeout
                | DnsClassification::PoisonedSinkhole
                | DnsClassification::PoisonedRedirect
        )
    });

    let transparent_udp53_hijack_detected = probes.iter().any(|p| p.transparent_udp53_hijack);

    let summary_tr = if doh_provider_used.is_none() {
        "Referans şifreli DNS (DoH) sunucularına ulaşılamadı; DNS karşılaştırması eksik kaldı."
            .to_string()
    } else if any_dns_blocked_or_poisoned && transparent_udp53_hijack_detected {
        "ISS DNS engeli/zehirlenmesi ve şeffaf UDP/53 müdahalesi tespit edildi; şifreli DoH gerçek IP'leri döndürdü."
            .to_string()
    } else if any_dns_blocked_or_poisoned {
        "Sistem DNS yanıtlarında engel veya yönlendirme tespit edildi; şifreli DoH gerçek IP'leri döndürdü."
            .to_string()
    } else if transparent_udp53_hijack_detected {
        "Sistem DNS temiz görünüyor ancak şifresiz UDP/53 trafiğine şeffaf ISS müdahalesi tespit edildi."
            .to_string()
    } else {
        "Tüm kapı alan adlarında Sistem DNS yanıtları şifreli DoH ile tutarlı (DNS engeli yok)."
            .to_string()
    };

    log.info(DiagnosticLayer::Dns, &summary_tr);

    (
        DnsLayerReport {
            doh_provider_used,
            any_dns_blocked_or_poisoned,
            transparent_udp53_hijack_detected,
            probes,
            summary_tr,
        },
        doh_resolved_map,
    )
}

/// DNS yanıtlarını karşılaştırıp zehirlenme / blok / şeffaf müdahale kararını veren saf fonksiyon.
pub fn classify_dns_probe(
    system: &SingleDnsQueryResult,
    plain_udp53: &SingleDnsQueryResult,
    doh: &SingleDnsQueryResult,
) -> (DnsClassification, bool) {
    if !doh.ok || doh.ipv4_addresses.is_empty() {
        return (DnsClassification::DohUnavailable, false);
    }

    let system_class = classify_against_reference(system, &doh.ipv4_addresses);
    let udp53_class = classify_against_reference(plain_udp53, &doh.ipv4_addresses);
    let transparent_udp53_hijack = !matches!(udp53_class, DnsClassification::Clean);

    (system_class, transparent_udp53_hijack)
}

fn classify_against_reference(
    candidate: &SingleDnsQueryResult,
    reference_ips: &[Ipv4Addr],
) -> DnsClassification {
    if !candidate.ok || candidate.ipv4_addresses.is_empty() {
        return DnsClassification::BlockedOrTimeout;
    }

    if candidate
        .ipv4_addresses
        .iter()
        .any(|ip| is_non_public_ipv4(*ip))
    {
        return DnsClassification::PoisonedSinkhole;
    }

    let matches_exact_or_slash16 = candidate.ipv4_addresses.iter().any(|cand| {
        reference_ips.iter().any(|ref_ip| {
            let c = cand.octets();
            let r = ref_ip.octets();
            c[0] == r[0] && c[1] == r[1]
        })
    });

    if matches_exact_or_slash16 {
        DnsClassification::Clean
    } else {
        DnsClassification::PoisonedRedirect
    }
}

/// Özel, loopback,Unspecified, CGNAT veya ayrılmış (kamusal olmayan) IPv4 adreslerini tespit eder.
pub const fn is_non_public_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 0
        || a == 10
        || a == 127
        || (a == 100 && (b & 0b1100_0000) == 64)
        || (a == 169 && b == 254)
        || (a == 172 && (b & 0b1111_0000) == 16)
        || (a == 192 && b == 168)
        || (a == 198 && (b == 18 || b == 19))
        || a >= 224
}

/// Yalnızca genel internete ait (kamusal) IPv4 adreslerini korur; localhost, LAN, link-local,
/// CGNAT, multicast ve RFC 2544 (`198.18.0.0/15`) Fake-IP aralıklarını eler.
pub fn filter_public_ipv4(ips: Vec<Ipv4Addr>) -> Vec<Ipv4Addr> {
    ips.into_iter()
        .filter(|ip| !is_non_public_ipv4(*ip))
        .collect()
}

fn build_dns_a_query_wire(domain: &str) -> Result<(u16, Vec<u8>), CoreError> {
    let fqdn = if domain.ends_with('.') {
        domain.to_string()
    } else {
        format!("{domain}.")
    };
    let name =
        Name::from_ascii(&fqdn).map_err(|_| CoreError::InvalidDomainName(domain.to_string()))?;

    let mut id_bytes = [0_u8; 2];
    getrandom::getrandom(&mut id_bytes)
        .map_err(|err| CoreError::EntropyUnavailable(err.to_string()))?;
    let query_id = u16::from_be_bytes(id_bytes);

    let mut message = Message::new();
    message
        .set_id(query_id)
        .set_message_type(MessageType::Query)
        .set_op_code(OpCode::Query)
        .set_recursion_desired(true)
        .add_query(Query::query(name, RecordType::A));

    let wire = message
        .to_bytes()
        .map_err(|err| CoreError::InvalidDomainName(err.to_string()))?;
    Ok((query_id, wire))
}

fn parse_dns_wire_into_result(
    resolver_label: String,
    wire: &[u8],
    expected_query_id: Option<u16>,
    rtt_ms: u64,
) -> SingleDnsQueryResult {
    match Message::from_bytes(wire) {
        Ok(msg) => {
            if let Some(want_id) = expected_query_id
                && msg.id() != want_id
            {
                return SingleDnsQueryResult {
                    resolver_label,
                    ok: false,
                    ipv4_addresses: Vec::new(),
                    rcode: None,
                    rtt_ms: Some(rtt_ms),
                    error: Some(format!(
                        "DNS işlem kimliği (TXID) uyuşmadı: beklenen={want_id:#06x}, gelen={:#06x}",
                        msg.id()
                    )),
                };
            }
            let rcode = msg.response_code();
            let mut ipv4s = Vec::new();
            for answer in msg.answers() {
                if let Some(RData::A(a)) = answer.data() {
                    let ip = Ipv4Addr::from(*a);
                    if !ipv4s.contains(&ip) {
                        ipv4s.push(ip);
                    }
                }
            }
            SingleDnsQueryResult {
                resolver_label,
                ok: rcode == hickory_proto::op::ResponseCode::NoError && !ipv4s.is_empty(),
                ipv4_addresses: ipv4s,
                rcode: Some(rcode.to_string()),
                rtt_ms: Some(rtt_ms),
                error: None,
            }
        }
        Err(err) => SingleDnsQueryResult {
            resolver_label,
            ok: false,
            ipv4_addresses: Vec::new(),
            rcode: None,
            rtt_ms: Some(rtt_ms),
            error: Some(format!("DNS yanıtı ayrıştırılamadı: {err}")),
        },
    }
}

/// Minimal ve güvenli HTTP/1.1 yanıt gövde ayırıcı (Content-Length ve chunked destekli).
fn extract_http_body(raw: &[u8]) -> Result<Vec<u8>, String> {
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "Geçersiz HTTP yanıtı (başlık sonu yok)".to_string())?;

    let header_str = std::str::from_utf8(&raw[..header_end])
        .map_err(|_| "HTTP başlığı UTF-8 değil".to_string())?;
    let mut lines = header_str.lines();
    let status_line = lines
        .next()
        .ok_or_else(|| "HTTP durum satırı boş".to_string())?;
    if !status_line.contains(" 200") {
        return Err(format!("DoH HTTP hatası: {status_line}"));
    }

    let is_chunked = lines.any(|line| {
        let lower = line.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });

    let body = &raw[header_end + 4..];
    if is_chunked {
        decode_http_chunked(body)
    } else {
        Ok(body.to_vec())
    }
}

fn decode_http_chunked(mut input: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let Some(pos) = input.windows(2).position(|w| w == b"\r\n") else {
            return Err("Chunked HTTP yanıtı eksik".to_string());
        };
        let size_hex = std::str::from_utf8(&input[..pos])
            .map_err(|_| "Chunk boyutu geçersiz UTF-8".to_string())?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| format!("Chunk boyutu ayrıştırılamadı: {size_hex}"))?;
        input = &input[pos + 2..];
        if size == 0 {
            break;
        }
        if input.len() < size + 2 {
            return Err("Chunk gövdesi kesik".to_string());
        }
        out.extend_from_slice(&input[..size]);
        input = &input[size + 2..];
    }
    Ok(out)
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_res(ok: bool, ips: Vec<Ipv4Addr>) -> SingleDnsQueryResult {
        SingleDnsQueryResult {
            resolver_label: "test".to_string(),
            ok,
            ipv4_addresses: ips,
            rcode: None,
            rtt_ms: Some(10),
            error: None,
        }
    }

    #[test]
    fn detects_sinkhole_loopback_poisoning() {
        let doh = mk_res(true, vec![Ipv4Addr::new(162, 159, 135, 232)]);
        let sys = mk_res(true, vec![Ipv4Addr::new(127, 0, 0, 1)]);
        let udp = mk_res(true, vec![Ipv4Addr::new(162, 159, 136, 232)]);

        let (cls, hijack) = classify_dns_probe(&sys, &udp, &doh);
        assert_eq!(cls, DnsClassification::PoisonedSinkhole);
        assert!(!hijack);
    }

    #[test]
    fn detects_isp_redirect_and_transparent_udp53_hijack() {
        let doh = mk_res(true, vec![Ipv4Addr::new(162, 159, 135, 232)]);
        let sys = mk_res(true, vec![Ipv4Addr::new(195, 175, 39, 49)]);
        let udp = mk_res(true, vec![Ipv4Addr::new(195, 175, 39, 49)]);

        let (cls, hijack) = classify_dns_probe(&sys, &udp, &doh);
        assert_eq!(cls, DnsClassification::PoisonedRedirect);
        assert!(hijack);
    }

    #[test]
    fn accepts_anycast_same_slash16_as_clean() {
        let doh = mk_res(true, vec![Ipv4Addr::new(162, 159, 135, 232)]);
        let sys = mk_res(true, vec![Ipv4Addr::new(162, 159, 138, 232)]);
        let udp = mk_res(true, vec![Ipv4Addr::new(162, 159, 137, 232)]);

        let (cls, hijack) = classify_dns_probe(&sys, &udp, &doh);
        assert_eq!(cls, DnsClassification::Clean);
        assert!(!hijack);
    }

    #[test]
    fn detects_nxdomain_or_timeout_as_blocked() {
        let doh = mk_res(true, vec![Ipv4Addr::new(162, 159, 135, 232)]);
        let sys = mk_res(false, vec![]);
        let udp = mk_res(false, vec![]);

        let (cls, hijack) = classify_dns_probe(&sys, &udp, &doh);
        assert_eq!(cls, DnsClassification::BlockedOrTimeout);
        assert!(hijack);
    }

    #[test]
    fn extracts_chunked_and_plain_http_bodies() {
        let plain = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nabcd";
        assert_eq!(extract_http_body(plain).ok(), Some(b"abcd".to_vec()));

        let chunked =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n2\r\ncd\r\n0\r\n\r\n";
        assert_eq!(extract_http_body(chunked).ok(), Some(b"abcd".to_vec()));
    }

    #[test]
    fn rejects_mismatched_dns_transaction_id() {
        use hickory_proto::rr::Record;
        use hickory_proto::rr::rdata::A;

        let mut resp = Message::new();
        let name = Name::from_ascii("discord.com.").unwrap_or_else(|_| Name::root());
        resp.set_id(0x1234)
            .set_message_type(MessageType::Response)
            .set_response_code(hickory_proto::op::ResponseCode::NoError)
            .add_answer(Record::from_rdata(
                name,
                60,
                RData::A(A(Ipv4Addr::new(162, 159, 138, 232))),
            ));
        let wire = resp.to_bytes().unwrap_or_default();

        let bad = parse_dns_wire_into_result("test".to_string(), &wire, Some(0x9999), 5);
        assert!(
            !bad.ok && bad.ipv4_addresses.is_empty(),
            "mismatched DNS TXID must be rejected"
        );
        assert!(bad.error.is_some());

        let good = parse_dns_wire_into_result("test".to_string(), &wire, Some(0x1234), 5);
        assert!(good.ok);
        assert_eq!(good.ipv4_addresses, vec![Ipv4Addr::new(162, 159, 138, 232)]);
    }

    #[test]
    fn filter_public_ipv4_blocks_loopback_lan_link_local_and_fake_ip_range() {
        let filtered = filter_public_ipv4(vec![
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(192, 168, 1, 1),
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(172, 16, 0, 5),
            Ipv4Addr::new(169, 254, 169, 254),
            Ipv4Addr::new(100, 64, 0, 1),
            Ipv4Addr::new(198, 18, 0, 16),
            Ipv4Addr::new(198, 19, 255, 1),
            Ipv4Addr::new(224, 0, 0, 1),
            Ipv4Addr::new(162, 159, 138, 232),
        ]);
        assert_eq!(filtered, vec![Ipv4Addr::new(162, 159, 138, 232)]);
    }
}

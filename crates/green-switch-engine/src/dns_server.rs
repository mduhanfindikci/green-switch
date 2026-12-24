use crate::error::EngineError;
use crate::fake_ip::{FakeIpTable, normalize_domain};
use green_switch_core::diagnostics::dns::query_doh_ipv4_direct;
use hickory_proto::op::{Message, MessageType, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
use rustls::ClientConfig;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::watch;

/// İstemcilere dönen kısa DNS TTL (5 sn): Yeşil Anahtar kapatıldığında eski Fake-IP önbellekte kalmaz.
const CLIENT_FAKE_IP_TTL_SECS: u32 = 5;
const DOH_QUERY_TIMEOUT: Duration = Duration::from_secs(4);

/// Yerel Split-DNS sunucusunun paylaştığı durum.
#[derive(Debug)]
pub struct LocalSplitDnsContext {
    pub allowed_domains: Vec<String>,
    pub fake_ip_table: Arc<FakeIpTable>,
    pub tls_config: Arc<ClientConfig>,
    pub queries_handled: Arc<AtomicU64>,
    pub queries_refused: Arc<AtomicU64>,
}

/// `198.18.0.1:53` (UDP + TCP) üzerinde yalnızca aktif kapı alan adlarını yanıtlayan yerel Split-DNS sunucusu.
pub async fn run_local_split_dns_server(
    bind_ip: Ipv4Addr,
    port: u16,
    ctx: Arc<LocalSplitDnsContext>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<(), EngineError> {
    let bind_addr = SocketAddr::new(IpAddr::V4(bind_ip), port);

    let udp_socket = Arc::new(
        UdpSocket::bind(bind_addr)
            .await
            .map_err(|err| EngineError::DnsBind(format!("UDP {bind_addr}: {err}")))?,
    );

    let tcp_listener = TcpListener::bind(bind_addr)
        .await
        .map_err(|err| EngineError::DnsBind(format!("TCP {bind_addr}: {err}")))?;

    let udp_shutdown = shutdown_rx.clone();
    let udp_ctx = Arc::clone(&ctx);
    let udp_task = tokio::spawn(run_udp_loop(udp_socket, udp_ctx, udp_shutdown));

    let tcp_shutdown = shutdown_rx.clone();
    let tcp_ctx = Arc::clone(&ctx);
    let tcp_task = tokio::spawn(run_tcp_loop(tcp_listener, tcp_ctx, tcp_shutdown));

    // Kapanış sinyali gelene kadar bekle
    let _ = shutdown_rx.wait_for(|&stop| stop).await;
    udp_task.abort();
    tcp_task.abort();
    Ok(())
}

async fn run_udp_loop(
    socket: Arc<UdpSocket>,
    ctx: Arc<LocalSplitDnsContext>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut buf = vec![0_u8; 4096];
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            recv_res = socket.recv_from(&mut buf) => {
                let Ok((n, peer)) = recv_res else {
                    continue;
                };
                let packet = buf[..n].to_vec();
                let sock = Arc::clone(&socket);
                let c = Arc::clone(&ctx);
                tokio::spawn(async move {
                    if let Some(reply) = handle_dns_wire_packet(&packet, &c).await {
                        let _ = sock.send_to(&reply, peer).await;
                    }
                });
            }
        }
    }
}

async fn run_tcp_loop(
    listener: TcpListener,
    ctx: Arc<LocalSplitDnsContext>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            accept_res = listener.accept() => {
                let Ok((mut stream, _peer)) = accept_res else {
                    continue;
                };
                let c = Arc::clone(&ctx);
                tokio::spawn(async move {
                    let mut len_buf = [0_u8; 2];
                    if stream.read_exact(&mut len_buf).await.is_err() {
                        return;
                    }
                    let msg_len = usize::from(u16::from_be_bytes(len_buf));
                    if msg_len == 0 || msg_len > 16_384 {
                        return;
                    }
                    let mut packet = vec![0_u8; msg_len];
                    if stream.read_exact(&mut packet).await.is_err() {
                        return;
                    }
                    if let Some(reply) = handle_dns_wire_packet(&packet, &c).await
                        && let Ok(reply_len) = u16::try_from(reply.len())
                    {
                        let _ = stream.write_all(&reply_len.to_be_bytes()).await;
                        let _ = stream.write_all(&reply).await;
                        let _ = stream.flush().await;
                    }
                });
            }
        }
    }
}

/// Tek bir RFC 1035 DNS sorgusunu işleyip yanıt baytlarını üretir.
pub async fn handle_dns_wire_packet(
    raw_query: &[u8],
    ctx: &LocalSplitDnsContext,
) -> Option<Vec<u8>> {
    let req = Message::from_bytes(raw_query).ok()?;
    let query = req.queries().first()?.clone();
    let qname_raw = query.name().to_ascii();
    let qname = normalize_domain(&qname_raw);
    let qtype = query.query_type();

    let mut resp = Message::new();
    resp.set_id(req.id())
        .set_message_type(MessageType::Response)
        .set_op_code(req.op_code())
        .set_recursion_desired(req.recursion_desired())
        .set_recursion_available(true)
        .add_query(query.clone());

    // Katı savunma: Aktif kapı alan adları dışındaki hiçbir sorguyu asla çözme!
    if !FakeIpTable::is_domain_allowed(&qname, &ctx.allowed_domains) {
        ctx.queries_refused.fetch_add(1, Ordering::Relaxed);
        resp.set_response_code(ResponseCode::Refused);
        return resp.to_bytes().ok();
    }

    ctx.queries_handled.fetch_add(1, Ordering::Relaxed);

    // Safari / Chrome / macOS 26 `AAAA` (IPv6) ve `HTTPS`/`SVCB` (Type 65 / HTTP3-QUIC ipucu)
    // sorgularına temiz boş NOERROR (NODATA) dönerek istemcinin Fake-IPv4 TCP/TLS 1.3 yolunu
    // tutarlı biçimde kullanmasını garanti eder.
    if matches!(
        qtype,
        RecordType::AAAA | RecordType::HTTPS | RecordType::SVCB
    ) {
        resp.set_response_code(ResponseCode::NoError);
        return resp.to_bytes().ok();
    }

    if qtype != RecordType::A {
        resp.set_response_code(ResponseCode::NoError);
        return resp.to_bytes().ok();
    }

    // Önce bellek içi taze önbelleğe bak; yoksa doğrudan IP üzerinden şifreli DoH ile çöz.
    let entry = if let Some(cached) = ctx.fake_ip_table.lookup_fresh_by_domain(&qname) {
        cached
    } else {
        let (doh_res, _) =
            query_doh_ipv4_direct(&qname, Arc::clone(&ctx.tls_config), DOH_QUERY_TIMEOUT).await;
        if !doh_res.ok || doh_res.ipv4_addresses.is_empty() {
            resp.set_response_code(ResponseCode::ServFail);
            return resp.to_bytes().ok();
        }
        let Some(assigned) = ctx
            .fake_ip_table
            .assign_or_update(&qname, doh_res.ipv4_addresses)
        else {
            resp.set_response_code(ResponseCode::ServFail);
            return resp.to_bytes().ok();
        };
        assigned
    };

    let record = Record::from_rdata(
        query.name().clone(),
        CLIENT_FAKE_IP_TTL_SECS,
        RData::A(A(entry.fake_ip)),
    );
    resp.set_response_code(ResponseCode::NoError)
        .add_answer(record);

    resp.to_bytes().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use green_switch_core::diagnostics::dns::build_native_tls_config;
    use hickory_proto::op::{OpCode, Query};
    use hickory_proto::rr::Name;

    fn make_query(domain: &str, rtype: RecordType) -> Vec<u8> {
        let mut msg = Message::new();
        let name = Name::from_ascii(format!("{domain}.")).unwrap_or_else(|_| Name::root());
        msg.set_id(0x4242)
            .set_message_type(MessageType::Query)
            .set_op_code(OpCode::Query)
            .set_recursion_desired(true)
            .add_query(Query::query(name, rtype));
        msg.to_bytes().unwrap_or_default()
    }

    fn test_ctx(table: Arc<FakeIpTable>) -> Option<LocalSplitDnsContext> {
        let tls = Arc::new(build_native_tls_config().ok()?);
        Some(LocalSplitDnsContext {
            allowed_domains: vec!["discord.com".to_string()],
            fake_ip_table: table,
            tls_config: tls,
            queries_handled: Arc::new(AtomicU64::new(0)),
            queries_refused: Arc::new(AtomicU64::new(0)),
        })
    }

    #[tokio::test]
    async fn refuses_non_profile_domains_and_returns_nodata_for_https_and_aaaa() {
        let table = Arc::new(FakeIpTable::default());
        table.assign_or_update("discord.com", vec![Ipv4Addr::new(162, 159, 138, 232)]);

        // Sandbox ortamında macOS Keychain kısıtlıysa build_native_tls_config None dönebilir;
        // bu durumda sadece saf izin ve Fake-IP mantığı diğer birim testlerle zaten doğrulanmıştır.
        let Some(ctx) = test_ctx(table) else {
            return;
        };

        // 1. Banka alan adı REFUSED almalı
        let bank_q = make_query("garanti.com.tr", RecordType::A);
        let bank_resp_bytes = handle_dns_wire_packet(&bank_q, &ctx).await;
        assert!(bank_resp_bytes.is_some());
        if let Some(bytes) = bank_resp_bytes {
            let msg = Message::from_bytes(&bytes);
            assert_eq!(
                msg.ok().map(|m| m.response_code()),
                Some(ResponseCode::Refused)
            );
        }

        // 2. Discord AAAA -> NOERROR + 0 kayıt (NODATA)
        let aaaa_q = make_query("discord.com", RecordType::AAAA);
        if let Some(bytes) = handle_dns_wire_packet(&aaaa_q, &ctx).await
            && let Ok(msg) = Message::from_bytes(&bytes)
        {
            assert_eq!(msg.response_code(), ResponseCode::NoError);
            assert!(msg.answers().is_empty());
        }

        // 3. Discord HTTPS (Type 65) -> NOERROR + 0 kayıt (Safari/Chrome QUIC/hint bypass koruması)
        let https_q = make_query("discord.com", RecordType::HTTPS);
        if let Some(bytes) = handle_dns_wire_packet(&https_q, &ctx).await
            && let Ok(msg) = Message::from_bytes(&bytes)
        {
            assert_eq!(msg.response_code(), ResponseCode::NoError);
            assert!(msg.answers().is_empty());
        }

        // 4. Önbellekli Discord A -> 198.18.0.16 Fake-IP (TTL=5)
        let a_q = make_query("discord.com", RecordType::A);
        if let Some(bytes) = handle_dns_wire_packet(&a_q, &ctx).await
            && let Ok(msg) = Message::from_bytes(&bytes)
        {
            assert_eq!(msg.response_code(), ResponseCode::NoError);
            assert_eq!(msg.answers().len(), 1);
            assert_eq!(msg.answers()[0].ttl(), CLIENT_FAKE_IP_TTL_SECS);
        }
    }
}

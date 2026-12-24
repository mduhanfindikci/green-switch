use crate::error::EngineError;
use crate::fake_ip::{FakeIpEntry, FakeIpLookup, FakeIpTable, normalize_domain};
use green_switch_core::diagnostics::dns::{filter_public_ipv4, query_doh_ipv4_direct};
use hickory_proto::op::{Message, MessageType, ResponseCode};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
use rustls::ClientConfig;
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{Semaphore, watch};

/// İstemcilere dönen kısa DNS TTL (5 sn): Green Switch kapatıldığında eski Fake-IP önbellekte kalmaz.
const CLIENT_FAKE_IP_TTL_SECS: u32 = 5;
const DOH_QUERY_TIMEOUT: Duration = Duration::from_secs(4);
/// Arka plan stale-while-revalidate DoH yenilemeleri için üst sınır (B4).
pub const MAX_CONCURRENT_BG_REFRESHES: usize = 8;
/// Yerel DNS UDP/TCP dinleyicisi eşzamanlı görev üst sınırı (Faz 3).
const MAX_IN_FLIGHT_DNS_QUERIES: usize = 64;
const TCP_DNS_IO_TIMEOUT: Duration = Duration::from_secs(3);
/// Varsayılan resolver yapılandırma kimliği (singleflight anahtar bileşeni).
pub const DEFAULT_RESOLVER_PROFILE: &str = "doh-direct-cf-google-v1";

/// Eşzamanlı DoH sorgu birleştirme (singleflight) anahtarı (B4).
///
/// Anahtar bileşenleri:
/// - `normalized_domain` (küçük harf, sondaki noktasız)
/// - `qtype` (`A=1`, `AAAA=28`, ... — böylece A ve AAAA asla birleşmez)
/// - `qclass` (`IN=1`, ...)
/// - `resolver_profile` (farklı resolver ayarları ayrı kalır)
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DohFlightKey {
    pub normalized_domain: String,
    pub qtype: u16,
    pub qclass: u16,
    pub resolver_profile: String,
}

impl DohFlightKey {
    pub fn new(domain: &str, qtype: RecordType, qclass: u16, resolver_profile: &str) -> Self {
        Self {
            normalized_domain: normalize_domain(domain),
            qtype: u16::from(qtype),
            qclass,
            resolver_profile: resolver_profile.to_string(),
        }
    }
}

/// Soyutlanmış upstream DoH çözümleyici geri çağrımı (testlerde deterministik mock enjekte edilir).
pub type UpstreamDohFn = Arc<
    dyn Fn(DohFlightKey) -> Pin<Box<dyn Future<Output = Result<Vec<Ipv4Addr>, String>> + Send>>
        + Send
        + Sync,
>;

type FlightOutcome = Result<Vec<Ipv4Addr>, String>;
type InFlightMap = HashMap<DohFlightKey, watch::Receiver<Option<FlightOutcome>>>;

/// Eşzamanlı DoH singleflight + sınırlı, iptal edilebilir stale-while-revalidate yöneticisi (B4).
pub struct DohCoalescer {
    in_flight: Arc<StdMutex<InFlightMap>>,
    bg_refresh_keys: Arc<StdMutex<HashSet<DohFlightKey>>>,
    bg_refresh_slots: Arc<Semaphore>,
    upstream: UpstreamDohFn,
    resolver_profile: String,
    shutdown_rx: watch::Receiver<bool>,
}

impl std::fmt::Debug for DohCoalescer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let inflight_count = self.in_flight.lock().map(|g| g.len()).unwrap_or(0);
        f.debug_struct("DohCoalescer")
            .field("resolver_profile", &self.resolver_profile)
            .field("in_flight_count", &inflight_count)
            .field(
                "bg_refresh_available",
                &self.bg_refresh_slots.available_permits(),
            )
            .finish()
    }
}

/// Lider görev iptal edilirse `in_flight` girişini temizleyen RAII koruyucusu.
struct FlightCleanupGuard {
    map: Arc<StdMutex<InFlightMap>>,
    key: DohFlightKey,
    active: bool,
}

impl Drop for FlightCleanupGuard {
    fn drop(&mut self) {
        if self.active
            && let Ok(mut guard) = self.map.lock()
        {
            guard.remove(&self.key);
        }
    }
}

impl DohCoalescer {
    /// Üretim DoH çözümleyicisi (`query_doh_ipv4_direct` üzerinden Cloudflare/Google DoH).
    pub fn production(tls_config: Arc<ClientConfig>, shutdown_rx: watch::Receiver<bool>) -> Self {
        let upstream: UpstreamDohFn = Arc::new(move |key: DohFlightKey| {
            let tls = Arc::clone(&tls_config);
            Box::pin(async move {
                let (res, _) =
                    query_doh_ipv4_direct(&key.normalized_domain, tls, DOH_QUERY_TIMEOUT).await;
                if res.ok && !res.ipv4_addresses.is_empty() {
                    let public_ips = filter_public_ipv4(res.ipv4_addresses);
                    if public_ips.is_empty() {
                        Err("DoH returned only non-public/bogon IPv4 addresses".to_string())
                    } else {
                        Ok(public_ips)
                    }
                } else {
                    Err(res
                        .error
                        .unwrap_or_else(|| "DoH returned no IPv4 addresses".to_string()))
                }
            })
        });
        Self::with_upstream(
            upstream,
            DEFAULT_RESOLVER_PROFILE.to_string(),
            MAX_CONCURRENT_BG_REFRESHES,
            shutdown_rx,
        )
    }

    /// Testler veya özel resolver profilleri için yapılandırılabilir `DohCoalescer`.
    pub fn with_upstream(
        upstream: UpstreamDohFn,
        resolver_profile: String,
        max_bg_refreshes: usize,
        shutdown_rx: watch::Receiver<bool>,
    ) -> Self {
        Self {
            in_flight: Arc::new(StdMutex::new(HashMap::new())),
            bg_refresh_keys: Arc::new(StdMutex::new(HashSet::new())),
            bg_refresh_slots: Arc::new(Semaphore::new(max_bg_refreshes.max(1))),
            upstream,
            resolver_profile,
            shutdown_rx,
        }
    }

    pub fn resolver_profile(&self) -> &str {
        &self.resolver_profile
    }

    /// Eşzamanlı aynı `DohFlightKey` sorgularını tek bir upstream DoH isteğinde birleştirir.
    pub async fn resolve_coalesced(
        &self,
        key: DohFlightKey,
        fake_ip_table: Option<&FakeIpTable>,
    ) -> FlightOutcome {
        // Kilit yalnızca bellek içi HashMap kontrol/ekleme süresince tutulur (asla `.await` boyunca değil).
        let maybe_follower: Option<watch::Receiver<Option<FlightOutcome>>>;
        let leader_tx: Option<watch::Sender<Option<FlightOutcome>>>;
        {
            let mut guard = self.in_flight.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(existing_rx) = guard.get(&key) {
                maybe_follower = Some(existing_rx.clone());
                leader_tx = None;
            } else {
                let (tx, rx) = watch::channel::<Option<FlightOutcome>>(None);
                guard.insert(key.clone(), rx);
                maybe_follower = None;
                leader_tx = Some(tx);
            }
        }

        if let Some(mut follower_rx) = maybe_follower {
            let mut shutdown = self.shutdown_rx.clone();
            let outcome = tokio::select! {
                biased;
                _ = wait_shutdown(&mut shutdown) => Err("DNS resolver shutting down".to_string()),
                res = follower_rx.wait_for(|v| v.is_some()) => match res {
                    Ok(v) => v.clone().unwrap_or_else(|| Err("empty singleflight result".to_string())),
                    Err(_) => Err("singleflight leader canceled".to_string()),
                }
            };
            return outcome;
        }

        // Lider dalı: RAII guard iptalde/hata durumunda haritayı temizler.
        let mut cleanup = FlightCleanupGuard {
            map: Arc::clone(&self.in_flight),
            key: key.clone(),
            active: true,
        };
        let mut shutdown = self.shutdown_rx.clone();
        let outcome = tokio::select! {
            biased;
            _ = wait_shutdown(&mut shutdown) => Err("DNS resolver shutting down".to_string()),
            res = (self.upstream)(key.clone()) => res,
        };

        if let Ok(ref ips) = outcome
            && key.qtype == u16::from(RecordType::A)
            && let Some(table) = fake_ip_table
        {
            let _ = table.assign_or_update(&key.normalized_domain, ips.clone());
        }

        {
            let mut guard = self.in_flight.lock().unwrap_or_else(|e| e.into_inner());
            guard.remove(&key);
            cleanup.active = false;
        }
        if let Some(tx) = leader_tx {
            let _ = tx.send(Some(outcome.clone()));
        }
        outcome
    }

    /// Stale kayıt sunulduktan sonra sınırlı ve iptal edilebilir arka plan yenilemesi tetikler.
    /// Aynı `key` için halihazırda yenileme varsa veya bütçe doluysa yeni görev açmaz.
    pub fn maybe_spawn_background_refresh(
        self: &Arc<Self>,
        key: DohFlightKey,
        fake_ip_table: Arc<FakeIpTable>,
    ) -> bool {
        if *self.shutdown_rx.borrow() {
            return false;
        }
        // Zaten aktif bir singleflight veya planlanmış arka plan yenilemesi varsa yeni task açma.
        {
            let guard = self.in_flight.lock().unwrap_or_else(|e| e.into_inner());
            if guard.contains_key(&key) {
                return false;
            }
        }
        {
            let mut bg_guard = self
                .bg_refresh_keys
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if !bg_guard.insert(key.clone()) {
                return false;
            }
        }
        let Ok(permit) = Arc::clone(&self.bg_refresh_slots).try_acquire_owned() else {
            let mut bg_guard = self
                .bg_refresh_keys
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            bg_guard.remove(&key);
            return false;
        };

        struct BgKeyGuard {
            set: Arc<StdMutex<HashSet<DohFlightKey>>>,
            key: DohFlightKey,
        }
        impl Drop for BgKeyGuard {
            fn drop(&mut self) {
                if let Ok(mut g) = self.set.lock() {
                    g.remove(&self.key);
                }
            }
        }

        let coalescer = Arc::clone(self);
        let bg_guard = BgKeyGuard {
            set: Arc::clone(&self.bg_refresh_keys),
            key: key.clone(),
        };
        tokio::spawn(async move {
            let _permit = permit;
            let _key_guard = bg_guard;
            let _ = coalescer.resolve_coalesced(key, Some(&fake_ip_table)).await;
        });
        true
    }
}

async fn wait_shutdown(rx: &mut watch::Receiver<bool>) {
    if rx.wait_for(|&stop| stop).await.is_err() {
        std::future::pending::<()>().await;
    }
}

/// Yerel Split-DNS sunucusunun paylaştığı durum.
#[derive(Debug)]
pub struct LocalSplitDnsContext {
    pub allowed_domains: Vec<String>,
    pub fake_ip_table: Arc<FakeIpTable>,
    pub coalescer: Arc<DohCoalescer>,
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
    let slots = Arc::new(Semaphore::new(MAX_IN_FLIGHT_DNS_QUERIES));
    let mut tasks: tokio::task::JoinSet<()> = tokio::task::JoinSet::new();
    loop {
        while tasks.try_join_next().is_some() {}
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
                let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
                    continue;
                };
                let packet = buf[..n].to_vec();
                let sock = Arc::clone(&socket);
                let c = Arc::clone(&ctx);
                tasks.spawn(async move {
                    let _permit = permit;
                    if let Some(reply) = handle_dns_wire_packet(&packet, &c).await {
                        let _ = sock.send_to(&reply, peer).await;
                    }
                });
            }
        }
    }
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
}

async fn run_tcp_loop(
    listener: TcpListener,
    ctx: Arc<LocalSplitDnsContext>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let slots = Arc::new(Semaphore::new(MAX_IN_FLIGHT_DNS_QUERIES));
    let mut tasks: tokio::task::JoinSet<()> = tokio::task::JoinSet::new();
    loop {
        while tasks.try_join_next().is_some() {}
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
                let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let c = Arc::clone(&ctx);
                tasks.spawn(async move {
                    let _permit = permit;
                    let mut len_buf = [0_u8; 2];
                    if tokio::time::timeout(TCP_DNS_IO_TIMEOUT, stream.read_exact(&mut len_buf))
                        .await
                        .ok()
                        .and_then(Result::ok)
                        .is_none()
                    {
                        return;
                    }
                    let msg_len = usize::from(u16::from_be_bytes(len_buf));
                    if msg_len == 0 || msg_len > 16_384 {
                        return;
                    }
                    let mut packet = vec![0_u8; msg_len];
                    if tokio::time::timeout(TCP_DNS_IO_TIMEOUT, stream.read_exact(&mut packet))
                        .await
                        .ok()
                        .and_then(Result::ok)
                        .is_none()
                    {
                        return;
                    }
                    if let Some(reply) = handle_dns_wire_packet(&packet, &c).await
                        && let Ok(reply_len) = u16::try_from(reply.len())
                    {
                        let _ = tokio::time::timeout(TCP_DNS_IO_TIMEOUT, async {
                            stream.write_all(&reply_len.to_be_bytes()).await?;
                            stream.write_all(&reply).await?;
                            stream.flush().await
                        })
                        .await;
                    }
                });
            }
        }
    }
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
}

/// Tek bir RFC 1035 DNS sorgusunu işleyip yanıt baytlarını üretir (B4 SWR + Singleflight).
pub async fn handle_dns_wire_packet(
    raw_query: &[u8],
    ctx: &LocalSplitDnsContext,
) -> Option<Vec<u8>> {
    let req = Message::from_bytes(raw_query).ok()?;
    let query = req.queries().first()?.clone();
    let qname_raw = query.name().to_ascii();
    let qname = normalize_domain(&qname_raw);
    let qtype = query.query_type();
    let qclass = u16::from(query.query_class());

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

    // Safari / Chrome / macOS `AAAA` (IPv6) ve `HTTPS`/`SVCB` (Type 65 / HTTP3-QUIC ipucu)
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

    let flight_key = DohFlightKey::new(&qname, qtype, qclass, ctx.coalescer.resolver_profile());

    let entry: FakeIpEntry = match ctx.fake_ip_table.lookup_cache_state_by_domain(&qname) {
        FakeIpLookup::Fresh(cached) => cached,
        FakeIpLookup::Stale(stale) => {
            // Sınırlı stale-while-revalidate (B4): istemciye hemen stale Fake-IP dön,
            // arka planda tekil, sınırlı ve iptal edilebilir yenileme başlat.
            ctx.coalescer
                .maybe_spawn_background_refresh(flight_key, Arc::clone(&ctx.fake_ip_table));
            stale
        }
        FakeIpLookup::ExpiredOrMissing => {
            // Eşzamanlı aynı DoH sorgularını tek upstream isteğinde birleştir (singleflight).
            let Ok(ips) = ctx
                .coalescer
                .resolve_coalesced(flight_key, Some(&ctx.fake_ip_table))
                .await
            else {
                resp.set_response_code(ResponseCode::ServFail);
                return resp.to_bytes().ok();
            };
            let Some(assigned) = ctx.fake_ip_table.assign_or_update(&qname, ips) else {
                resp.set_response_code(ResponseCode::ServFail);
                return resp.to_bytes().ok();
            };
            assigned
        }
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
    use hickory_proto::op::{OpCode, Query};
    use hickory_proto::rr::Name;
    use std::sync::atomic::AtomicUsize;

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

    fn mock_ctx(
        table: Arc<FakeIpTable>,
        upstream: UpstreamDohFn,
        shutdown_rx: watch::Receiver<bool>,
    ) -> LocalSplitDnsContext {
        LocalSplitDnsContext {
            allowed_domains: vec!["discord.com".to_string()],
            fake_ip_table: table,
            coalescer: Arc::new(DohCoalescer::with_upstream(
                upstream,
                "test-resolver-v1".to_string(),
                MAX_CONCURRENT_BG_REFRESHES,
                shutdown_rx,
            )),
            queries_handled: Arc::new(AtomicU64::new(0)),
            queries_refused: Arc::new(AtomicU64::new(0)),
        }
    }

    #[tokio::test]
    async fn refuses_non_profile_domains_and_returns_nodata_for_https_and_aaaa() {
        let table = Arc::new(FakeIpTable::default());
        table.assign_or_update("discord.com", vec![Ipv4Addr::new(162, 159, 138, 232)]);
        let (_tx, rx) = watch::channel(false);
        let upstream: UpstreamDohFn =
            Arc::new(|_| Box::pin(async { Ok(vec![Ipv4Addr::new(162, 159, 138, 232)]) }));
        let ctx = mock_ctx(table, upstream, rx);

        // 1. Banka alan adı REFUSED almalı (Keychain gerektirmeden HER ortamda kesin çalışır!)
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
        let aaaa_bytes = handle_dns_wire_packet(&aaaa_q, &ctx).await;
        assert!(aaaa_bytes.is_some());
        if let Some(bytes) = aaaa_bytes
            && let Ok(msg) = Message::from_bytes(&bytes)
        {
            assert_eq!(msg.response_code(), ResponseCode::NoError);
            assert!(msg.answers().is_empty());
        }

        // 3. Discord HTTPS (Type 65) -> NOERROR + 0 kayıt
        let https_q = make_query("discord.com", RecordType::HTTPS);
        let https_bytes = handle_dns_wire_packet(&https_q, &ctx).await;
        assert!(https_bytes.is_some());
        if let Some(bytes) = https_bytes
            && let Ok(msg) = Message::from_bytes(&bytes)
        {
            assert_eq!(msg.response_code(), ResponseCode::NoError);
            assert!(msg.answers().is_empty());
        }

        // 4. Önbellekli Discord A -> 198.18.0.16 Fake-IP (TTL=5)
        let a_q = make_query("discord.com", RecordType::A);
        let a_bytes = handle_dns_wire_packet(&a_q, &ctx).await;
        assert!(a_bytes.is_some());
        if let Some(bytes) = a_bytes
            && let Ok(msg) = Message::from_bytes(&bytes)
        {
            assert_eq!(msg.response_code(), ResponseCode::NoError);
            assert_eq!(msg.answers().len(), 1);
            assert_eq!(msg.answers()[0].ttl(), CLIENT_FAKE_IP_TTL_SECS);
        }
    }

    #[tokio::test]
    async fn b4_singleflight_coalesces_concurrent_identical_queries_and_keeps_a_aaaa_separate() {
        let calls_total = Arc::new(AtomicUsize::new(0));
        let calls_a = Arc::new(AtomicUsize::new(0));
        let calls_aaaa = Arc::new(AtomicUsize::new(0));

        let upstream: UpstreamDohFn = {
            let ct = Arc::clone(&calls_total);
            let ca = Arc::clone(&calls_a);
            let caaaa = Arc::clone(&calls_aaaa);
            Arc::new(move |key: DohFlightKey| {
                let ct = Arc::clone(&ct);
                let ca = Arc::clone(&ca);
                let caaaa = Arc::clone(&caaaa);
                Box::pin(async move {
                    ct.fetch_add(1, Ordering::SeqCst);
                    if key.qtype == u16::from(RecordType::A) {
                        ca.fetch_add(1, Ordering::SeqCst);
                    } else if key.qtype == u16::from(RecordType::AAAA) {
                        caaaa.fetch_add(1, Ordering::SeqCst);
                    }
                    tokio::time::sleep(Duration::from_millis(40)).await;
                    Ok(vec![Ipv4Addr::new(162, 159, 138, 232)])
                })
            })
        };

        let (_tx, rx) = watch::channel(false);
        let coalescer = Arc::new(DohCoalescer::with_upstream(
            upstream,
            "resolver-a".to_string(),
            MAX_CONCURRENT_BG_REFRESHES,
            rx,
        ));

        // 16 eşzamanlı aynı `A` (farklı büyük/küçük harfle normalize edilecek) + 4 eşzamanlı `AAAA`
        let mut tasks = Vec::new();
        for i in 0..16 {
            let c = Arc::clone(&coalescer);
            let dom = if i % 2 == 0 {
                "Discord.COM."
            } else {
                "discord.com"
            };
            let key = DohFlightKey::new(dom, RecordType::A, 1, "resolver-a");
            tasks.push(tokio::spawn(
                async move { c.resolve_coalesced(key, None).await },
            ));
        }
        for _ in 0..4 {
            let c = Arc::clone(&coalescer);
            let key = DohFlightKey::new("discord.com", RecordType::AAAA, 1, "resolver-a");
            tasks.push(tokio::spawn(
                async move { c.resolve_coalesced(key, None).await },
            ));
        }

        for t in tasks {
            let res = t.await;
            assert!(matches!(res, Ok(Ok(_))));
        }

        // 16 eşzamanlı A -> YALNIZCA 1 DoH çağrısı; 4 eşzamanlı AAAA -> AYRI 1 DoH çağrısı!
        assert_eq!(
            calls_a.load(Ordering::SeqCst),
            1,
            "16 concurrent A queries must coalesce into 1 upstream DoH request"
        );
        assert_eq!(
            calls_aaaa.load(Ordering::SeqCst),
            1,
            "AAAA queries must stay separate from A queries and coalesce among themselves"
        );
        assert_eq!(calls_total.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn b4_ttl_stale_while_revalidate_refresh_dedup_max_stale_and_doh_error() {
        let upstream_calls = Arc::new(AtomicUsize::new(0));
        let ip_seq = Arc::new(AtomicUsize::new(1));
        let fail_next = Arc::new(std::sync::atomic::AtomicBool::new(false));

        let upstream: UpstreamDohFn = {
            let calls = Arc::clone(&upstream_calls);
            let seq = Arc::clone(&ip_seq);
            let fail = Arc::clone(&fail_next);
            Arc::new(move |_key: DohFlightKey| {
                let calls = Arc::clone(&calls);
                let seq = Arc::clone(&seq);
                let fail = Arc::clone(&fail);
                Box::pin(async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(35)).await;
                    if fail.load(Ordering::SeqCst) {
                        return Err("simulated DoH outage".to_string());
                    }
                    let octet = u8::try_from(seq.fetch_add(1, Ordering::SeqCst)).unwrap_or(99);
                    Ok(vec![Ipv4Addr::new(162, 159, 138, octet)])
                })
            })
        };

        // TTL = 50 ms, max_stale = 140 ms (toplam 190 ms sonra artık bayat da sunulamaz)
        let table = Arc::new(FakeIpTable::new_with_stale(
            Duration::from_millis(50),
            Duration::from_millis(140),
        ));
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let ctx = Arc::new(mock_ctx(Arc::clone(&table), upstream, shutdown_rx));
        let q = make_query("discord.com", RecordType::A);

        // 1. Cold miss: 1 DoH çağrısı yapar, 162.159.138.1 kaydeder
        let r1 = handle_dns_wire_packet(&q, &ctx).await;
        assert!(r1.is_some());
        assert_eq!(upstream_calls.load(Ordering::SeqCst), 1);

        // 2. TTL içi taze sorgu: 0 yeni DoH çağrısı!
        let r2 = handle_dns_wire_packet(&q, &ctx).await;
        assert!(r2.is_some());
        assert_eq!(upstream_calls.load(Ordering::SeqCst), 1);

        // 3. TTL doldu ama max-stale içinde (65 ms): 5 eşzamanlı sorgu ANINDA stale yanıt almalı
        //    ve yenileme çakışması olmadan arka planda YALNIZCA 1 yenileme tetiklenmeli!
        tokio::time::sleep(Duration::from_millis(65)).await;
        let t_swr = std::time::Instant::now();
        let mut swr_tasks = Vec::new();
        for _ in 0..5 {
            let c = Arc::clone(&ctx);
            let qb = q.clone();
            swr_tasks.push(tokio::spawn(async move {
                handle_dns_wire_packet(&qb, &c).await
            }));
        }
        for t in swr_tasks {
            let resp = t.await.ok().flatten();
            assert!(resp.is_some());
        }
        // SWR anında dönmeli (< 25 ms, upstream 35 ms sürmesine rağmen bloklanmadı!)
        assert!(
            t_swr.elapsed() < Duration::from_millis(25),
            "stale-while-revalidate must return immediately without blocking on 35ms DoH"
        );
        // Arka plan yenilemesinin tamamlanmasını bekle -> tam +1 çağrı (toplam 2) ve yeni IP (.2)!
        tokio::time::sleep(Duration::from_millis(55)).await;
        assert_eq!(
            upstream_calls.load(Ordering::SeqCst),
            2,
            "concurrent stale hits must trigger at most 1 background refresh (no refresh collision)"
        );
        assert_eq!(
            table
                .lookup_fresh_by_domain("discord.com")
                .map(|e| e.real_ips),
            Some(vec![Ipv4Addr::new(162, 159, 138, 2)])
        );

        // 4. max-stale aşımı (210 ms) + DoH hatası -> stale sunulmamalı, SERVFAIL dönmeli!
        fail_next.store(true, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(210)).await;
        let expired_resp = handle_dns_wire_packet(&q, &ctx).await;
        assert!(expired_resp.is_some());
        if let Some(bytes) = expired_resp
            && let Ok(msg) = Message::from_bytes(&bytes)
        {
            assert_eq!(
                msg.response_code(),
                ResponseCode::ServFail,
                "after max-stale expires and DoH fails, server must return SERVFAIL"
            );
        }

        // 5. İptal edilebilirlik: shutdown sinyali aktifken yeni arka plan yenilemesi başlatılmaz
        let _ = shutdown_tx.send(true);
        let key = DohFlightKey::new("discord.com", RecordType::A, 1, "test-resolver-v1");
        assert!(
            !ctx.coalescer
                .maybe_spawn_background_refresh(key, Arc::clone(&table)),
            "background refreshes must be canceled/blocked after shutdown signal"
        );
    }

    #[tokio::test]
    async fn doh_returning_private_or_loopback_ip_fails_closed_with_servfail() {
        let table = Arc::new(FakeIpTable::default());
        let (_tx, rx) = watch::channel(false);
        let poisoned_upstream: UpstreamDohFn = Arc::new(|_| {
            Box::pin(async {
                Ok(vec![
                    Ipv4Addr::new(127, 0, 0, 1),
                    Ipv4Addr::new(192, 168, 1, 1),
                    Ipv4Addr::new(198, 18, 0, 16),
                ])
            })
        });
        let ctx = mock_ctx(Arc::clone(&table), poisoned_upstream, rx);

        let q = make_query("discord.com", RecordType::A);
        let resp = handle_dns_wire_packet(&q, &ctx).await;
        assert!(resp.is_some());
        if let Some(bytes) = resp
            && let Ok(msg) = Message::from_bytes(&bytes)
        {
            assert_eq!(
                msg.response_code(),
                ResponseCode::ServFail,
                "non-public/self-loop upstream IPs must fail closed with SERVFAIL"
            );
            assert!(msg.answers().is_empty());
        }
        assert!(table.is_empty());
    }
}

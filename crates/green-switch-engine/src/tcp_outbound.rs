use green_switch_core::diagnostics::tcp_tls::plan_client_hello_chunks;
use green_switch_core::diagnostics::types::ClientHelloSplitMode;
use smoltcp::iface::SocketHandle;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio::time::timeout;

/// RFC 8446 azami TLS plaintext kayıt boyutu (5 bayt başlık + 16 KiB gövde).
/// Post-Quantum X25519MLKEM768 ClientHello (~1.7 KiB) kayıtlarını eksiksiz toplar.
const MAX_TLS_CLIENT_HELLO_BYTES: usize = 5 + 16_384;
const OUTBOUND_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// RFC 8305 tarzı bağlantı yarışı aralığı (B5): ilk aday 250 ms içinde bağlanmazsa sıradaki aday yarışa başlar.
pub const CONNECT_STAGGER_DELAY: Duration = Duration::from_millis(250);
const MAX_CONNECT_CANDIDATES: usize = 8;
const CLIENT_HELLO_GATHER_TIMEOUT: Duration = Duration::from_millis(600);
const INTER_RECORD_DELAY: Duration = Duration::from_millis(8);

/// Bağlantı başına azami `pending_downlink` bellek bütçesi (1 MiB — B1).
pub const DOWNLINK_BUDGET_BYTES: usize = 1_048_576;

/// Tek seferde dış TCP soketinden okunacak azami dilim (16 KiB).
/// `DOWNLINK_READ_CHUNK_BYTES <= DOWNLINK_BUDGET_BYTES` değişmezi tek chunk'ın bütçeyi
/// aşıp deadlock oluşturmasını derleme zamanında imkânsız kılar.
pub const DOWNLINK_READ_CHUNK_BYTES: usize = 16_384;

const _: () = assert!(DOWNLINK_READ_CHUNK_BYTES <= DOWNLINK_BUDGET_BYTES);

/// Dış TCP görevinden `smoltcp` tünel döngüsüne dönen olaylar.
#[derive(Debug)]
pub enum DownlinkEvent {
    Data {
        handle: SocketHandle,
        bytes: Vec<u8>,
        /// Byte-bazlı geri basınç izni: YALNIZCA `smoltcp` baytları kabul ettiğinde
        /// (veya bağlantı kapandığında) serbest bırakılır.
        permit: OwnedSemaphorePermit,
    },
    Eof {
        handle: SocketHandle,
    },
    Abort {
        handle: SocketHandle,
    },
}

/// Dış TCP bağlantısı parametreleri.
#[derive(Debug)]
pub struct OutboundTcpParams {
    pub handle: SocketHandle,
    pub domain: String,
    pub real_ips: Vec<Ipv4Addr>,
    pub dst_port: u16,
    pub split_mode: ClientHelloSplitMode,
    pub bytes_uplink: Arc<AtomicU64>,
    pub bytes_downlink: Arc<AtomicU64>,
    /// Bağlantı başına byte-bazlı indirme bütçesi semaforu (`DOWNLINK_BUDGET_BYTES`).
    pub downlink_budget: Arc<Semaphore>,
}

/// Sıfır-MITM dış TCP köprüsü (B1 yapısal eşzamanlılık + byte-bazlı geri basınç):
/// 1. Gerçek Discord IP'sine (doğrudan `en0` üzerinden) bağlanır.
/// 2. İstemciden gelen ilk TLS `ClientHello` kaydını (ML-KEM büyük kayıtları dahil) eksiksiz toplar.
/// 3. Hiç şifre çözmeden yalnızca RFC 8446 TLS kayıt parçalamasıyla gönderir.
/// 4. Okuma ve yazma yönleri tek görev içinde `tokio::join!` ile yürütülür — detached
///    alt görev yoktur; dış görev iptal edildiğinde (`abort`) her iki yön ve soket anında
///    kapanır, tutulan semafor izinleri otomatik iade edilir.
pub async fn run_outbound_tcp_bridge(
    params: OutboundTcpParams,
    mut uplink_rx: mpsc::Receiver<Vec<u8>>,
    downlink_tx: mpsc::Sender<DownlinkEvent>,
) {
    let Some(stream) = connect_first_reachable(&params.real_ips, params.dst_port).await else {
        let _ = downlink_tx
            .send(DownlinkEvent::Abort {
                handle: params.handle,
            })
            .await;
        return;
    };
    let _ = stream.set_nodelay(true);

    let (mut tcp_read, mut tcp_write) = stream.into_split();
    let (cancel_tx, mut read_cancel_rx) = watch::channel(false);
    let mut write_cancel_rx = cancel_tx.subscribe();

    // İndirme (Discord -> byte-bazlı geri basınç -> smoltcp -> macOS istemci)
    let dl_handle = params.handle;
    let dl_tx = downlink_tx.clone();
    let dl_counter = Arc::clone(&params.bytes_downlink);
    let dl_budget = Arc::clone(&params.downlink_budget);
    let read_cancel_tx = cancel_tx.clone();

    let read_fut = async move {
        let mut buf = vec![0_u8; DOWNLINK_READ_CHUNK_BYTES];
        loop {
            let read_res = tokio::select! {
                biased;
                _ = wait_cancelled(&mut read_cancel_rx) => break,
                res = tcp_read.read(&mut buf) => res,
            };

            match read_res {
                Ok(0) => {
                    let _ = dl_tx.send(DownlinkEvent::Eof { handle: dl_handle }).await;
                    break;
                }
                Ok(n) => {
                    // `n <= DOWNLINK_READ_CHUNK_BYTES <= DOWNLINK_BUDGET_BYTES` garanti altındadır;
                    // tek chunk bütçeyi aşıp deadlock oluşturamaz.
                    let Ok(permits_needed) = u32::try_from(n) else {
                        break;
                    };
                    let permit = tokio::select! {
                        biased;
                        _ = wait_cancelled(&mut read_cancel_rx) => break,
                        p = Arc::clone(&dl_budget).acquire_many_owned(permits_needed) => match p {
                            Ok(p) => p,
                            Err(_) => break,
                        }
                    };

                    dl_counter.fetch_add(u64::try_from(n).unwrap_or(0), Ordering::Relaxed);
                    let send_ok = tokio::select! {
                        biased;
                        _ = wait_cancelled(&mut read_cancel_rx) => false,
                        res = dl_tx.send(DownlinkEvent::Data {
                            handle: dl_handle,
                            bytes: buf[..n].to_vec(),
                            permit,
                        }) => res.is_ok(),
                    };
                    if !send_ok {
                        break;
                    }
                }
                Err(_) => {
                    let _ = dl_tx.send(DownlinkEvent::Abort { handle: dl_handle }).await;
                    let _ = read_cancel_tx.send(true);
                    break;
                }
            }
        }
    };

    // Yükleme (macOS istemci -> smoltcp -> RFC 8446 ilk kayıt parçalama -> Discord)
    let write_fut = async move {
        let first_write_ok = tokio::select! {
            biased;
            _ = wait_cancelled(&mut write_cancel_rx) => false,
            ok = send_initial_payload_with_tls_desync(
                &mut uplink_rx,
                &mut tcp_write,
                &params.domain,
                params.split_mode,
                &params.bytes_uplink,
            ) => ok,
        };

        if !first_write_ok {
            if !*write_cancel_rx.borrow() {
                let _ = downlink_tx
                    .send(DownlinkEvent::Abort {
                        handle: params.handle,
                    })
                    .await;
                let _ = cancel_tx.send(true);
            }
            return;
        }

        loop {
            let next = tokio::select! {
                biased;
                _ = wait_cancelled(&mut write_cancel_rx) => return,
                chunk = uplink_rx.recv() => chunk,
            };
            let Some(chunk) = next else {
                break;
            };
            if tcp_write.write_all(&chunk).await.is_err() {
                let _ = downlink_tx
                    .send(DownlinkEvent::Abort {
                        handle: params.handle,
                    })
                    .await;
                let _ = cancel_tx.send(true);
                return;
            }
            params
                .bytes_uplink
                .fetch_add(u64::try_from(chunk.len()).unwrap_or(0), Ordering::Relaxed);
        }

        // Normal istemci yarı-kapanışı (FIN): yalnızca yazma yarısını kapat, okuma sürsün.
        let _ = tcp_write.shutdown().await;
    };

    tokio::join!(read_fut, write_fut);
}

async fn wait_cancelled(rx: &mut watch::Receiver<bool>) {
    if rx.wait_for(|&c| c).await.is_err() {
        std::future::pending::<()>().await;
    }
}

/// İlk gelen istemci verisini inceler; TLS Handshake (`0x16`) ise tam kaydı toplayıp
/// RFC 8446 uyumlu parçalara bölerek gönderir, değilse dokunmadan iletir.
async fn send_initial_payload_with_tls_desync<W: AsyncWriteExt + Unpin>(
    uplink_rx: &mut mpsc::Receiver<Vec<u8>>,
    writer: &mut W,
    domain: &str,
    split_mode: ClientHelloSplitMode,
    bytes_uplink: &AtomicU64,
) -> bool {
    let Some(first_chunk) = uplink_rx.recv().await else {
        return true;
    };
    if first_chunk.is_empty() {
        return true;
    }

    let mut buffer = first_chunk;

    // TLS Handshake kaydı (`0x16`) ise 5 bayt başlığı ve tam kayıt uzunluğunu topla
    // (Post-Quantum ML-KEM ~1.8 KiB ClientHello paketleri 2 TCP segmentinde gelir!).
    if buffer[0] == 0x16 {
        let gather_res = timeout(CLIENT_HELLO_GATHER_TIMEOUT, async {
            while buffer.len() < 5 {
                match uplink_rx.recv().await {
                    Some(more) => buffer.extend_from_slice(&more),
                    None => break,
                }
            }
            if buffer.len() >= 5 {
                let rec_len = usize::from(u16::from_be_bytes([buffer[3], buffer[4]]));
                let target_len = (5 + rec_len).min(MAX_TLS_CLIENT_HELLO_BYTES);
                while buffer.len() < target_len {
                    match uplink_rx.recv().await {
                        Some(more) => buffer.extend_from_slice(&more),
                        None => break,
                    }
                }
            }
        })
        .await;
        let _ = gather_res;

        let chunks = plan_client_hello_chunks(&buffer, domain, split_mode);
        for (idx, part) in chunks.iter().enumerate() {
            if writer.write_all(part).await.is_err() || writer.flush().await.is_err() {
                return false;
            }
            bytes_uplink.fetch_add(u64::try_from(part.len()).unwrap_or(0), Ordering::Relaxed);
            if idx + 1 < chunks.len() {
                tokio::time::sleep(INTER_RECORD_DELAY).await;
            }
        }
        return true;
    }

    // TLS değilse (ör. düz HTTP 80 yönlendirmesi) olduğu gibi ilet
    if writer.write_all(&buffer).await.is_err() || writer.flush().await.is_err() {
        return false;
    }
    bytes_uplink.fetch_add(u64::try_from(buffer.len()).unwrap_or(0), Ordering::Relaxed);
    true
}

/// Adres listesindeki ilk ailenin önceliğini (IPv4 veya IPv6) koruyarak yinelenenleri eler
/// ve karışık aile varsa RFC 8305 tarzı dönüşümlü yarış sırası oluşturur (B5).
pub fn order_connect_candidates(addrs: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut primary = Vec::new();
    let mut secondary = Vec::new();
    let Some(first) = addrs.first() else {
        return Vec::new();
    };
    let primary_is_v4 = first.is_ipv4();

    for &addr in addrs {
        if primary.contains(&addr) || secondary.contains(&addr) {
            continue;
        }
        if addr.is_ipv4() == primary_is_v4 {
            primary.push(addr);
        } else {
            secondary.push(addr);
        }
    }

    let mut ordered =
        Vec::with_capacity((primary.len() + secondary.len()).min(MAX_CONNECT_CANDIDATES));
    let mut p_iter = primary.into_iter();
    let mut s_iter = secondary.into_iter();
    while ordered.len() < MAX_CONNECT_CANDIDATES {
        match (p_iter.next(), s_iter.next()) {
            (Some(p), Some(s)) => {
                ordered.push(p);
                if ordered.len() < MAX_CONNECT_CANDIDATES {
                    ordered.push(s);
                }
            }
            (Some(p), None) => ordered.push(p),
            (None, Some(s)) => ordered.push(s),
            (None, None) => break,
        }
    }
    ordered
}

/// 250 ms aralıklı TCP bağlantı yarışı (B5):
/// - İlk aday `t = 0`'da başlar; `stagger` (250 ms) içinde bağlanmazsa (veya daha erken hata verirse)
///   bir sonraki aday paralel olarak başlatılır.
/// - İlk başarılı bağlantıda `JoinSet::abort_all()` + tam drain ile kaybeden tüm görevler ve
///   olası soketler anında iptal edilip kapatılır (sıfır soket/task sızıntısı).
pub async fn connect_first_reachable_addrs_with<T, F, Fut>(
    addrs: &[SocketAddr],
    stagger: Duration,
    attempt_timeout: Duration,
    dial: F,
) -> Option<T>
where
    T: Send + 'static,
    F: Fn(SocketAddr) -> Fut + Send + Sync + Clone + 'static,
    Fut: std::future::Future<Output = std::io::Result<T>> + Send + 'static,
{
    let candidates = order_connect_candidates(addrs);
    if candidates.is_empty() {
        return None;
    }

    let mut in_flight: tokio::task::JoinSet<Option<T>> = tokio::task::JoinSet::new();
    let mut next_idx = 0usize;

    let spawn_next = |idx: usize,
                      set: &mut tokio::task::JoinSet<Option<T>>,
                      cands: &[SocketAddr],
                      dial_fn: &F| {
        let dest = cands[idx];
        let f = dial_fn.clone();
        set.spawn(async move {
            match timeout(attempt_timeout, f(dest)).await {
                Ok(Ok(conn)) => Some(conn),
                _ => None,
            }
        });
    };

    // İlk aday her zaman öncelikli olarak t=0'da başlar.
    spawn_next(next_idx, &mut in_flight, &candidates, &dial);
    next_idx += 1;

    let mut winner: Option<T> = None;

    while !in_flight.is_empty() {
        if next_idx < candidates.len() {
            tokio::select! {
                biased;
                joined = in_flight.join_next() => {
                    match joined {
                        Some(Ok(Some(conn))) => {
                            winner = Some(conn);
                            break;
                        }
                        Some(_) => {
                            // Önceki aday hızlıca hata verdiyse (örn. ECONNREFUSED), 250 ms beklemeden
                            // sıradaki adayı hemen başlat!
                            if in_flight.is_empty() && next_idx < candidates.len() {
                                spawn_next(next_idx, &mut in_flight, &candidates, &dial);
                                next_idx += 1;
                            }
                        }
                        None => break,
                    }
                }
                _ = tokio::time::sleep(stagger) => {
                    spawn_next(next_idx, &mut in_flight, &candidates, &dial);
                    next_idx += 1;
                }
            }
        } else {
            match in_flight.join_next().await {
                Some(Ok(Some(conn))) => {
                    winner = Some(conn);
                    break;
                }
                Some(_) => {}
                None => break,
            }
        }
    }

    // İlk başarıda (veya çıkışta) kaybeden tüm görevleri iptal et ve tamamen boşalt (0 sızıntı).
    in_flight.abort_all();
    while let Some(res) = in_flight.join_next().await {
        drop(res);
    }

    winner
}

async fn connect_first_reachable(real_ips: &[Ipv4Addr], port: u16) -> Option<TcpStream> {
    let addrs: Vec<SocketAddr> = real_ips
        .iter()
        .map(|&ip| SocketAddr::new(IpAddr::V4(ip), port))
        .collect();
    connect_first_reachable_addrs_with(
        &addrs,
        CONNECT_STAGGER_DELAY,
        OUTBOUND_CONNECT_TIMEOUT,
        TcpStream::connect,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_socket_handle() -> SocketHandle {
        let mut set = smoltcp::socket::tcp::Socket::new(
            smoltcp::socket::tcp::SocketBuffer::new(vec![0; 1024]),
            smoltcp::socket::tcp::SocketBuffer::new(vec![0; 1024]),
        );
        set.set_nagle_enabled(false);
        let mut sockets = smoltcp::iface::SocketSet::new(Vec::new());
        sockets.add(set)
    }

    #[tokio::test]
    async fn gathers_multi_segment_post_quantum_client_hello_before_rfc8446_splitting() {
        // 1700 baytlık sentetik Post-Quantum ML-KEM ClientHello (2 TCP segmentinde gelir)
        let mut payload = vec![0x01, 0x00, 0x06, 0xa0, 0x03, 0x03];
        payload.extend(std::iter::repeat_n(0x41_u8, 1200));
        payload.extend_from_slice(b"discord.com");
        payload.extend(std::iter::repeat_n(0x42_u8, 483));

        let len_u16 = u16::try_from(payload.len()).unwrap_or(0);
        let mut full_record = Vec::with_capacity(5 + payload.len());
        full_record.push(0x16);
        full_record.push(0x03);
        full_record.push(0x01);
        full_record.extend_from_slice(&len_u16.to_be_bytes());
        full_record.extend_from_slice(&payload);

        let (tx, mut rx) = mpsc::channel(4);
        assert!(tx.send(full_record[..1460].to_vec()).await.is_ok());
        assert!(tx.send(full_record[1460..].to_vec()).await.is_ok());
        drop(tx);

        let mut sink = Vec::new();
        let counter = AtomicU64::new(0);
        let ok = send_initial_payload_with_tls_desync(
            &mut rx,
            &mut sink,
            "discord.com",
            ClientHelloSplitMode::TlsRecordFragmentTinyFirst,
            &counter,
        )
        .await;

        assert!(ok);
        assert_eq!(sink.len(), full_record.len() + 5);
        assert_eq!(sink[0], 0x16);
        assert_eq!(u16::from_be_bytes([sink[3], sink[4]]), 2);
        assert_eq!(sink[7], 0x16);
        let second_len = usize::from(u16::from_be_bytes([sink[10], sink[11]]));
        assert_eq!(second_len, payload.len() - 2);
    }

    #[tokio::test]
    async fn b1_regression_aborting_bridge_must_not_leak_read_task_or_socket() {
        use tokio::net::TcpListener;

        let listener_res = TcpListener::bind("127.0.0.1:0").await;
        assert!(listener_res.is_ok(), "bind failed: {listener_res:?}");
        let Ok(listener) = listener_res else { return };
        let Ok(addr) = listener.local_addr() else {
            return;
        };

        let (abort_done_tx, abort_done_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let _ = abort_done_rx.await;
                let _ = s.write_all(b"leaked-after-abort").await;
                let _ = s.flush().await;
                tokio::time::sleep(Duration::from_millis(80)).await;
            }
        });

        let handle = dummy_socket_handle();
        let (uplink_tx, uplink_rx) = mpsc::channel::<Vec<u8>>(8);
        let (downlink_tx, mut downlink_rx) = mpsc::channel::<DownlinkEvent>(8);
        let bytes_downlink = Arc::new(AtomicU64::new(0));
        let budget = Arc::new(Semaphore::new(DOWNLINK_BUDGET_BYTES));
        let params = OutboundTcpParams {
            handle,
            domain: "discord.com".to_string(),
            real_ips: vec![Ipv4Addr::LOCALHOST],
            dst_port: addr.port(),
            split_mode: ClientHelloSplitMode::TlsRecordFragmentTinyFirst,
            bytes_uplink: Arc::new(AtomicU64::new(0)),
            bytes_downlink: Arc::clone(&bytes_downlink),
            downlink_budget: Arc::clone(&budget),
        };

        let bridge_task = tokio::spawn(run_outbound_tcp_bridge(params, uplink_rx, downlink_tx));
        tokio::time::sleep(Duration::from_millis(40)).await;
        bridge_task.abort();
        let _ = bridge_task.await;
        drop(uplink_tx);

        let _ = abort_done_tx.send(());
        let _ = server.await;

        assert_eq!(
            bytes_downlink.load(Ordering::SeqCst),
            0,
            "aborting outer bridge_task must cancel downlink reader immediately"
        );
        assert!(downlink_rx.try_recv().is_err());
        assert_eq!(
            budget.available_permits(),
            DOWNLINK_BUDGET_BYTES,
            "all semaphore permits must be returned after abort"
        );
    }

    #[tokio::test]
    async fn b1_slow_consumer_bounds_in_flight_bytes_and_completes_large_download() {
        use tokio::net::TcpListener;

        let listener_res = TcpListener::bind("127.0.0.1:0").await;
        assert!(listener_res.is_ok());
        let Ok(listener) = listener_res else { return };
        let Ok(addr) = listener.local_addr() else {
            return;
        };

        // 4 MiB büyük indirme: 1 MiB bütçeyi 4x aşar
        const TOTAL_BYTES: usize = 4 * 1024 * 1024;
        let server = tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let block = vec![0x5a_u8; 65_536];
                let mut sent = 0;
                while sent < TOTAL_BYTES {
                    let take = (TOTAL_BYTES - sent).min(block.len());
                    if s.write_all(&block[..take]).await.is_err() {
                        break;
                    }
                    sent += take;
                }
                let _ = s.shutdown().await;
            }
        });

        let handle = dummy_socket_handle();
        let (uplink_tx, uplink_rx) = mpsc::channel::<Vec<u8>>(8);
        let (downlink_tx, mut downlink_rx) = mpsc::channel::<DownlinkEvent>(512);
        let budget = Arc::new(Semaphore::new(DOWNLINK_BUDGET_BYTES));
        let params = OutboundTcpParams {
            handle,
            domain: "cdn.discordapp.com".to_string(),
            real_ips: vec![Ipv4Addr::LOCALHOST],
            dst_port: addr.port(),
            split_mode: ClientHelloSplitMode::TlsRecordFragmentTinyFirst,
            bytes_uplink: Arc::new(AtomicU64::new(0)),
            bytes_downlink: Arc::new(AtomicU64::new(0)),
            downlink_budget: Arc::clone(&budget),
        };

        let bridge = tokio::spawn(run_outbound_tcp_bridge(params, uplink_rx, downlink_tx));

        // 1. Faz: Tüketici 60 ms boyunca hiçbir izni iade etmeden bekletiyor (yavaş tüketici).
        let mut held = Vec::new();
        let mut held_bytes = 0usize;
        let deadline = tokio::time::Instant::now() + Duration::from_millis(80);
        while tokio::time::Instant::now() < deadline {
            match timeout(Duration::from_millis(15), downlink_rx.recv()).await {
                Ok(Some(DownlinkEvent::Data { bytes, permit, .. })) => {
                    held_bytes += bytes.len();
                    held.push((bytes, permit));
                }
                _ => break,
            }
        }
        assert!(
            held_bytes <= DOWNLINK_BUDGET_BYTES,
            "in-flight downlink bytes ({held_bytes}) exceeded 1 MiB budget ({DOWNLINK_BUDGET_BYTES})"
        );
        assert!(
            held_bytes >= DOWNLINK_BUDGET_BYTES - DOWNLINK_READ_CHUNK_BYTES,
            "producer should fill close to 1 MiB budget before backpressure pauses (got {held_bytes})"
        );
        // Tokio's fair FIFO semaphore reserves partial remaining permits for the next
        // `acquire_many_owned(n)` waiter, so `available_permits() <= budget - held_bytes`.
        assert!(budget.available_permits() <= DOWNLINK_BUDGET_BYTES - held_bytes);

        // 2. Faz: Tüketici izinleri serbest bırakır (üretici hemen uyanıp yeni parça alabilir)
        // ve 4 MiB'ın tamamını eksiksiz alır.
        let mut total_received = held_bytes;
        held.clear();

        while let Ok(Some(ev)) = timeout(Duration::from_secs(5), downlink_rx.recv()).await {
            match ev {
                DownlinkEvent::Data { bytes, permit, .. } => {
                    total_received += bytes.len();
                    drop(permit);
                }
                DownlinkEvent::Eof { .. } => break,
                DownlinkEvent::Abort { .. } => break,
            }
        }

        drop(uplink_tx);
        let _ = timeout(Duration::from_secs(2), bridge).await;
        let _ = timeout(Duration::from_secs(2), server).await;

        assert_eq!(total_received, TOTAL_BYTES);
        assert_eq!(budget.available_permits(), DOWNLINK_BUDGET_BYTES);
    }

    #[test]
    fn b5_order_connect_candidates_preserves_primary_family_priority_and_dedups() {
        use std::net::Ipv6Addr;

        let v4_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(162, 159, 138, 1)), 443);
        let v4_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(162, 159, 138, 2)), 443);
        let v6_a = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 443);

        // IPv4 ilk sıradaysa IPv4 öncelikli kalır, IPv6 2. sırada yarışa katılır
        let ordered_v4_first = order_connect_candidates(&[v4_a, v4_b, v4_a, v6_a]);
        assert_eq!(ordered_v4_first, vec![v4_a, v6_a, v4_b]);

        // IPv6 ilk sıradaysa IPv6 öncelikli kalır, IPv4 2. sırada yarışa katılır
        let ordered_v6_first = order_connect_candidates(&[v6_a, v4_a, v4_b]);
        assert_eq!(ordered_v6_first, vec![v6_a, v4_a, v4_b]);
    }

    #[tokio::test]
    async fn b5_staggered_250ms_race_beats_blackhole_and_cancels_losers_without_leaks() {
        use std::sync::atomic::AtomicUsize;

        struct DropTracker {
            dropped: Arc<AtomicUsize>,
        }
        impl Drop for DropTracker {
            fn drop(&mut self) {
                self.dropped.fetch_add(1, Ordering::SeqCst);
            }
        }

        let blackhole = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)), 443);
        let fast = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)), 443);
        let loser_dropped = Arc::new(AtomicUsize::new(0));

        let t0 = std::time::Instant::now();
        let winner = connect_first_reachable_addrs_with(
            &[blackhole, fast],
            CONNECT_STAGGER_DELAY,
            Duration::from_secs(3),
            {
                let dropped = Arc::clone(&loser_dropped);
                move |addr| {
                    let dropped = Arc::clone(&dropped);
                    async move {
                        if addr == blackhole {
                            let _guard = DropTracker { dropped };
                            // Kara delik: 3 sn asılı kalır -> ilk başarıda iptal edilip drop edilmeli!
                            tokio::time::sleep(Duration::from_secs(3)).await;
                            Err(std::io::Error::new(
                                std::io::ErrorKind::TimedOut,
                                "blackhole",
                            ))
                        } else {
                            tokio::time::sleep(Duration::from_millis(10)).await;
                            Ok(addr)
                        }
                    }
                }
            },
        )
        .await;
        let elapsed = t0.elapsed();

        assert_eq!(winner, Some(fast));
        assert!(
            elapsed >= Duration::from_millis(240) && elapsed < Duration::from_millis(600),
            "expected ~260ms staggered failover (vs 3000ms sequential), got {elapsed:?}"
        );
        assert_eq!(
            loser_dropped.load(Ordering::SeqCst),
            1,
            "blackhole loser task must be aborted and dropped immediately on first success"
        );
        eprintln!(
            "[B5 measurement] blackhole+fast failover elapsed={:?} (vs old 5000ms sequential), losers_dropped={}",
            elapsed,
            loser_dropped.load(Ordering::SeqCst)
        );
    }

    #[tokio::test]
    async fn b5_fast_refusal_advances_immediately_and_real_loopback_connects() {
        use tokio::net::TcpListener;

        let listener_res = TcpListener::bind("127.0.0.1:0").await;
        assert!(listener_res.is_ok());
        let Ok(listener) = listener_res else { return };
        let Ok(good_addr) = listener.local_addr() else {
            return;
        };

        // Kapalı bir port (hemen ECONNREFUSED) + çalışan loopback portu
        let closed_listener = TcpListener::bind("127.0.0.1:0").await;
        assert!(closed_listener.is_ok());
        let closed_addr = closed_listener
            .ok()
            .and_then(|l| l.local_addr().ok())
            .unwrap_or(good_addr);

        let t0 = std::time::Instant::now();
        let stream = connect_first_reachable_addrs_with(
            &[closed_addr, good_addr],
            CONNECT_STAGGER_DELAY,
            Duration::from_secs(2),
            TcpStream::connect,
        )
        .await;
        let elapsed = t0.elapsed();

        assert!(
            stream.is_some(),
            "should connect to healthy second loopback addr"
        );
        assert!(
            elapsed < Duration::from_millis(150),
            "immediate ECONNREFUSED should fail over without waiting full 250ms stagger, got {elapsed:?}"
        );
    }
}

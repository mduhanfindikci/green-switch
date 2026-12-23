use green_switch_core::diagnostics::tcp_tls::plan_client_hello_chunks;
use green_switch_core::diagnostics::types::ClientHelloSplitMode;
use smoltcp::iface::SocketHandle;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::time::timeout;

/// RFC 8446 azami TLS plaintext kayıt boyutu (5 bayt başlık + 16 KiB gövde).
/// Post-Quantum X25519MLKEM768 ClientHello (~1.7 KiB) kayıtlarını eksiksiz toplar.
const MAX_TLS_CLIENT_HELLO_BYTES: usize = 5 + 16_384;
const OUTBOUND_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const CLIENT_HELLO_GATHER_TIMEOUT: Duration = Duration::from_millis(600);
const INTER_RECORD_DELAY: Duration = Duration::from_millis(8);

/// Dış TCP görevinden `smoltcp` tünel döngüsüne dönen olaylar.
#[derive(Debug)]
pub enum DownlinkEvent {
    Data {
        handle: SocketHandle,
        bytes: Vec<u8>,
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
}

/// Sıfır-MITM dış TCP köprüsü:
/// 1. Gerçek Discord IP'sine (doğrudan `en0` üzerinden) bağlanır.
/// 2. İstemciden gelen ilk TLS `ClientHello` kaydını (ML-KEM büyük kayıtları dahil) eksiksiz toplar.
/// 3. Hiç şifre çözmeden yalnızca RFC 8446 2-bayt TLS kayıt parçalamasıyla gönderir.
/// 4. Ardından tüm şifreli trafiği ham bayt olarak iki yönlü aktarır.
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

    // İndirme (Discord -> smoltcp -> macOS istemci) görevi
    let dl_handle = params.handle;
    let dl_tx = downlink_tx.clone();
    let dl_counter = Arc::clone(&params.bytes_downlink);
    let read_task = tokio::spawn(async move {
        let mut buf = vec![0_u8; 16_384];
        loop {
            match tcp_read.read(&mut buf).await {
                Ok(0) => {
                    let _ = dl_tx.send(DownlinkEvent::Eof { handle: dl_handle }).await;
                    break;
                }
                Ok(n) => {
                    dl_counter.fetch_add(u64::try_from(n).unwrap_or(0), Ordering::Relaxed);
                    if dl_tx
                        .send(DownlinkEvent::Data {
                            handle: dl_handle,
                            bytes: buf[..n].to_vec(),
                        })
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                Err(_) => {
                    let _ = dl_tx
                        .send(DownlinkEvent::Abort { handle: dl_handle })
                        .await;
                    break;
                }
            }
        }
    });

    // Yükleme (macOS istemci -> smoltcp -> RFC 8446 ilk kayıt parçalama -> Discord)
    let first_write_ok = send_initial_payload_with_tls_desync(
        &mut uplink_rx,
        &mut tcp_write,
        &params.domain,
        params.split_mode,
        &params.bytes_uplink,
    )
    .await;

    if first_write_ok {
        while let Some(chunk) = uplink_rx.recv().await {
            if tcp_write.write_all(&chunk).await.is_err() {
                let _ = downlink_tx
                    .send(DownlinkEvent::Abort {
                        handle: params.handle,
                    })
                    .await;
                break;
            }
            params
                .bytes_uplink
                .fetch_add(u64::try_from(chunk.len()).unwrap_or(0), Ordering::Relaxed);
        }
        let _ = tcp_write.shutdown().await;
    } else {
        let _ = downlink_tx
            .send(DownlinkEvent::Abort {
                handle: params.handle,
            })
            .await;
    }

    let _ = read_task.await;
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

async fn connect_first_reachable(real_ips: &[Ipv4Addr], port: u16) -> Option<TcpStream> {
    for &ip in real_ips {
        let dest = SocketAddr::new(IpAddr::V4(ip), port);
        if let Ok(Ok(stream)) = timeout(OUTBOUND_CONNECT_TIMEOUT, TcpStream::connect(dest)).await {
            return Some(stream);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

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
        // 1460 + geri kalan 2 ayrı segment olarak gönder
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
        // 2 geçerli RFC 8446 TLS kaydı: ilk kayıt 5 + 2 = 7 bayt, ikinci kayıt 5 + (payload.len() - 2)
        assert_eq!(sink.len(), full_record.len() + 5);
        assert_eq!(sink[0], 0x16);
        assert_eq!(u16::from_be_bytes([sink[3], sink[4]]), 2);
        assert_eq!(sink[7], 0x16);
        let second_len = usize::from(u16::from_be_bytes([sink[10], sink[11]]));
        assert_eq!(second_len, payload.len() - 2);
    }
}

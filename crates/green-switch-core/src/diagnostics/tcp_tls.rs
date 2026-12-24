use crate::diagnostics::types::{
    ClientHelloSplitMode, LocalSplitProbeResult, TargetTcpTlsProbe, TcpConnectOutcome,
    TcpTlsClassification, TcpTlsLayerReport, TlsProbeOutcome,
};
use crate::memory_log::{DiagnosticLayer, InMemoryRingLog};
use crate::profile::HostPortTarget;
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use std::collections::HashMap;
use std::future::Future;
use std::io::{self, ErrorKind};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::{Sleep, timeout};
use tokio_rustls::TlsConnector;

const SPLIT_INTER_CHUNK_DELAY: Duration = Duration::from_millis(15);

/// Saf TCP 3-way handshake testi (SNI göndermeden IP/port erişimini doğrular).
pub async fn probe_tcp_connect(ip: IpAddr, port: u16, max_wait: Duration) -> TcpConnectOutcome {
    let dest = SocketAddr::new(ip, port);
    let started = Instant::now();
    match timeout(max_wait, TcpStream::connect(dest)).await {
        Ok(Ok(_stream)) => TcpConnectOutcome::Connected {
            rtt_ms: elapsed_ms(started),
        },
        Ok(Err(err)) => match err.kind() {
            ErrorKind::ConnectionRefused => TcpConnectOutcome::Refused,
            ErrorKind::ConnectionReset => TcpConnectOutcome::Reset,
            _ => TcpConnectOutcome::Error {
                detail: err.to_string(),
            },
        },
        Err(_) => TcpConnectOutcome::TimedOut,
    }
}

/// Standart (değiştirilmemiş) TLS el sıkışma testi (sıfır MITM, gerçek sertifika doğrulamalı).
pub async fn probe_tls_handshake(
    ip: IpAddr,
    port: u16,
    sni_host: &str,
    tls_config: Arc<ClientConfig>,
    max_wait: Duration,
) -> TlsProbeOutcome {
    let server_name = match ServerName::try_from(sni_host.to_string()) {
        Ok(name) => name,
        Err(_) => {
            return TlsProbeOutcome::OtherError {
                detail: format!("Geçersiz SNI alan adı: {sni_host}"),
            };
        }
    };

    let dest = SocketAddr::new(ip, port);
    let started = Instant::now();
    let res = timeout(max_wait, async {
        let tcp = TcpStream::connect(dest).await?;
        let _ = tcp.set_nodelay(true);
        let connector = TlsConnector::from(tls_config);
        connector.connect(server_name, tcp).await
    })
    .await;

    classify_tls_connect_result(res, started)
}

/// Salt okunur lokal ClientHello parçalama probu (root/utun/sistem ayarı olmadan).
pub async fn probe_tls_with_local_split(
    ip: IpAddr,
    port: u16,
    sni_host: &str,
    mode: ClientHelloSplitMode,
    tls_config: Arc<ClientConfig>,
    max_wait: Duration,
) -> TlsProbeOutcome {
    let server_name = match ServerName::try_from(sni_host.to_string()) {
        Ok(name) => name,
        Err(_) => {
            return TlsProbeOutcome::OtherError {
                detail: format!("Geçersiz SNI alan adı: {sni_host}"),
            };
        }
    };

    let dest = SocketAddr::new(ip, port);
    let started = Instant::now();
    let res = timeout(max_wait, async {
        let tcp = TcpStream::connect(dest).await?;
        let _ = tcp.set_nodelay(true);
        let splitter =
            ClientHelloSplitter::new(tcp, sni_host.to_string(), mode, SPLIT_INTER_CHUNK_DELAY);
        let connector = TlsConnector::from(tls_config);
        connector.connect(server_name, splitter).await
    })
    .await;

    classify_tls_connect_result(res, started)
}

fn classify_tls_connect_result<S>(
    result: Result<io::Result<tokio_rustls::client::TlsStream<S>>, tokio::time::error::Elapsed>,
    started: Instant,
) -> TlsProbeOutcome {
    match result {
        Ok(Ok(tls_stream)) => {
            let (_, conn) = tls_stream.get_ref();
            let tls_version = conn
                .protocol_version()
                .map(|v| format!("{v:?}"))
                .unwrap_or_else(|| "Bilinmiyor".to_string());
            let cipher_suite = conn
                .negotiated_cipher_suite()
                .map(|c| format!("{:?}", c.suite()))
                .unwrap_or_else(|| "Bilinmiyor".to_string());
            TlsProbeOutcome::Success {
                tls_version,
                cipher_suite,
                rtt_ms: elapsed_ms(started),
            }
        }
        Ok(Err(err)) => {
            let rtt_ms = elapsed_ms(started);
            let msg = err.to_string();
            let lower = msg.to_ascii_lowercase();
            if err.kind() == ErrorKind::ConnectionReset || lower.contains("connection reset") {
                TlsProbeOutcome::TcpReset { rtt_ms }
            } else if err.kind() == ErrorKind::UnexpectedEof || lower.contains("unexpected eof") {
                TlsProbeOutcome::UnexpectedEof { rtt_ms }
            } else if lower.contains("certificate")
                || lower.contains("unknownissuer")
                || lower.contains("notvalidforname")
            {
                TlsProbeOutcome::CertificateMismatch { detail: msg }
            } else {
                TlsProbeOutcome::OtherError { detail: msg }
            }
        }
        Err(_) => TlsProbeOutcome::TimedOut,
    }
}

/// Tek bir hedef için tam TCP + Standart TLS + Lokal ClientHello Split izolasyon probunu çalıştırır.
pub async fn probe_target_tcp_tls(
    host: &str,
    port: u16,
    resolved_ip: Option<IpAddr>,
    tls_config: Arc<ClientConfig>,
    max_wait: Duration,
    log: &InMemoryRingLog,
) -> TargetTcpTlsProbe {
    let Some(ip) = resolved_ip else {
        log.warn(
            DiagnosticLayer::TcpTls,
            format!("{host}:{port}: DoH üzerinden IP çözülemediği için TCP/TLS testi atlandı."),
        );
        return TargetTcpTlsProbe {
            host: host.to_string(),
            port,
            target_ip: None,
            tcp_connect: None,
            standard_tls: None,
            local_split_probes: Vec::new(),
            working_split_mode: None,
            classification: TcpTlsClassification::NoResolvedIp,
        };
    };

    // 2A: Saf TCP 3-way handshake
    let tcp_outcome = probe_tcp_connect(ip, port, max_wait).await;
    if !matches!(tcp_outcome, TcpConnectOutcome::Connected { .. }) {
        log.warn(
            DiagnosticLayer::TcpTls,
            format!("{host} ({ip}:{port}): Saf TCP bağlantısı başarısız -> {tcp_outcome:?}"),
        );
        return TargetTcpTlsProbe {
            host: host.to_string(),
            port,
            target_ip: Some(ip),
            tcp_connect: Some(tcp_outcome),
            standard_tls: None,
            local_split_probes: Vec::new(),
            working_split_mode: None,
            classification: TcpTlsClassification::HardIpOrPortBlocked,
        };
    }

    // 2B: Standart TLS ClientHello
    let std_tls = probe_tls_handshake(ip, port, host, Arc::clone(&tls_config), max_wait).await;
    if std_tls.is_success() {
        log.info(
            DiagnosticLayer::TcpTls,
            format!("{host} ({ip}:{port}): Standart TLS başarılı -> {std_tls:?}"),
        );
        return TargetTcpTlsProbe {
            host: host.to_string(),
            port,
            target_ip: Some(ip),
            tcp_connect: Some(tcp_outcome),
            standard_tls: Some(std_tls),
            local_split_probes: Vec::new(),
            working_split_mode: None,
            classification: TcpTlsClassification::Clean,
        };
    }

    log.warn(
        DiagnosticLayer::TcpTls,
        format!(
            "{host} ({ip}:{port}): TCP açık ama standart TLS düştü ({std_tls:?}). Salt okunur lokal parçalama deneniyor..."
        ),
    );

    // 2C: Salt okunur lokal ClientHello parçalama stratejileri
    let modes = [
        ClientHelloSplitMode::TlsRecordFragmentSni,
        ClientHelloSplitMode::TcpSegmentSplitSni,
        ClientHelloSplitMode::TlsRecordFragmentTinyFirst,
    ];

    let mut local_split_probes = Vec::with_capacity(modes.len());
    let mut working_split_mode: Option<ClientHelloSplitMode> = None;
    let mut best_rtt_ms = u64::MAX;

    for mode in modes {
        let outcome =
            probe_tls_with_local_split(ip, port, host, mode, Arc::clone(&tls_config), max_wait)
                .await;
        log.info(
            DiagnosticLayer::TcpTls,
            format!("{host} ({ip}:{port}) [{mode:?}]: {outcome:?}"),
        );
        if let TlsProbeOutcome::Success { rtt_ms, .. } = &outcome
            && *rtt_ms < best_rtt_ms
        {
            best_rtt_ms = *rtt_ms;
            working_split_mode = Some(mode);
        }
        local_split_probes.push(LocalSplitProbeResult { mode, outcome });
    }

    let classification = if working_split_mode.is_some() {
        TcpTlsClassification::DpiBlockedLocalSplitWorks
    } else {
        TcpTlsClassification::DpiBlockedStrict
    };

    TargetTcpTlsProbe {
        host: host.to_string(),
        port,
        target_ip: Some(ip),
        tcp_connect: Some(tcp_outcome),
        standard_tls: Some(std_tls),
        local_split_probes,
        working_split_mode,
        classification,
    }
}

/// Katman 2 orkestratörü: Tüm TLS/SNI hedeflerini DoH'tan alınan gerçek IP'lerle izole ölçer.
pub async fn run_tcp_tls_layer(
    targets: &[HostPortTarget],
    doh_resolved_map: &HashMap<String, Vec<Ipv4Addr>>,
    tls_config: Arc<ClientConfig>,
    max_wait: Duration,
    log: &InMemoryRingLog,
) -> TcpTlsLayerReport {
    log.info(
        DiagnosticLayer::TcpTls,
        format!(
            "Katman 2 TCP ve TLS/SNI (DPI) izolasyonu başlatılıyor ({} hedef).",
            targets.len()
        ),
    );

    let mut probes = Vec::with_capacity(targets.len());
    for target in targets {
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
        probes.push(probe);
    }

    let any_hard_ip_block = probes
        .iter()
        .any(|p| p.classification == TcpTlsClassification::HardIpOrPortBlocked);
    let any_dpi_block = probes.iter().any(|p| {
        matches!(
            p.classification,
            TcpTlsClassification::DpiBlockedLocalSplitWorks
                | TcpTlsClassification::DpiBlockedStrict
        )
    });
    let recommended_split_mode = select_best_split_mode(&probes);
    let local_split_bypass_confirmed = recommended_split_mode.is_some();

    let summary_tr = if any_hard_ip_block {
        "Bazı Discord IP adreslerine saf TCP bağlantısı bile kurulamadı (IP/Port seviyesinde engel)."
            .to_string()
    } else if any_dpi_block && local_split_bypass_confirmed {
        let mode_name = recommended_split_mode
            .map(ClientHelloSplitMode::label_tr)
            .unwrap_or("Yerel parçalama");
        format!(
            "TLS SNI (DPI) engeli doğrulandı; ancak '{mode_name}' yöntemiyle (sıfır VPN, sıfır 3. parti sunucu) gerçek Discord TLS el sıkışması başarıyla tamamlandı."
        )
    } else if any_dpi_block {
        "TLS SNI (DPI) engeli tespit edildi; basit TCP/TLS parçalama tek başına yeterli olmadı (sıkı stateful DPI)."
            .to_string()
    } else {
        "Doğrudan gerçek IP'ler üzerinden standart TLS 1.3 el sıkışması sorunsuz tamamlandı (TLS/SNI engeli yok)."
            .to_string()
    };

    log.info(DiagnosticLayer::TcpTls, &summary_tr);

    TcpTlsLayerReport {
        any_hard_ip_block,
        any_dpi_block,
        local_split_bypass_confirmed,
        recommended_split_mode,
        probes,
        summary_tr,
    }
}

/// Tüm DPI hedeflerinde en yüksek başarı oranına (eşitlikte en düşük ortalama gecikmeye)
/// sahip yerel parçalama stratejisini seçer.
pub fn select_best_split_mode(probes: &[TargetTcpTlsProbe]) -> Option<ClientHelloSplitMode> {
    let candidates = [
        ClientHelloSplitMode::TlsRecordFragmentTinyFirst,
        ClientHelloSplitMode::TlsRecordFragmentSni,
        ClientHelloSplitMode::TcpSegmentSplitSni,
    ];

    let mut best: Option<(ClientHelloSplitMode, usize, u64)> = None;

    for mode in candidates {
        let mut successes = 0_usize;
        let mut total_rtt_ms = 0_u64;

        for probe in probes {
            for split in &probe.local_split_probes {
                if split.mode == mode
                    && let TlsProbeOutcome::Success { rtt_ms, .. } = split.outcome
                {
                    successes += 1;
                    total_rtt_ms = total_rtt_ms.saturating_add(rtt_ms);
                }
            }
        }

        if successes == 0 {
            continue;
        }
        let avg_rtt_ms = total_rtt_ms / u64::try_from(successes).unwrap_or(1);

        let is_better = match best {
            None => true,
            Some((_, best_successes, best_avg_rtt)) => {
                successes > best_successes
                    || (successes == best_successes && avg_rtt_ms < best_avg_rtt)
            }
        };

        if is_better {
            best = Some((mode, successes, avg_rtt_ms));
        }
    }

    best.map(|(mode, _, _)| mode)
}

/// İlk TLS `ClientHello` kaydını (0x16) RFC-uyumlu parçalara bölen saf fonksiyon.
pub fn plan_client_hello_chunks(
    buf: &[u8],
    sni_host: &str,
    mode: ClientHelloSplitMode,
) -> Vec<Vec<u8>> {
    // TLS Handshake plaintext record: [0x16, ver_hi, ver_lo, len_hi, len_lo, payload...]
    if buf.len() < 9 || buf[0] != 0x16 {
        return vec![buf.to_vec()];
    }

    let ver_hi = buf[1];
    let ver_lo = buf[2];
    let record_len = usize::from(u16::from_be_bytes([buf[3], buf[4]]));
    if record_len < 4 || buf.len() < 5 + record_len {
        return vec![buf.to_vec()];
    }

    let payload = &buf[5..5 + record_len];
    let trailing = &buf[5 + record_len..];

    let sni_split_in_payload = find_subslice(payload, sni_host.as_bytes())
        .map(|pos| pos + (sni_host.len() / 2).max(1))
        .filter(|&split| split > 0 && split < record_len)
        .unwrap_or(record_len / 2);

    match mode {
        ClientHelloSplitMode::TcpSegmentSplitSni => {
            let cut = 5 + sni_split_in_payload;
            vec![buf[..cut].to_vec(), buf[cut..].to_vec()]
        }
        ClientHelloSplitMode::TlsRecordFragmentSni => {
            build_two_tls_records(ver_hi, ver_lo, payload, sni_split_in_payload, trailing)
        }
        ClientHelloSplitMode::TlsRecordFragmentTinyFirst => {
            let tiny_cut = 2.min(record_len.saturating_sub(1));
            build_two_tls_records(ver_hi, ver_lo, payload, tiny_cut, trailing)
        }
    }
}

fn build_two_tls_records(
    ver_hi: u8,
    ver_lo: u8,
    payload: &[u8],
    split_at: usize,
    trailing: &[u8],
) -> Vec<Vec<u8>> {
    if split_at == 0 || split_at >= payload.len() {
        let mut single = Vec::with_capacity(5 + payload.len() + trailing.len());
        let Ok(full_len) = u16::try_from(payload.len()) else {
            return vec![payload.to_vec()];
        };
        single.push(0x16);
        single.push(ver_hi);
        single.push(ver_lo);
        single.extend_from_slice(&full_len.to_be_bytes());
        single.extend_from_slice(payload);
        single.extend_from_slice(trailing);
        return vec![single];
    }

    let first_payload = &payload[..split_at];
    let second_payload = &payload[split_at..];

    let (Ok(len1), Ok(len2)) = (
        u16::try_from(first_payload.len()),
        u16::try_from(second_payload.len()),
    ) else {
        return vec![payload.to_vec()];
    };

    let mut rec1 = Vec::with_capacity(5 + first_payload.len());
    rec1.push(0x16);
    rec1.push(ver_hi);
    rec1.push(ver_lo);
    rec1.extend_from_slice(&len1.to_be_bytes());
    rec1.extend_from_slice(first_payload);

    let mut rec2 = Vec::with_capacity(5 + second_payload.len() + trailing.len());
    rec2.push(0x16);
    rec2.push(ver_hi);
    rec2.push(ver_lo);
    rec2.extend_from_slice(&len2.to_be_bytes());
    rec2.extend_from_slice(second_payload);
    rec2.extend_from_slice(trailing);

    vec![rec1, rec2]
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

enum SplitWriteState {
    Initial,
    Writing {
        chunks: Vec<Vec<u8>>,
        chunk_idx: usize,
        offset: usize,
        original_len: usize,
    },
    Flushing {
        chunks: Vec<Vec<u8>>,
        chunk_idx: usize,
        original_len: usize,
    },
    Sleeping {
        chunks: Vec<Vec<u8>>,
        next_chunk_idx: usize,
        sleep: Pin<Box<Sleep>>,
        original_len: usize,
    },
    Passthrough,
}

/// Yalnızca ilk TLS `ClientHello` yazımını parçalayan, sonrasında sıfır ek yüklü geçişli akış sarmalayıcısı.
struct ClientHelloSplitter<S> {
    inner: S,
    sni_host: String,
    mode: ClientHelloSplitMode,
    inter_chunk_delay: Duration,
    state: SplitWriteState,
}

impl<S> ClientHelloSplitter<S> {
    fn new(
        inner: S,
        sni_host: String,
        mode: ClientHelloSplitMode,
        inter_chunk_delay: Duration,
    ) -> Self {
        Self {
            inner,
            sni_host,
            mode,
            inter_chunk_delay,
            state: SplitWriteState::Initial,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ClientHelloSplitter<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ClientHelloSplitter<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        loop {
            let this = self.as_mut().get_mut();
            match &mut this.state {
                SplitWriteState::Passthrough => {
                    return Pin::new(&mut this.inner).poll_write(cx, buf);
                }
                SplitWriteState::Initial => {
                    if buf.is_empty() {
                        return Poll::Ready(Ok(0));
                    }
                    let chunks = plan_client_hello_chunks(buf, &this.sni_host, this.mode);
                    this.state = SplitWriteState::Writing {
                        chunks,
                        chunk_idx: 0,
                        offset: 0,
                        original_len: buf.len(),
                    };
                }
                SplitWriteState::Writing {
                    chunks,
                    chunk_idx,
                    offset,
                    original_len,
                } => {
                    let Some(chunk) = chunks.get(*chunk_idx) else {
                        let done_len = *original_len;
                        this.state = SplitWriteState::Passthrough;
                        return Poll::Ready(Ok(done_len));
                    };

                    while *offset < chunk.len() {
                        match Pin::new(&mut this.inner).poll_write(cx, &chunk[*offset..]) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Ok(0)) => {
                                return Poll::Ready(Err(io::Error::new(
                                    ErrorKind::WriteZero,
                                    "ClientHello parçası yazılamadı",
                                )));
                            }
                            Poll::Ready(Ok(n)) => {
                                *offset += n;
                            }
                            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        }
                    }

                    let moved_chunks = std::mem::take(chunks);
                    let current_idx = *chunk_idx;
                    let orig_len = *original_len;
                    this.state = SplitWriteState::Flushing {
                        chunks: moved_chunks,
                        chunk_idx: current_idx,
                        original_len: orig_len,
                    };
                }
                SplitWriteState::Flushing {
                    chunks,
                    chunk_idx,
                    original_len,
                } => match Pin::new(&mut this.inner).poll_flush(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Ready(Ok(())) => {
                        let next_idx = *chunk_idx + 1;
                        let orig_len = *original_len;
                        if next_idx < chunks.len() {
                            let moved_chunks = std::mem::take(chunks);
                            this.state = SplitWriteState::Sleeping {
                                chunks: moved_chunks,
                                next_chunk_idx: next_idx,
                                sleep: Box::pin(tokio::time::sleep(this.inter_chunk_delay)),
                                original_len: orig_len,
                            };
                        } else {
                            this.state = SplitWriteState::Passthrough;
                            return Poll::Ready(Ok(orig_len));
                        }
                    }
                },
                SplitWriteState::Sleeping {
                    chunks,
                    next_chunk_idx,
                    sleep,
                    original_len,
                } => match sleep.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(()) => {
                        let moved_chunks = std::mem::take(chunks);
                        let idx = *next_chunk_idx;
                        let orig_len = *original_len;
                        this.state = SplitWriteState::Writing {
                            chunks: moved_chunks,
                            chunk_idx: idx,
                            offset: 0,
                            original_len: orig_len,
                        };
                    }
                },
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn make_fake_client_hello(sni: &str) -> Vec<u8> {
        let mut payload = vec![0x01, 0x00, 0x00, 0x20, 0x03, 0x03];
        payload.extend_from_slice(b"RANDOM_HEADER_BYTES_");
        payload.extend_from_slice(sni.as_bytes());
        payload.extend_from_slice(b"_TAIL_EXTENSIONS");

        let mut record = Vec::with_capacity(5 + payload.len());
        record.push(0x16);
        record.push(0x03);
        record.push(0x01);
        let len_u16 = u16::try_from(payload.len()).unwrap_or(0);
        record.extend_from_slice(&len_u16.to_be_bytes());
        record.extend_from_slice(&payload);
        record
    }

    #[test]
    fn tcp_segment_split_preserves_exact_bytes_and_cuts_sni() {
        let raw = make_fake_client_hello("discord.com");
        let chunks = plan_client_hello_chunks(
            &raw,
            "discord.com",
            ClientHelloSplitMode::TcpSegmentSplitSni,
        );
        assert_eq!(chunks.len(), 2);

        let mut reassembled = Vec::new();
        reassembled.extend_from_slice(&chunks[0]);
        reassembled.extend_from_slice(&chunks[1]);
        assert_eq!(reassembled, raw);

        // Tam SNI dizesi tek bir parçada kalmamalı
        assert!(find_subslice(&chunks[0], b"discord.com").is_none());
        assert!(find_subslice(&chunks[1], b"discord.com").is_none());
    }

    #[test]
    fn tls_record_fragment_produces_two_valid_rfc8446_records() {
        let raw = make_fake_client_hello("discord.com");
        let orig_payload = &raw[5..];
        let chunks = plan_client_hello_chunks(
            &raw,
            "discord.com",
            ClientHelloSplitMode::TlsRecordFragmentSni,
        );
        assert_eq!(chunks.len(), 2);

        for chunk in &chunks {
            assert_eq!(chunk[0], 0x16);
            assert_eq!(chunk[1], 0x03);
            assert_eq!(chunk[2], 0x01);
            let declared_len = usize::from(u16::from_be_bytes([chunk[3], chunk[4]]));
            assert_eq!(declared_len, chunk.len() - 5);
            assert!(find_subslice(chunk, b"discord.com").is_none());
        }

        let mut reassembled_payload = Vec::new();
        reassembled_payload.extend_from_slice(&chunks[0][5..]);
        reassembled_payload.extend_from_slice(&chunks[1][5..]);
        assert_eq!(reassembled_payload, orig_payload);
    }

    #[test]
    fn tiny_first_record_has_2_byte_handshake_payload() {
        let raw = make_fake_client_hello("gateway.discord.gg");
        let chunks = plan_client_hello_chunks(
            &raw,
            "gateway.discord.gg",
            ClientHelloSplitMode::TlsRecordFragmentTinyFirst,
        );
        assert_eq!(chunks.len(), 2);
        assert_eq!(u16::from_be_bytes([chunks[0][3], chunks[0][4]]), 2);
        assert_eq!(chunks[0].len(), 7);
    }

    #[tokio::test]
    async fn splitter_writes_chunks_then_switches_to_passthrough() {
        let (client, mut server) = tokio::io::duplex(4096);
        let raw = make_fake_client_hello("discord.com");
        let mut splitter = ClientHelloSplitter::new(
            client,
            "discord.com".to_string(),
            ClientHelloSplitMode::TlsRecordFragmentSni,
            Duration::from_millis(1),
        );

        let write_task = tokio::spawn(async move {
            let written = splitter.write(&raw).await;
            assert_eq!(written.ok(), Some(raw.len()));
            let second = splitter.write_all(b"APP_DATA").await;
            assert!(second.is_ok());
            let _ = splitter.shutdown().await;
        });

        let mut received = Vec::new();
        let read_res = server.read_to_end(&mut received).await;
        assert!(read_res.is_ok());
        assert!(write_task.await.is_ok());

        // 2 TLS kaydı (fazladan 5 bayt ikinci kayıt başlığı) + 8 bayt APP_DATA
        assert!(received.ends_with(b"APP_DATA"));
        assert_eq!(received[0], 0x16);
    }

    #[test]
    fn select_best_split_mode_prefers_reliability_over_single_fast_outlier() {
        let mk_ok = |mode, rtt_ms| LocalSplitProbeResult {
            mode,
            outcome: TlsProbeOutcome::Success {
                tls_version: "TLSv1_3".to_string(),
                cipher_suite: "TLS13_AES_256_GCM_SHA384".to_string(),
                rtt_ms,
            },
        };
        let mk_rst = |mode| LocalSplitProbeResult {
            mode,
            outcome: TlsProbeOutcome::TcpReset { rtt_ms: 40 },
        };

        let probes = vec![
            TargetTcpTlsProbe {
                host: "discord.com".to_string(),
                port: 443,
                target_ip: None,
                tcp_connect: None,
                standard_tls: None,
                local_split_probes: vec![
                    mk_ok(ClientHelloSplitMode::TcpSegmentSplitSni, 50),
                    mk_ok(ClientHelloSplitMode::TlsRecordFragmentTinyFirst, 65),
                    mk_ok(ClientHelloSplitMode::TlsRecordFragmentSni, 75),
                ],
                working_split_mode: Some(ClientHelloSplitMode::TcpSegmentSplitSni),
                classification: TcpTlsClassification::DpiBlockedLocalSplitWorks,
            },
            TargetTcpTlsProbe {
                host: "cdn.discordapp.com".to_string(),
                port: 443,
                target_ip: None,
                tcp_connect: None,
                standard_tls: None,
                local_split_probes: vec![
                    mk_rst(ClientHelloSplitMode::TcpSegmentSplitSni),
                    mk_ok(ClientHelloSplitMode::TlsRecordFragmentTinyFirst, 55),
                    mk_ok(ClientHelloSplitMode::TlsRecordFragmentSni, 70),
                ],
                working_split_mode: Some(ClientHelloSplitMode::TlsRecordFragmentTinyFirst),
                classification: TcpTlsClassification::DpiBlockedLocalSplitWorks,
            },
        ];

        assert_eq!(
            select_best_split_mode(&probes),
            Some(ClientHelloSplitMode::TlsRecordFragmentTinyFirst)
        );
    }
}

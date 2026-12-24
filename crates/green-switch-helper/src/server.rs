use crate::protocol::{HelperRequest, HelperResponse, MAX_IPC_LINE_BYTES};
use std::fs;
use std::future::Future;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;

/// IPC sunucu yapılandırması.
#[derive(Debug, Clone)]
pub struct IpcServerConfig {
    pub socket_path: PathBuf,
    pub allowed_uid: u32,
    pub allow_root_peer: bool,
    pub read_timeout: Duration,
    pub write_timeout: Duration,
    pub max_concurrent_clients: usize,
    pub parent_check_interval: Duration,
}

impl IpcServerConfig {
    pub fn production(socket_path: PathBuf, allowed_uid: u32) -> Self {
        Self {
            socket_path,
            allowed_uid,
            allow_root_peer: true,
            read_timeout: Duration::from_secs(2),
            write_timeout: Duration::from_secs(2),
            max_concurrent_clients: 16,
            parent_check_interval: Duration::from_secs(2),
        }
    }
}

/// İstek işleyici geri çağrımı: `(response, should_exit)` döner.
pub type RequestHandler = Arc<
    dyn Fn(HelperRequest) -> Pin<Box<dyn Future<Output = (HelperResponse, bool)> + Send>>
        + Send
        + Sync,
>;

/// Üst sürecin hayatta olup olmadığını kontrol eden geri çağrım.
pub type ParentAliveCheck = Arc<dyn Fn() -> bool + Send + Sync>;

/// Yetkili peer UID doğrulaması (çekirdek `peer_cred().uid()` sonucu üzerinden).
pub fn is_authorized_peer_uid(peer_uid: u32, allowed_uid: u32, allow_root_peer: bool) -> bool {
    peer_uid == allowed_uid || (allow_root_peer && peer_uid == 0)
}

/// Soket izinlerini (`0o600`) ve (root olarak çalışılıyorsa) sahipliğini (`allowed_uid`) yapılandırır.
///
/// Böylece soket dosyasına sistemdeki diğer yerel kullanıcılar `connect()` bile edemez;
/// buna ek olarak her bağlantıda çekirdek `peer_cred().uid()` kontrolü de uygulanır.
pub fn configure_socket_permissions(socket_path: &Path, allowed_uid: u32) -> std::io::Result<()> {
    fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600))?;
    // Root olarak çalışılıyorsa soket sahipliğini yalnızca yetkili kullanıcıya ver.
    if current_effective_uid() == Some(0) && allowed_uid != 0 {
        std::os::unix::fs::chown(socket_path, Some(allowed_uid), None)?;
        fs::set_permissions(socket_path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

fn current_effective_uid() -> Option<u32> {
    let out = std::process::Command::new("/usr/bin/id")
        .arg("-u")
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8_lossy(&out.stdout).trim().parse().ok()
}

/// Sertleştirilmiş, test edilebilir Unix domain socket IPC sunucusu (A2).
///
/// - Eşzamanlı istemci sayısı `config.max_concurrent_clients` semaforuyla sınırlıdır.
/// - Her istemci bağımsız task'ta okuma/yazma zaman aşımı ve `take(MAX_IPC_LINE_BYTES + 1)`
///   sınırıyla işlenir; sınır aşılırsa veya `\n` eksikse kesilmiş veri ASLA parse edilmez.
/// - `--parent-pid` ve kapatma sinyalleri istemci I/O'sundan tamamen bağımsız çalışır.
pub async fn run_ipc_server(
    config: IpcServerConfig,
    handler: RequestHandler,
    parent_alive: Option<ParentAliveCheck>,
    mut shutdown_rx: tokio::sync::oneshot::Receiver<()>,
) -> std::io::Result<()> {
    if fs::symlink_metadata(&config.socket_path).is_ok() {
        let _ = fs::remove_file(&config.socket_path);
    }

    let listener = UnixListener::bind(&config.socket_path)?;
    configure_socket_permissions(&config.socket_path, config.allowed_uid)?;

    let client_slots = Arc::new(Semaphore::new(config.max_concurrent_clients.max(1)));
    let (exit_tx, mut exit_rx) = tokio::sync::mpsc::channel::<()>(1);
    let mut client_tasks: JoinSet<()> = JoinSet::new();

    let mut parent_check = tokio::time::interval(config.parent_check_interval);
    parent_check.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let _ = parent_check.tick().await;

    loop {
        while client_tasks.try_join_next().is_some() {}

        tokio::select! {
            accept_res = listener.accept() => {
                if let Ok((stream, _addr)) = accept_res {
                    match Arc::clone(&client_slots).try_acquire_owned() {
                        Ok(permit) => {
                            let cfg = config.clone();
                            let h = Arc::clone(&handler);
                            let etx = exit_tx.clone();
                            client_tasks.spawn(async move {
                                handle_connection(stream, permit, cfg, h, etx).await;
                            });
                        }
                        Err(_) => {
                            // Eşzamanlı istemci kapasitesi dolu: yeni task oluşturmadan anında reddet.
                            drop(stream);
                        }
                    }
                }
            }
            _ = &mut shutdown_rx => {
                break;
            }
            _ = exit_rx.recv() => {
                break;
            }
            _ = parent_check.tick() => {
                if let Some(ref check) = parent_alive
                    && !check()
                {
                    break;
                }
            }
        }
    }

    // Önce dinleyiciyi ve soket dosyasını kapat, ardından açık istemci görevlerini iptal et.
    drop(listener);
    let _ = fs::remove_file(&config.socket_path);
    client_tasks.abort_all();
    while client_tasks.join_next().await.is_some() {}
    Ok(())
}

async fn handle_connection(
    mut stream: UnixStream,
    _permit: OwnedSemaphorePermit,
    config: IpcServerConfig,
    handler: RequestHandler,
    exit_tx: tokio::sync::mpsc::Sender<()>,
) {
    // Çekirdek seviyesi UID doğrulaması (`getpeereid` / `LOCAL_PEERCRED`).
    let Ok(cred) = stream.peer_cred() else {
        return;
    };
    if !is_authorized_peer_uid(cred.uid(), config.allowed_uid, config.allow_root_peer) {
        return;
    }

    let (read_half, mut write_half) = stream.split();
    // Sınırı 1 bayt fazlasıyla oku: `buf.len() > MAX_IPC_LINE_BYTES` ise çerçeve aşılmıştır
    // ve kesilmiş ön-ek ASLA işlenmeden reddedilir.
    let mut limited = BufReader::new(read_half).take((MAX_IPC_LINE_BYTES + 1) as u64);
    let mut buf = Vec::new();

    match tokio::time::timeout(config.read_timeout, limited.read_until(b'\n', &mut buf)).await {
        Err(_) => {
            // Okuma zaman aşımı (susan veya yavaş istemci) — bağlantıyı kapat ve slotu serbest bırak.
            return;
        }
        Ok(Err(_)) | Ok(Ok(0)) => return,
        Ok(Ok(_)) => {}
    }

    if buf.len() > MAX_IPC_LINE_BYTES {
        let _ = write_response_with_timeout(
            &mut write_half,
            &HelperResponse::Error {
                user_message_tr: "Geçersiz komut boyutu.".to_string(),
                technical: format!("IPC frame exceeded MAX_IPC_LINE_BYTES ({MAX_IPC_LINE_BYTES})"),
            },
            config.write_timeout,
        )
        .await;
        return;
    }

    if !buf.ends_with(b"\n") {
        let _ = write_response_with_timeout(
            &mut write_half,
            &HelperResponse::Error {
                user_message_tr: "Eksik komut çerçevesi.".to_string(),
                technical: "IPC frame terminated before newline delimiter".to_string(),
            },
            config.write_timeout,
        )
        .await;
        return;
    }

    let raw_line = match std::str::from_utf8(&buf) {
        Ok(s) => s.trim_end_matches(['\r', '\n']),
        Err(err) => {
            let _ = write_response_with_timeout(
                &mut write_half,
                &HelperResponse::Error {
                    user_message_tr: "Geçersiz komut kodlaması.".to_string(),
                    technical: format!("invalid UTF-8 in IPC frame: {err}"),
                },
                config.write_timeout,
            )
            .await;
            return;
        }
    };

    let request = match HelperRequest::parse_strict(raw_line) {
        Ok(req) => req,
        Err(err) => {
            let _ = write_response_with_timeout(
                &mut write_half,
                &HelperResponse::Error {
                    user_message_tr: "İstek anlaşılamadı.".to_string(),
                    technical: err,
                },
                config.write_timeout,
            )
            .await;
            return;
        }
    };

    let (response, should_exit) = (handler)(request).await;
    let _ = write_response_with_timeout(&mut write_half, &response, config.write_timeout).await;
    if should_exit {
        let _ = exit_tx.try_send(());
    }
}

async fn write_response_with_timeout(
    writer: &mut tokio::net::unix::WriteHalf<'_>,
    resp: &HelperResponse,
    write_timeout: Duration,
) -> std::io::Result<()> {
    let mut line = serde_json::to_string(resp).unwrap_or_else(|_| {
        r#"{"type":"error","user_message_tr":"Yanıt oluşturulamadı.","technical":"serialize error"}"#
            .to_string()
    });
    line.push('\n');
    let write_fut = async {
        writer.write_all(line.as_bytes()).await?;
        writer.flush().await
    };
    tokio::time::timeout(write_timeout, write_fut)
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "IPC write timeout"))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::HelperClient;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use tokio::io::AsyncReadExt;

    fn unique_sock(tag: &str) -> PathBuf {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("gs_ipc_{tag}_{}_{id}.sock", std::process::id()))
    }

    fn current_uid() -> u32 {
        let out = std::process::Command::new("/usr/bin/id")
            .arg("-u")
            .output()
            .ok();
        out.and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse().ok())
            .unwrap_or(501)
    }

    fn ping_handler(handled_count: Arc<AtomicUsize>) -> RequestHandler {
        Arc::new(move |req| {
            let counter = Arc::clone(&handled_count);
            Box::pin(async move {
                counter.fetch_add(1, Ordering::SeqCst);
                match req {
                    HelperRequest::Ping => (
                        HelperResponse::Pong {
                            helper_pid: std::process::id(),
                            active_door_id: None,
                            helper_version: env!("CARGO_PKG_VERSION").to_string(),
                        },
                        false,
                    ),
                    HelperRequest::ShutdownHelper => {
                        (HelperResponse::ShuttingDown { restore: None }, true)
                    }
                    _ => (
                        HelperResponse::Error {
                            user_message_tr: "Desteklenmeyen test komutu.".to_string(),
                            technical: "unsupported in mock".to_string(),
                        },
                        false,
                    ),
                }
            })
        })
    }

    async fn wait_for_socket(path: &Path) {
        for _ in 0..40 {
            if path.exists() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[tokio::test]
    async fn silent_client_times_out_and_does_not_block_other_clients() {
        let sock = unique_sock("silent");
        let handled = Arc::new(AtomicUsize::new(0));
        let cfg = IpcServerConfig {
            socket_path: sock.clone(),
            allowed_uid: current_uid(),
            allow_root_peer: false,
            read_timeout: Duration::from_millis(120),
            write_timeout: Duration::from_millis(200),
            max_concurrent_clients: 4,
            parent_check_interval: Duration::from_millis(100),
        };
        let (tx, rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(run_ipc_server(cfg, ping_handler(handled), None, rx));
        wait_for_socket(&sock).await;

        // Susan istemci: bağlanır ama hiç veri göndermez
        let mut silent = UnixStream::connect(&sock).await.ok();
        assert!(silent.is_some());

        // Eşzamanlı geçerli istemci hemen yanıt alabilmeli (susan istemci bloklamamalı)
        let client = HelperClient::new(sock.clone());
        let ping_res = tokio::time::timeout(
            Duration::from_millis(400),
            client.send(&HelperRequest::Ping),
        )
        .await;
        assert!(
            matches!(ping_res, Ok(Ok(HelperResponse::Pong { .. }))),
            "valid client must NOT be blocked by a silent client: {ping_res:?}"
        );

        // Susan istemci okuma zaman aşımından sonra kapatılmalı
        if let Some(ref mut s) = silent {
            let mut buf = [0u8; 64];
            let read_res = tokio::time::timeout(Duration::from_millis(400), s.read(&mut buf)).await;
            assert!(
                matches!(read_res, Ok(Ok(0))),
                "silent client must be closed after read timeout: {read_res:?}"
            );
        }

        let _ = tx.send(());
        let _ = tokio::time::timeout(Duration::from_millis(400), server).await;
    }

    #[tokio::test]
    async fn rejects_payload_without_newline_on_eof() {
        let sock = unique_sock("nonl");
        let handled = Arc::new(AtomicUsize::new(0));
        let cfg = IpcServerConfig {
            socket_path: sock.clone(),
            allowed_uid: current_uid(),
            allow_root_peer: false,
            read_timeout: Duration::from_millis(200),
            write_timeout: Duration::from_millis(200),
            max_concurrent_clients: 4,
            parent_check_interval: Duration::from_millis(100),
        };
        let (tx, rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(run_ipc_server(
            cfg,
            ping_handler(Arc::clone(&handled)),
            None,
            rx,
        ));
        wait_for_socket(&sock).await;

        let stream_res = UnixStream::connect(&sock).await;
        assert!(stream_res.is_ok(), "connect failed: {stream_res:?}");
        if let Ok(mut stream) = stream_res {
            let _ = stream.write_all(br#"{"type":"ping"}"#).await;
            let _ = stream.shutdown().await;
            let mut resp = String::new();
            let _ =
                tokio::time::timeout(Duration::from_millis(300), stream.read_to_string(&mut resp))
                    .await;
            assert_eq!(
                handled.load(Ordering::SeqCst),
                0,
                "unterminated payload without newline must NEVER be executed; resp={resp}"
            );
            assert!(
                resp.contains("\"type\":\"error\""),
                "unterminated payload should return structured error: {resp}"
            );
        }

        let _ = tx.send(());
        let _ = tokio::time::timeout(Duration::from_millis(400), server).await;
    }

    #[tokio::test]
    async fn rejects_oversized_line_without_processing_truncated_prefix() {
        let sock = unique_sock("oversize");
        let handled = Arc::new(AtomicUsize::new(0));
        let cfg = IpcServerConfig {
            socket_path: sock.clone(),
            allowed_uid: current_uid(),
            allow_root_peer: false,
            read_timeout: Duration::from_millis(300),
            write_timeout: Duration::from_millis(300),
            max_concurrent_clients: 4,
            parent_check_interval: Duration::from_millis(100),
        };
        let (tx, rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(run_ipc_server(
            cfg,
            ping_handler(Arc::clone(&handled)),
            None,
            rx,
        ));
        wait_for_socket(&sock).await;

        // Sınırın tam üstünde (MAX_IPC_LINE_BYTES + 128 bayt) geçerli JSON başlangıçlı ama aşırı uzun payload
        // (Baştaki geçerli JSON + boşluk dolgusu -> kesilirse bile geçerli JSON'a dönüşebilir; ASLA işlenmemeli!)
        let mut payload = String::from(r#"{"type":"ping"}"#);
        while payload.len() <= MAX_IPC_LINE_BYTES + 128 {
            payload.push(' ');
        }
        payload.push('\n');

        let stream_res = UnixStream::connect(&sock).await;
        assert!(stream_res.is_ok(), "connect failed: {stream_res:?}");
        if let Ok(mut stream) = stream_res {
            let _ = stream.write_all(payload.as_bytes()).await;
            let _ = stream.flush().await;
            let mut resp = String::new();
            let _ =
                tokio::time::timeout(Duration::from_millis(400), stream.read_to_string(&mut resp))
                    .await;
            assert_eq!(
                handled.load(Ordering::SeqCst),
                0,
                "oversized message must NEVER be processed even if truncated prefix is valid JSON"
            );
            assert!(
                resp.contains("\"type\":\"error\""),
                "oversized line must receive error response: {resp}"
            );
        }

        // Ayrıca newline'sız MAX_IPC_LINE_BYTES + 2048 bayt gönderip açık tutan istemci
        // `take(MAX+1)` sayesinde newline beklemeden anında reddedilmeli (OOM / takılma yok).
        let mut no_nl_huge = String::from(r#"{"type":"ping"}"#);
        while no_nl_huge.len() <= MAX_IPC_LINE_BYTES + 2048 {
            no_nl_huge.push(' ');
        }
        let stream2_res = UnixStream::connect(&sock).await;
        assert!(stream2_res.is_ok(), "connect2 failed: {stream2_res:?}");
        if let Ok(mut stream2) = stream2_res {
            let _ = stream2.write_all(no_nl_huge.as_bytes()).await;
            let _ = stream2.flush().await;
            let mut resp = String::new();
            let read_res = tokio::time::timeout(
                Duration::from_millis(400),
                stream2.read_to_string(&mut resp),
            )
            .await;
            assert!(
                read_res.is_ok(),
                "oversized stream without newline must be rejected immediately, not block until EOF"
            );
            assert_eq!(handled.load(Ordering::SeqCst), 0);
            assert!(
                resp.contains("\"type\":\"error\""),
                "oversized stream without newline must return error: {resp}"
            );
        }

        let _ = tx.send(());
        let _ = tokio::time::timeout(Duration::from_millis(400), server).await;
    }

    #[tokio::test]
    async fn rejects_malformed_json_and_unknown_commands() {
        let sock = unique_sock("malformed");
        let handled = Arc::new(AtomicUsize::new(0));
        let cfg = IpcServerConfig {
            socket_path: sock.clone(),
            allowed_uid: current_uid(),
            allow_root_peer: false,
            read_timeout: Duration::from_millis(200),
            write_timeout: Duration::from_millis(200),
            max_concurrent_clients: 4,
            parent_check_interval: Duration::from_millis(100),
        };
        let (tx, rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(run_ipc_server(
            cfg,
            ping_handler(Arc::clone(&handled)),
            None,
            rx,
        ));
        wait_for_socket(&sock).await;

        for bad in [
            "{not valid json\n",
            "{\"type\":\"exec_shell\",\"cmd\":\"id\"}\n",
            "{\"type\":\"ping\",\"extra\":123}\n",
        ] {
            let stream_res = UnixStream::connect(&sock).await;
            assert!(stream_res.is_ok(), "connect failed: {stream_res:?}");
            if let Ok(mut stream) = stream_res {
                let _ = stream.write_all(bad.as_bytes()).await;
                let _ = stream.flush().await;
                let mut resp = String::new();
                let _ = tokio::time::timeout(
                    Duration::from_millis(300),
                    stream.read_to_string(&mut resp),
                )
                .await;
                assert!(
                    resp.contains("\"type\":\"error\""),
                    "expected error for {bad:?}, got {resp:?}"
                );
            }
        }
        assert_eq!(handled.load(Ordering::SeqCst), 0);

        let _ = tx.send(());
        let _ = tokio::time::timeout(Duration::from_millis(400), server).await;
    }

    #[tokio::test]
    async fn enforces_max_concurrent_clients_and_recovers_after_disconnect() {
        let sock = unique_sock("flood");
        let handled = Arc::new(AtomicUsize::new(0));
        let cfg = IpcServerConfig {
            socket_path: sock.clone(),
            allowed_uid: current_uid(),
            allow_root_peer: false,
            read_timeout: Duration::from_millis(250),
            write_timeout: Duration::from_millis(200),
            max_concurrent_clients: 2,
            parent_check_interval: Duration::from_millis(100),
        };
        let (tx, rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(run_ipc_server(cfg, ping_handler(handled), None, rx));
        wait_for_socket(&sock).await;

        // 2 susan istemci tüm slotları doldurur
        let s1 = UnixStream::connect(&sock).await;
        let s2 = UnixStream::connect(&sock).await;
        assert!(s1.is_ok() && s2.is_ok());
        let (_s1, _s2) = (s1.ok(), s2.ok());
        tokio::time::sleep(Duration::from_millis(40)).await;

        // 3. istemci slot dolduğu için hızla reddedilmeli (askıda kalmamalı)
        let s3_res = UnixStream::connect(&sock).await;
        assert!(s3_res.is_ok(), "s3 connect failed: {s3_res:?}");
        if let Ok(mut s3) = s3_res {
            let _ = s3.write_all(b"{\"type\":\"ping\"}\n").await;
            let mut buf = [0u8; 256];
            let res = tokio::time::timeout(Duration::from_millis(120), s3.read(&mut buf)).await;
            assert!(
                matches!(res, Ok(Ok(0)) | Ok(Err(_))),
                "excess client above max_concurrent_clients must be rejected immediately: {res:?}"
            );
        }

        // Slotlar timeout sonrası serbest kalınca yeni istemci başarıyla Ping almalı
        tokio::time::sleep(Duration::from_millis(300)).await;
        let client = HelperClient::new(sock.clone());
        let ok_res = tokio::time::timeout(
            Duration::from_millis(400),
            client.send(&HelperRequest::Ping),
        )
        .await;
        assert!(
            matches!(ok_res, Ok(Ok(HelperResponse::Pong { .. }))),
            "server must recover cleanly after client flood: {ok_res:?}"
        );

        let _ = tx.send(());
        let _ = tokio::time::timeout(Duration::from_millis(400), server).await;
    }

    #[tokio::test]
    async fn handles_mid_stream_disconnect_without_affecting_next_client() {
        let sock = unique_sock("mid_drop");
        let handled = Arc::new(AtomicUsize::new(0));
        let cfg = IpcServerConfig {
            socket_path: sock.clone(),
            allowed_uid: current_uid(),
            allow_root_peer: false,
            read_timeout: Duration::from_millis(200),
            write_timeout: Duration::from_millis(200),
            max_concurrent_clients: 4,
            parent_check_interval: Duration::from_millis(100),
        };
        let (tx, rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(run_ipc_server(
            cfg,
            ping_handler(Arc::clone(&handled)),
            None,
            rx,
        ));
        wait_for_socket(&sock).await;

        let broken_res = UnixStream::connect(&sock).await;
        assert!(broken_res.is_ok());
        if let Ok(mut broken) = broken_res {
            let _ = broken.write_all(br#"{"type":"pi"#).await;
            drop(broken);
        }

        let client = HelperClient::new(sock.clone());
        let res = tokio::time::timeout(
            Duration::from_millis(400),
            client.send(&HelperRequest::Ping),
        )
        .await;
        assert!(matches!(res, Ok(Ok(HelperResponse::Pong { .. }))));
        assert_eq!(handled.load(Ordering::SeqCst), 1);

        let _ = tx.send(());
        let _ = tokio::time::timeout(Duration::from_millis(400), server).await;
    }

    #[tokio::test]
    async fn parent_death_exits_server_independently_of_stuck_client() {
        let sock = unique_sock("parent_die");
        let handled = Arc::new(AtomicUsize::new(0));
        let alive = Arc::new(AtomicBool::new(true));
        let alive_check: ParentAliveCheck = {
            let flag = Arc::clone(&alive);
            Arc::new(move || flag.load(Ordering::SeqCst))
        };
        let cfg = IpcServerConfig {
            socket_path: sock.clone(),
            allowed_uid: current_uid(),
            allow_root_peer: false,
            read_timeout: Duration::from_secs(5),
            write_timeout: Duration::from_millis(200),
            max_concurrent_clients: 4,
            parent_check_interval: Duration::from_millis(50),
        };
        let (_tx, rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(run_ipc_server(
            cfg,
            ping_handler(handled),
            Some(alive_check),
            rx,
        ));
        wait_for_socket(&sock).await;

        // Susan istemci bağlı (5 sn timeout) iken parent ölüyor -> sunucu 5 sn beklememeli!
        let stuck_res = UnixStream::connect(&sock).await;
        assert!(stuck_res.is_ok());
        let _stuck = stuck_res.ok();
        tokio::time::sleep(Duration::from_millis(30)).await;
        alive.store(false, Ordering::SeqCst);

        let exit_res = tokio::time::timeout(Duration::from_millis(400), server).await;
        assert!(
            exit_res.is_ok(),
            "server must shut down on parent death even while a client is stuck"
        );
        assert!(
            !sock.exists(),
            "socket file must be removed on parent-death shutdown"
        );
    }

    #[tokio::test]
    async fn rejects_unauthorized_peer_uid_and_sets_0600_socket_mode() {
        let sock = unique_sock("auth_uid");
        let handled = Arc::new(AtomicUsize::new(0));
        let my_uid = current_uid();
        let other_uid = if my_uid == 99_999 { 99_998 } else { 99_999 };

        assert!(is_authorized_peer_uid(my_uid, my_uid, false));
        assert!(!is_authorized_peer_uid(my_uid, other_uid, false));
        assert!(!is_authorized_peer_uid(0, other_uid, false));
        assert!(is_authorized_peer_uid(0, other_uid, true));

        let cfg = IpcServerConfig {
            socket_path: sock.clone(),
            allowed_uid: other_uid,
            allow_root_peer: false,
            read_timeout: Duration::from_millis(200),
            write_timeout: Duration::from_millis(200),
            max_concurrent_clients: 4,
            parent_check_interval: Duration::from_millis(100),
        };
        let (tx, rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(run_ipc_server(
            cfg,
            ping_handler(Arc::clone(&handled)),
            None,
            rx,
        ));
        wait_for_socket(&sock).await;

        // Soket dosya izni 0o600 olmalı (0o666 DEĞİL!)
        let mode = fs::symlink_metadata(&sock)
            .map(|m| m.permissions().mode() & 0o777)
            .unwrap_or(0);
        assert_eq!(
            mode, 0o600,
            "IPC socket must have strict 0o600 permissions, got {mode:#o}"
        );

        // Yetkisiz UID (my_uid != other_uid) bağlantısı reddedilmeli
        let client = HelperClient::new(sock.clone());
        let res = tokio::time::timeout(
            Duration::from_millis(300),
            client.send(&HelperRequest::Ping),
        )
        .await;
        assert!(
            !matches!(res, Ok(Ok(HelperResponse::Pong { .. }))),
            "unauthorized peer UID must be rejected"
        );
        assert_eq!(handled.load(Ordering::SeqCst), 0);

        let _ = tx.send(());
        let _ = tokio::time::timeout(Duration::from_millis(400), server).await;
    }
}

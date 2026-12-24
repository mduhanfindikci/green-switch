use crate::protocol::{DEFAULT_SOCKET_PATH, HelperRequest, HelperResponse, MAX_IPC_LINE_BYTES};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::time::timeout;

const IPC_TIMEOUT: Duration = Duration::from_secs(12);
const PING_TIMEOUT: Duration = Duration::from_millis(500);

/// Yardımcı istemci hataları.
#[derive(Debug)]
pub enum HelperClientError {
    NotRunning(String),
    Timeout,
    Io(std::io::Error),
    Codec(String),
}

impl std::fmt::Display for HelperClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotRunning(msg) => write!(f, "Yardımcı servis çalışmıyor: {msg}"),
            Self::Timeout => write!(f, "Yardımcı servis zaman aşımına uğradı"),
            Self::Io(err) => write!(f, "Soket G/Ç hatası: {err}"),
            Self::Codec(msg) => write!(f, "IPC veri hatası: {msg}"),
        }
    }
}

impl std::error::Error for HelperClientError {}

pub fn default_socket_path() -> PathBuf {
    PathBuf::from(DEFAULT_SOCKET_PATH)
}

/// Standart kullanıcı (UI) tarafındaki yerel Unix soket istemcisi.
#[derive(Debug, Clone)]
pub struct HelperClient {
    socket_path: PathBuf,
}

impl HelperClient {
    pub fn new(socket_path: PathBuf) -> Self {
        Self { socket_path }
    }

    pub fn default_local() -> Self {
        Self::new(default_socket_path())
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Yardımcı servisin o an yanıt verip vermediğini hızlı (500 ms) kontrol eder.
    pub async fn ping(&self) -> bool {
        self.ping_version().await.is_some()
    }

    /// Yardımcı servise `Ping` gönderir ve çalışan yardımcının sürüm dizesini döndürür.
    pub async fn ping_version(&self) -> Option<String> {
        match timeout(PING_TIMEOUT, self.send_inner(&HelperRequest::Ping)).await {
            Ok(Ok(HelperResponse::Pong { helper_version, .. })) => Some(helper_version),
            _ => None,
        }
    }

    /// Tek bir tipli istek gönderip yanıtını okur.
    pub async fn send(&self, request: &HelperRequest) -> Result<HelperResponse, HelperClientError> {
        timeout(IPC_TIMEOUT, self.send_inner(request))
            .await
            .map_err(|_| HelperClientError::Timeout)?
    }

    async fn send_inner(
        &self,
        request: &HelperRequest,
    ) -> Result<HelperResponse, HelperClientError> {
        let stream = UnixStream::connect(&self.socket_path)
            .await
            .map_err(|err| HelperClientError::NotRunning(err.to_string()))?;

        let (read_half, mut write_half) = stream.into_split();
        let mut line = serde_json::to_string(request)
            .map_err(|err| HelperClientError::Codec(err.to_string()))?;
        line.push('\n');

        write_half
            .write_all(line.as_bytes())
            .await
            .map_err(HelperClientError::Io)?;
        write_half.flush().await.map_err(HelperClientError::Io)?;

        let mut limited = BufReader::new(read_half).take((MAX_IPC_LINE_BYTES + 1) as u64);
        let mut resp_buf = Vec::new();
        let n = limited
            .read_until(b'\n', &mut resp_buf)
            .await
            .map_err(HelperClientError::Io)?;
        if n == 0 {
            return Err(HelperClientError::Codec(
                "Yardımcı yanıt vermeden bağlantıyı kapattı".to_string(),
            ));
        }
        if resp_buf.len() > MAX_IPC_LINE_BYTES {
            return Err(HelperClientError::Codec(
                "Yardımcı yanıtı azami IPC çerçeve boyutunu aştı".to_string(),
            ));
        }
        if !resp_buf.ends_with(b"\n") {
            return Err(HelperClientError::Codec(
                "Yardımcı yanıtı satır sonu olmadan kesildi".to_string(),
            ));
        }
        let resp_line = std::str::from_utf8(&resp_buf)
            .map_err(|err| HelperClientError::Codec(format!("Geçersiz UTF-8 yanıtı: {err}")))?;

        serde_json::from_str::<HelperResponse>(resp_line.trim_end_matches(['\r', '\n']))
            .map_err(|err| HelperClientError::Codec(err.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::UnixListener;

    fn unique_client_sock(tag: &str) -> PathBuf {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("gs_cli_{tag}_{}_{id}.sock", std::process::id()))
    }

    #[tokio::test]
    async fn client_rejects_oversized_and_unterminated_responses() {
        let sock = unique_client_sock("resp_guard");
        let _ = std::fs::remove_file(&sock);
        let listener_res = UnixListener::bind(&sock);
        assert!(listener_res.is_ok(), "bind failed: {listener_res:?}");
        if let Ok(listener) = listener_res {
            let server = tokio::spawn(async move {
                // 1. Aşırı uzun yanıt (> MAX_IPC_LINE_BYTES)
                if let Ok((mut s, _)) = listener.accept().await {
                    let mut huge = vec![b' '; MAX_IPC_LINE_BYTES + 64];
                    huge.push(b'\n');
                    let _ = s.write_all(&huge).await;
                }
                // 2. Satır sonu (\n) olmadan kesilen yanıt
                if let Ok((mut s, _)) = listener.accept().await {
                    let _ = s
                        .write_all(br#"{"type":"pong","helper_pid":1,"active_door_id":null}"#)
                        .await;
                    let _ = s.shutdown().await;
                }
            });

            let client = HelperClient::new(sock.clone());
            let r1 = client.send(&HelperRequest::Ping).await;
            assert!(
                matches!(r1, Err(HelperClientError::Codec(_))),
                "oversized server response must be rejected: {r1:?}"
            );
            let r2 = client.send(&HelperRequest::Ping).await;
            assert!(
                matches!(r2, Err(HelperClientError::Codec(_))),
                "unterminated server response must be rejected: {r2:?}"
            );

            let _ = server.await;
        }
        let _ = std::fs::remove_file(&sock);
    }
}

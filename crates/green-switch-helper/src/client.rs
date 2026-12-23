use crate::protocol::{DEFAULT_SOCKET_PATH, HelperRequest, HelperResponse};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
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

    /// Yardımcı servisin o an yanıt verip vermediğini hızlı (800 ms) kontrol eder.
    pub async fn ping(&self) -> bool {
        matches!(
            timeout(PING_TIMEOUT, self.send_inner(&HelperRequest::Ping)).await,
            Ok(Ok(HelperResponse::Pong { .. }))
        )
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

        let mut reader = BufReader::new(read_half);
        let mut resp_line = String::new();
        let n = reader
            .read_line(&mut resp_line)
            .await
            .map_err(HelperClientError::Io)?;
        if n == 0 {
            return Err(HelperClientError::Codec(
                "Yardımcı yanıt vermeden bağlantıyı kapattı".to_string(),
            ));
        }

        serde_json::from_str::<HelperResponse>(resp_line.trim())
            .map_err(|err| HelperClientError::Codec(err.to_string()))
    }
}

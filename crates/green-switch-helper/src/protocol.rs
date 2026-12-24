use green_switch_engine::EngineStatsSnapshot;
use green_switch_netguard::{LeaseStatus, RestoreReport, UninstallExecutionReport};
use serde::{Deserialize, Serialize};

/// Yardımcının dinlediği sabit yerel Unix domain socket yolu.
pub const DEFAULT_SOCKET_PATH: &str = "/var/run/com.greenswitch.app.helper.sock";

/// Tek bir IPC satırı için azami boyut (64 KiB — bellek taşması koruması).
pub const MAX_IPC_LINE_BYTES: usize = 65_536;

/// Yetkisiz UI sürecinden minimal root yardımcısına gönderilebilecek sabit komutlar.
///
/// Güvenlik kuralı (A1): `UninstallAll` istemciden `user_home` veya `post_exit_wait_pid`
/// kabul etmez; root yardımcı yalnızca sabit sistem yollarını temizler.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum HelperRequest {
    Ping,
    GetStatus,
    StartDoor { door_id: String },
    StopDoor,
    RestoreNetwork,
    UninstallAll { include_app_bundle: bool },
    ShutdownHelper,
}

/// Yardımcının UI sürecine döndüğü tipli yanıtlar.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HelperResponse {
    Pong {
        helper_pid: u32,
        active_door_id: Option<String>,
    },
    Status {
        active_door_id: Option<String>,
        lease_status: Option<LeaseStatus>,
        stats: Option<EngineStatsSnapshot>,
    },
    DoorStarted {
        door_id: String,
        lease_status: Option<LeaseStatus>,
    },
    DoorStopped {
        restore: RestoreReport,
    },
    NetworkRestored {
        restore: RestoreReport,
    },
    Uninstalled {
        report: UninstallExecutionReport,
    },
    ShuttingDown {
        restore: Option<RestoreReport>,
    },
    Error {
        user_message_tr: String,
        technical: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipc_messages_roundtrip_json_cleanly() {
        let req = HelperRequest::StartDoor {
            door_id: "discord".to_string(),
        };
        let encoded = serde_json::to_string(&req);
        assert!(encoded.is_ok());
        if let Ok(json) = encoded {
            let decoded: Result<HelperRequest, _> = serde_json::from_str(&json);
            assert!(matches!(
                decoded,
                Ok(HelperRequest::StartDoor { ref door_id }) if door_id == "discord"
            ));
        }

        let resp = HelperResponse::Pong {
            helper_pid: 1234,
            active_door_id: Some("discord".to_string()),
        };
        let enc_resp = serde_json::to_string(&resp);
        assert!(enc_resp.is_ok());
    }

    #[test]
    fn uninstall_all_rejects_client_supplied_user_home_and_unknown_fields() {
        let injected = r#"{"type":"uninstall_all","include_app_bundle":false,"user_home":"/Users/victim","post_exit_wait_pid":1234}"#;
        let decoded: Result<HelperRequest, _> = serde_json::from_str(injected);
        assert!(
            decoded.is_err(),
            "root helper must reject client-supplied user_home and post_exit_wait_pid"
        );
    }
}

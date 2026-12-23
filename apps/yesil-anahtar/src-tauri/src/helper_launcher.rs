use green_switch_helper::{DEFAULT_SOCKET_PATH, HelperClient, HelperRequest, HelperResponse};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

/// Çalışan yardımcı ikilisinin (`green-switch-helper`) yolunu güvenli biçimde bulur.
pub fn locate_helper_binary() -> Result<PathBuf, String> {
    let mut candidates = Vec::new();

    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        // 1. Aynı klasörde (cargo build / target/debug veya .app/Contents/MacOS/)
        candidates.push(dir.join("green-switch-helper"));
        // 2. Bir üst klasörlerden debug/release geliştirme yolu
        if let Some(parent) = dir.parent() {
            candidates.push(parent.join("green-switch-helper"));
        }
    }

    // 3. Çalışma dizininden yerel Cargo derleme yolları
    if let Ok(cwd) = std::env::current_dir() {
        candidates.push(cwd.join("target/release/green-switch-helper"));
        candidates.push(cwd.join("target/debug/green-switch-helper"));
    }

    // 4. Kurulu sistem yolu (varsa)
    candidates.push(PathBuf::from(
        "/Library/PrivilegedHelperTools/tr.yesilanahtar.helper",
    ));

    for path in candidates {
        if path.is_file() {
            return Ok(path);
        }
    }

    Err(
        "green-switch-helper yürütülebilir dosyası bulunamadı. Önce `cargo build -p green-switch-helper` çalıştırın."
            .to_string(),
    )
}

/// Yardımcı servis zaten ayaktaysa `Ok(())` döner; değilse standart macOS Touch ID / şifre
/// penceresiyle minimal `green-switch-helper` sürecini yalnızca bu kullanıcıya özel başlatır.
pub async fn ensure_helper_running(client: &HelperClient) -> Result<(), String> {
    if matches!(
        client.send(&HelperRequest::Ping).await,
        Ok(HelperResponse::Pong { .. })
    ) {
        return Ok(());
    }

    let helper_bin = locate_helper_binary()?;
    let uid = current_user_uid()?;
    let ui_pid = std::process::id();

    launch_helper_via_macos_auth(&helper_bin, DEFAULT_SOCKET_PATH, uid, ui_pid)?;

    // Yardımcının soketi açmasını bekle (en fazla 6 saniye)
    for _ in 0..30 {
        tokio::time::sleep(Duration::from_millis(200)).await;
        if matches!(
            client.send(&HelperRequest::Ping).await,
            Ok(HelperResponse::Pong { .. })
        ) {
            return Ok(());
        }
    }

    Err("Yardımcı servis başlatıldı ancak yanıt vermedi. Tekrar deneyin.".to_string())
}

/// Yalnızca sabit ve doğrulanmış `green-switch-helper` ikilisini macOS yönetici onayıyla başlatır.
/// Dışarıdan kullanıcı girdisi kabul edilmez; stdout/stderr `/dev/null`'a yönlendirilir (0 disk logu).
fn launch_helper_via_macos_auth(
    helper_bin: &Path,
    socket_path: &str,
    allowed_uid: u32,
    parent_pid: u32,
) -> Result<(), String> {
    let bin_str = helper_bin
        .to_str()
        .ok_or_else(|| "Yardımcı yolu geçerli UTF-8 değil".to_string())?;

    // Tek tırnak kaçışlı shell komutu — boşluk içeren proje yollarında (`green switch`) tam güvenli!
    let shell_cmd = format!(
        "nohup {} --socket {} --allowed-uid {} --parent-pid {} >/dev/null 2>&1 &",
        shell_single_quote(bin_str),
        shell_single_quote(socket_path),
        allowed_uid,
        parent_pid
    );

    let apple_script = format!(
        "do shell script \"{}\" with administrator privileges with prompt \"Yeşil Anahtar, yalnızca seçili kapı için geçici sanal ağ arayüzü açmak istiyor.\"",
        escape_applescript_string(&shell_cmd)
    );

    let output = Command::new("/usr/bin/osascript")
        .args(["-e", &apple_script])
        .output()
        .map_err(|err| format!("macOS yetki penceresi açılamadı: {err}"))?;

    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        if stderr.contains("-128") || stderr.to_ascii_lowercase().contains("user canceled") {
            Err("Yönetici izni iptal edildi. Ağ ayarlarınıza dokunulmadı.".to_string())
        } else {
            Err(format!("Yönetici onayı alınamadı: {stderr}"))
        }
    }
}

pub fn current_user_uid() -> Result<u32, String> {
    let out = Command::new("/usr/bin/id")
        .arg("-u")
        .output()
        .map_err(|e| format!("Kullanıcı kimliği okunamadı: {e}"))?;
    let s = String::from_utf8_lossy(&out.stdout);
    s.trim()
        .parse::<u32>()
        .map_err(|e| format!("UID çözümlenemedi: {e}"))
}

pub fn current_user_home() -> String {
    std::env::var("HOME").unwrap_or_else(|_| "/tmp".to_string())
}

fn shell_single_quote(input: &str) -> String {
    format!("'{}'", input.replace('\'', "'\\''"))
}

fn escape_applescript_string(input: &str) -> String {
    input.replace('\\', "\\\\").replace('"', "\\\"")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_and_applescript_escaping_handle_spaces_safely() {
        let quoted = shell_single_quote("/Users/duhan/Projeler/green switch/target/debug/green-switch-helper");
        assert_eq!(
            quoted,
            "'/Users/duhan/Projeler/green switch/target/debug/green-switch-helper'"
        );

        let escaped = escape_applescript_string("echo \"a\\b\"");
        assert_eq!(escaped, "echo \\\"a\\\\b\\\"");
    }
}

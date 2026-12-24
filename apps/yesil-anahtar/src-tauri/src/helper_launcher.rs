use green_switch_helper::{DEFAULT_SOCKET_PATH, HelperClient};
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
        "/Library/PrivilegedHelperTools/com.greenswitch.app.helper",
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
pub async fn ensure_helper_running(client: &HelperClient, lang: &str) -> Result<(), String> {
    if client.ping().await {
        return Ok(());
    }

    let helper_bin = locate_helper_binary()?;
    let uid = current_user_uid()?;
    let ui_pid = std::process::id();
    let lang_owned = lang.to_string();

    tokio::task::spawn_blocking(move || {
        launch_helper_via_macos_auth(&helper_bin, DEFAULT_SOCKET_PATH, uid, ui_pid, &lang_owned)
    })
    .await
    .map_err(|err| format!("Auth task error: {err}"))??;

    // Yardımcının soketi açmasını bekle (normalde ~20-40 ms içinde hazır olur, en fazla ~3.5 sn)
    for attempt in 0..50 {
        let wait_ms = if attempt < 20 { 25 } else { 100 };
        tokio::time::sleep(Duration::from_millis(wait_ms)).await;
        if client.ping().await {
            return Ok(());
        }
    }

    if lang == "en" {
        Err("Helper started but did not respond in time. Please try again.".to_string())
    } else {
        Err("Yardımcı servis başlatıldı ancak yanıt vermedi. Tekrar deneyin.".to_string())
    }
}

/// Yalnızca sabit ve doğrulanmış `green-switch-helper` ikilisini macOS yönetici onayıyla başlatır.
///
/// NOT: macOS `/usr/bin/nohup`, `authtrampoline` (root system domain) içinde
/// `_vprocmgr_detach_from_console` çağrısıyla "Session adoption is only allowed in user domains"
/// hatası verip `green-switch-helper`'ı hiç başlatmadan çıkabilir. Bu yüzden POSIX `trap '' HUP;`
/// + `</dev/null >/dev/null 2>&1 &` (Apple TN2065) kullanılır: sıfır disk logu, sıfır takılma, ~20 ms açılış.
fn build_helper_launch_shell_cmd(
    bin_str: &str,
    socket_path: &str,
    allowed_uid: u32,
    parent_pid: u32,
) -> String {
    format!(
        "trap '' HUP; {} --socket {} --allowed-uid {} --parent-pid {} </dev/null >/dev/null 2>&1 &",
        shell_single_quote(bin_str),
        shell_single_quote(socket_path),
        allowed_uid,
        parent_pid
    )
}

fn launch_helper_via_macos_auth(
    helper_bin: &Path,
    socket_path: &str,
    allowed_uid: u32,
    parent_pid: u32,
    lang: &str,
) -> Result<(), String> {
    let bin_str = helper_bin
        .to_str()
        .ok_or_else(|| "Helper path is not valid UTF-8".to_string())?;

    let shell_cmd = build_helper_launch_shell_cmd(bin_str, socket_path, allowed_uid, parent_pid);

    let prompt_text = if lang == "en" {
        "Green Switch wants to open a temporary split-routing interface for your selected door."
    } else {
        "Green Switch, yalnızca seçili kapı için geçici sanal ağ arayüzü açmak istiyor."
    };

    let apple_script = format!(
        "do shell script \"{}\" with administrator privileges with prompt \"{}\"",
        escape_applescript_string(&shell_cmd),
        escape_applescript_string(prompt_text)
    );

    let output = Command::new("/usr/bin/osascript")
        .args(["-e", &apple_script])
        .stdin(std::process::Stdio::null())
        .output()
        .map_err(|err| format!("Could not open macOS authorization dialog: {err}"))?;

    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        if stderr.contains("-128") || stderr.to_ascii_lowercase().contains("user canceled") {
            if lang == "en" {
                Err("Administrator permission was canceled. Your network settings were not changed.".to_string())
            } else {
                Err("Yönetici izni iptal edildi. Ağ ayarlarınıza dokunulmadı.".to_string())
            }
        } else if lang == "en" {
            Err(format!("Administrator approval failed: {stderr}"))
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
        let quoted = shell_single_quote(
            "/Users/duhan/Projeler/green switch/target/debug/green-switch-helper",
        );
        assert_eq!(
            quoted,
            "'/Users/duhan/Projeler/green switch/target/debug/green-switch-helper'"
        );

        let escaped = escape_applescript_string("echo \"a\\b\"");
        assert_eq!(escaped, "echo \\\"a\\\\b\\\"");

        let cmd = build_helper_launch_shell_cmd(
            "/Users/duhan/Projeler/green switch/dist/GreenSwitch.app/Contents/MacOS/green-switch-helper",
            "/var/run/com.greenswitch.app.helper.sock",
            501,
            12345,
        );
        assert!(cmd.starts_with("trap '' HUP; "));
        assert!(!cmd.contains("nohup"));
        assert!(cmd.ends_with("</dev/null >/dev/null 2>&1 &"));
    }
}

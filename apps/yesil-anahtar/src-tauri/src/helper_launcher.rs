//! Privileged helper installation, verification, and launch boundary (A3).
//!
//! # Security & Trust Boundary (No Apple Developer ID Assumed)
//! - The privileged helper MUST NEVER be executed as `root` directly from a user-writable
//!   `.app` bundle or build directory. It is installed atomically as `root:wheel` (`0755`)
//!   into `/Library/PrivilegedHelperTools/com.greenswitch.app.helper` and launched ONLY
//!   from that fixed system path.
//! - Source validation rejects symlinks, non-regular files, empty/oversized files, and
//!   group/world-writable binaries, then computes SHA-256 using `O_NOFOLLOW`. During the
//!   elevated install step, the source is copied into a root-owned `0700` staging directory
//!   inside `/Library/PrivilegedHelperTools/`, `chown 0:0 && chmod 0755` is applied, SHA-256
//!   is re-verified on the root-owned copy, and `mv -f` performs an atomic same-filesystem
//!   `rename(2)` into place.
//! - **Important honest caveat (TOCTOU & identity):** SHA-256 verification on the staged copy
//!   proves copy integrity (the installed binary matches what the UI hashed), NOT publisher
//!   identity! Without an Apple Developer ID signature, a local attacker who already controls
//!   the user's account could modify the user-writable `.app` binary before the UI hashes it
//!   (or between user-space validation and root staging copy). This matches the single-user
//!   Mac threat model where the user verifies the release ZIP SHA-256 before opening the app.
//! - **Technical Debt (`SMAppService`):** Once an Apple Developer ID certificate is available,
//!   replace `osascript` + atomic file install with macOS `SMAppService` (macOS 13+) backed
//!   by hardened runtime + Developer ID code signing + designated requirement verification.

use green_switch_helper::{DEFAULT_SOCKET_PATH, HelperClient, HelperRequest};
use green_switch_netguard::sha256_file_nofollow;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::time::Duration;

/// Sabit macOS ayrıcalıklı yardımcı dizini (`root:wheel`, `0755`).
pub const INSTALLED_HELPER_DIR: &str = "/Library/PrivilegedHelperTools";

/// Sabit macOS ayrıcalıklı yardımcı ikili yolu — root yalnızca buradan çalışabilir.
pub const INSTALLED_HELPER_PATH: &str = "/Library/PrivilegedHelperTools/com.greenswitch.app.helper";

/// Bu UI sürümünün beklediği yardımcı sürümü.
pub const EXPECTED_HELPER_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Makul azami yardımcı ikili boyutu (64 MiB — bozuk/beklenmedik dosya koruması).
const MAX_HELPER_BINARY_BYTES: u64 = 64 * 1024 * 1024;

/// Doğrulanmış kaynak yardımcı ikilisi.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedSourceHelper {
    pub path: PathBuf,
    pub sha256_hex: String,
    pub size_bytes: u64,
}

/// `/Library/PrivilegedHelperTools` içindeki kurulu yardımcının denetim durumu.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstalledHelperStatus {
    UpToDate { sha256_hex: String, version: String },
    NeedsInstall { reason: String },
}

/// Kaynak yardımcı ikili adaylarını üretir.
///
/// Güvenlik kuralı (A3): Release derlemelerinde (`allow_dev_fallbacks == false`)
/// `current_dir()`, `target/` ve üst dizin geliştirme fallback'leri KESİNLİKLE kapalıdır;
/// yalnızca yürütülen uygulamanın yanındaki (`.app/Contents/MacOS/green-switch-helper`)
/// paket içi ikili kabul edilir.
pub fn source_helper_candidates(
    exe_path: Option<&Path>,
    cwd: Option<&Path>,
    allow_dev_fallbacks: bool,
) -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    if let Some(exe) = exe_path
        && let Some(dir) = exe.parent()
    {
        candidates.push(dir.join("green-switch-helper"));
        if allow_dev_fallbacks && let Some(parent) = dir.parent() {
            candidates.push(parent.join("green-switch-helper"));
        }
    }
    if allow_dev_fallbacks && let Some(cwd_dir) = cwd {
        candidates.push(cwd_dir.join("target/release/green-switch-helper"));
        candidates.push(cwd_dir.join("target/debug/green-switch-helper"));
    }
    candidates
}

/// Paket içi kaynak yardımcı ikilisini bulur ve normal dosya / symlink / izin / SHA-256
/// kontrollerinden geçirir.
pub fn locate_and_validate_source_helper() -> Result<ValidatedSourceHelper, String> {
    let exe = std::env::current_exe().ok();
    let cwd = if cfg!(debug_assertions) {
        std::env::current_dir().ok()
    } else {
        None
    };
    let candidates =
        source_helper_candidates(exe.as_deref(), cwd.as_deref(), cfg!(debug_assertions));

    let mut last_err = None;
    for path in candidates {
        if fs::symlink_metadata(&path).is_err() {
            continue;
        }
        match validate_source_helper_binary(&path) {
            Ok(valid) => return Ok(valid),
            Err(err) => last_err = Some(err),
        }
    }

    if let Some(err) = last_err {
        Err(format!(
            "Yardımcı ikili güvenlik doğrulamasından geçemedi: {err}"
        ))
    } else {
        Err(
            "green-switch-helper kaynak ikilisi bulunamadı. Uygulama paketini yeniden kurun."
                .to_string(),
        )
    }
}

/// Kaynak yardımcı ikilisini doğrular:
/// - Mutlak yol, `..`/`.` traversal yok
/// - Kendisi ve hemen üst dizini symlink DEĞİL
/// - Normal dosya (`is_file()`), boş değil, `<= 64 MiB`
/// - Çalıştırılabilir (`mode & 0o111 != 0`), grup/dünya yazılabilir değil (`mode & 0o022 == 0`),
///   setuid/setgid bitleri kapalı (`mode & 0o6000 == 0`)
/// - `O_NOFOLLOW` ile okunarak SHA-256 özeti hesaplanır.
pub fn validate_source_helper_binary(path: &Path) -> Result<ValidatedSourceHelper, String> {
    if !path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(format!("invalid source helper path: {}", path.display()));
    }
    let path_str = path
        .to_str()
        .ok_or_else(|| "source helper path is not valid UTF-8".to_string())?;
    if path_str.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
        return Err("source helper path contains forbidden control characters".to_string());
    }

    if let Some(parent) = path.parent() {
        let parent_meta = fs::symlink_metadata(parent).map_err(|e| {
            format!(
                "source helper parent directory unreadable ({}): {e}",
                parent.display()
            )
        })?;
        if parent_meta.file_type().is_symlink() || !parent_meta.is_dir() {
            return Err(format!(
                "source helper parent must be a real directory, not a symlink: {}",
                parent.display()
            ));
        }
    }

    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("source helper unreadable ({}): {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!(
            "source helper must not be a symlink: {}",
            path.display()
        ));
    }
    if !meta.is_file() {
        return Err(format!(
            "source helper must be a regular file: {}",
            path.display()
        ));
    }
    if meta.len() == 0 || meta.len() > MAX_HELPER_BINARY_BYTES {
        return Err(format!(
            "source helper size out of bounds ({} bytes): {}",
            meta.len(),
            path.display()
        ));
    }

    let mode = meta.permissions().mode() & 0o7777;
    if mode & 0o022 != 0 {
        return Err(format!(
            "source helper is group/world writable ({mode:#o}): {}",
            path.display()
        ));
    }
    if mode & 0o6000 != 0 {
        return Err(format!(
            "source helper must not have setuid/setgid bits ({mode:#o}): {}",
            path.display()
        ));
    }
    if mode & 0o111 == 0 {
        return Err(format!(
            "source helper is not executable ({mode:#o}): {}",
            path.display()
        ));
    }

    let sha256_hex = sha256_file_nofollow(path)
        .map_err(|e| format!("failed to hash source helper with O_NOFOLLOW: {e}"))?;

    Ok(ValidatedSourceHelper {
        path: path.to_path_buf(),
        sha256_hex,
        size_bytes: meta.len(),
    })
}

/// Kurulu `/Library/PrivilegedHelperTools/com.greenswitch.app.helper` durumunu
/// dizin sahipliği, symlink, izinler, sürüm ve SHA-256 açısından denetler.
pub fn inspect_installed_helper_at(
    dir: &Path,
    bin_path: &Path,
    expected_uid: u32,
    expected_gid: u32,
    expected_version: &str,
    expected_sha256: Option<&str>,
) -> InstalledHelperStatus {
    // Sistem kurulumunda `/Library` kök dizininin kendisi de symlink olmamalı.
    if dir == Path::new(INSTALLED_HELPER_DIR) {
        match fs::symlink_metadata("/Library") {
            Ok(m) if !m.file_type().is_symlink() && m.is_dir() => {}
            _ => {
                return InstalledHelperStatus::NeedsInstall {
                    reason: "/Library is missing or is a symlink".to_string(),
                };
            }
        }
    }

    let Ok(dir_meta) = fs::symlink_metadata(dir) else {
        return InstalledHelperStatus::NeedsInstall {
            reason: format!("helper directory missing: {}", dir.display()),
        };
    };
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return InstalledHelperStatus::NeedsInstall {
            reason: format!(
                "helper directory is a symlink or not a directory: {}",
                dir.display()
            ),
        };
    }
    if dir_meta.uid() != expected_uid || dir_meta.gid() != expected_gid {
        return InstalledHelperStatus::NeedsInstall {
            reason: format!(
                "helper directory ownership mismatch ({}:{}, expected {}:{})",
                dir_meta.uid(),
                dir_meta.gid(),
                expected_uid,
                expected_gid
            ),
        };
    }
    let dir_mode = dir_meta.permissions().mode() & 0o7777;
    if dir_mode & 0o022 != 0 {
        return InstalledHelperStatus::NeedsInstall {
            reason: format!("helper directory is group/world writable ({dir_mode:#o})"),
        };
    }

    let Ok(bin_meta) = fs::symlink_metadata(bin_path) else {
        return InstalledHelperStatus::NeedsInstall {
            reason: "installed helper binary missing".to_string(),
        };
    };
    if bin_meta.file_type().is_symlink() || !bin_meta.is_file() {
        return InstalledHelperStatus::NeedsInstall {
            reason: "installed helper is a symlink or non-regular file".to_string(),
        };
    }
    if bin_meta.uid() != expected_uid || bin_meta.gid() != expected_gid {
        return InstalledHelperStatus::NeedsInstall {
            reason: format!(
                "installed helper ownership mismatch ({}:{}, expected {}:{})",
                bin_meta.uid(),
                bin_meta.gid(),
                expected_uid,
                expected_gid
            ),
        };
    }
    let bin_mode = bin_meta.permissions().mode() & 0o7777;
    if bin_mode != 0o755 {
        return InstalledHelperStatus::NeedsInstall {
            reason: format!("installed helper mode is {bin_mode:#o}, expected 0755"),
        };
    }

    let Ok(actual_sha) = sha256_file_nofollow(bin_path) else {
        return InstalledHelperStatus::NeedsInstall {
            reason: "installed helper could not be hashed with O_NOFOLLOW".to_string(),
        };
    };
    if let Some(want_sha) = expected_sha256
        && actual_sha != want_sha
    {
        return InstalledHelperStatus::NeedsInstall {
            reason: "installed helper SHA-256 differs from bundled helper (upgrade required)"
                .to_string(),
        };
    }

    let Some(version) = probe_binary_version(bin_path) else {
        return InstalledHelperStatus::NeedsInstall {
            reason: "installed helper --version probe failed".to_string(),
        };
    };
    if version != expected_version {
        return InstalledHelperStatus::NeedsInstall {
            reason: format!(
                "installed helper version '{version}' differs from app version '{expected_version}'"
            ),
        };
    }

    InstalledHelperStatus::UpToDate {
        sha256_hex: actual_sha,
        version,
    }
}

/// Kurulu yardımcı ikilisinin `--version` çıktısından sürüm numarasını (ör. `0.1.0`) okur.
pub fn probe_binary_version(bin_path: &Path) -> Option<String> {
    let out = Command::new(bin_path)
        .arg("--version")
        .stdin(std::process::Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let trimmed = stdout.trim();
    // clap `--version` biçimi: "green-switch-helper 0.1.0"
    trimmed
        .split_whitespace()
        .last()
        .map(str::to_string)
        .filter(|s| !s.is_empty())
}

/// Yardımcı servis zaten güncel sürümle ayaktaysa `Ok(())` döner; değilse:
/// - Çalışan eski sürüm varsa temizce kapatır,
/// - Gerekiyorsa `/Library/PrivilegedHelperTools/com.greenswitch.app.helper` altına
///   `root:wheel` `0755` olarak atomik + SHA-256 doğrulamalı kurar,
/// - Root yardımcıyı YALNIZCA `/Library/PrivilegedHelperTools/com.greenswitch.app.helper`
///   yolundan başlatır.
pub async fn ensure_helper_running(client: &HelperClient, lang: &str) -> Result<(), String> {
    // Kaynak binary'yi paket içinden doğrula (hash + symlink + normal dosya + izinler).
    let source = tokio::task::spawn_blocking(locate_and_validate_source_helper)
        .await
        .map_err(|err| format!("Helper validation task error: {err}"))??;

    let install_status = tokio::task::spawn_blocking({
        let want_sha = source.sha256_hex.clone();
        move || {
            inspect_installed_helper_at(
                Path::new(INSTALLED_HELPER_DIR),
                Path::new(INSTALLED_HELPER_PATH),
                0,
                0,
                EXPECTED_HELPER_VERSION,
                Some(&want_sha),
            )
        }
    })
    .await
    .map_err(|err| format!("Helper inspect task error: {err}"))?;

    // Halihazırda çalışan bir yardımcı varsa sürümünü ve kurulu ikili durumunu denetle.
    if let Some(running_version) = client.ping_version().await {
        if running_version == EXPECTED_HELPER_VERSION
            && matches!(install_status, InstalledHelperStatus::UpToDate { .. })
        {
            return Ok(());
        }
        // Sürüm veya kurulum uyuşmazlığı: çalışan eski yardımcıyı temizce durdur ve güncelle.
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            client.send(&HelperRequest::ShutdownHelper),
        )
        .await;
        for _ in 0..20 {
            if !client.ping().await {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    let uid = current_user_uid()?;
    let ui_pid = std::process::id();
    let lang_owned = lang.to_string();
    let needs_install = matches!(install_status, InstalledHelperStatus::NeedsInstall { .. });

    tokio::task::spawn_blocking(move || {
        let shell_cmd = if needs_install {
            build_atomic_install_and_launch_shell_cmd(
                &source.path,
                &source.sha256_hex,
                DEFAULT_SOCKET_PATH,
                uid,
                ui_pid,
            )?
        } else {
            build_verified_launch_shell_cmd(DEFAULT_SOCKET_PATH, uid, ui_pid)
        };
        run_privileged_shell_via_macos_auth(&shell_cmd, needs_install, &lang_owned)
    })
    .await
    .map_err(|err| format!("Auth task error: {err}"))??;

    // Yardımcının soketi açmasını ve beklenen sürümle yanıt vermesini bekle (~3.5 sn).
    for attempt in 0..50 {
        let wait_ms = if attempt < 20 { 25 } else { 100 };
        tokio::time::sleep(Duration::from_millis(wait_ms)).await;
        if let Some(ver) = client.ping_version().await {
            if ver == EXPECTED_HELPER_VERSION {
                return Ok(());
            }
            return Err(if lang == "en" {
                format!(
                    "Helper version mismatch after launch (running '{ver}', expected '{EXPECTED_HELPER_VERSION}')."
                )
            } else {
                format!(
                    "Yardımcı başlatıldı ancak sürümü uyuşmuyor (çalışan '{ver}', beklenen '{EXPECTED_HELPER_VERSION}')."
                )
            });
        }
    }

    if lang == "en" {
        Err("Helper started but did not respond in time. Please try again.".to_string())
    } else {
        Err("Yardımcı servis başlatıldı ancak yanıt vermedi. Tekrar deneyin.".to_string())
    }
}

/// Atomik `root:wheel` kurulum + kopya üzerinde SHA-256 doğrulama betiği üretir.
///
/// `enforce_root_chown == true` üretimde zorunludur (`chown 0:0`, `/Library` symlink kontrolü);
/// `false` yalnızca yetkisiz birim testlerinde gerçek `/bin/sh` + `mktemp` + `shasum` + `mv`
/// atomik staging akışını test etmek için kullanılır.
pub fn build_atomic_install_script(
    dest_dir: &Path,
    dest_bin: &Path,
    source_bin: &Path,
    expected_sha256: &str,
    enforce_root_chown: bool,
) -> Result<String, String> {
    if expected_sha256.len() != 64
        || !expected_sha256
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err("expected_sha256 must be 64 lowercase hex characters".to_string());
    }

    let dir_s = dest_dir
        .to_str()
        .ok_or_else(|| "dest_dir is not valid UTF-8".to_string())?;
    let dest_s = dest_bin
        .to_str()
        .ok_or_else(|| "dest_bin is not valid UTF-8".to_string())?;
    let src_s = source_bin
        .to_str()
        .ok_or_else(|| "source_bin is not valid UTF-8".to_string())?;
    if [dir_s, dest_s, src_s]
        .iter()
        .any(|s| s.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r'))
    {
        return Err("install path contains forbidden control characters".to_string());
    }

    let dir_q = shell_single_quote(dir_s);
    let dest_q = shell_single_quote(dest_s);
    let src_q = shell_single_quote(src_s);
    let sha_q = shell_single_quote(expected_sha256);
    let stage_template_q = shell_single_quote(&format!("{dir_s}/.greenswitch-stage.XXXXXX"));

    let library_symlink_guard = if enforce_root_chown {
        "[ ! -L '/Library' ] && [ -d '/Library' ]; "
    } else {
        ""
    };
    let chown_dir_step = if enforce_root_chown {
        format!(
            "/usr/sbin/chown 0:0 {dir_q}; \
             [ \"$(/usr/bin/stat -f '%u:%g' {dir_q})\" = '0:0' ]; "
        )
    } else {
        String::new()
    };
    let chown_staged_step = if enforce_root_chown {
        "/usr/sbin/chown 0:0 \"$STAGE_DIR/helper\"; "
    } else {
        ""
    };

    Ok(format!(
        "set -eu; umask 077; \
         {library_symlink_guard}\
         [ ! -L {dir_q} ]; \
         if [ ! -d {dir_q} ]; then /bin/mkdir -p {dir_q}; fi; \
         [ ! -L {dir_q} ] && [ -d {dir_q} ]; \
         {chown_dir_step}\
         /bin/chmod 0755 {dir_q}; \
         [ ! -L {src_q} ] && [ -f {src_q} ]; \
         STAGE_DIR=$(/usr/bin/mktemp -d {stage_template_q}); \
         trap '/bin/rm -rf -- \"$STAGE_DIR\"' EXIT; \
         /bin/chmod 0700 \"$STAGE_DIR\"; \
         /bin/cp -- {src_q} \"$STAGE_DIR/helper\"; \
         {chown_staged_step}\
         /bin/chmod 0755 \"$STAGE_DIR/helper\"; \
         ACTUAL_SHA=$(/usr/bin/shasum -a 256 \"$STAGE_DIR/helper\" | /usr/bin/awk '{{print $1}}'); \
         [ \"$ACTUAL_SHA\" = {sha_q} ]; \
         [ ! -L {dest_q} ]; \
         /bin/mv -f \"$STAGE_DIR/helper\" {dest_q}; \
         /bin/rm -rf -- \"$STAGE_DIR\"; trap - EXIT"
    ))
}

/// Kurulu ve doğrulanmış sabit sistem yolundan (`/Library/PrivilegedHelperTools/com.greenswitch.app.helper`)
/// yardımcıyı başlatan kabuk komutunu üretir. `.app` içi yol ASLA kabul edilmez.
pub fn build_verified_launch_shell_cmd(
    socket_path: &str,
    allowed_uid: u32,
    parent_pid: u32,
) -> String {
    let dest_dir_q = shell_single_quote(INSTALLED_HELPER_DIR);
    let dest_q = shell_single_quote(INSTALLED_HELPER_PATH);
    let sock_q = shell_single_quote(socket_path);
    format!(
        "set -eu; \
         [ ! -L '/Library' ] && [ ! -L {dest_dir_q} ] && [ ! -L {dest_q} ] && [ -f {dest_q} ]; \
         [ \"$(/usr/bin/stat -f '%u:%g:%OLp' {dest_q})\" = '0:0:755' ]; \
         trap '' HUP; {dest_q} --socket {sock_q} --allowed-uid {allowed_uid} --parent-pid {parent_pid} </dev/null >/dev/null 2>&1 &"
    )
}

/// Önce atomik `root:wheel` kurulum + SHA-256 doğrulama, ardından sabit sistem yolundan başlatma.
pub fn build_atomic_install_and_launch_shell_cmd(
    source_bin: &Path,
    expected_sha256: &str,
    socket_path: &str,
    allowed_uid: u32,
    parent_pid: u32,
) -> Result<String, String> {
    let install_part = build_atomic_install_script(
        Path::new(INSTALLED_HELPER_DIR),
        Path::new(INSTALLED_HELPER_PATH),
        source_bin,
        expected_sha256,
        true,
    )?;
    let launch_part = build_verified_launch_shell_cmd(socket_path, allowed_uid, parent_pid);
    Ok(format!("{install_part}; {launch_part}"))
}

fn run_privileged_shell_via_macos_auth(
    shell_cmd: &str,
    is_installing_helper: bool,
    lang: &str,
) -> Result<(), String> {
    let prompt_text = if lang == "en" {
        if is_installing_helper {
            "Green Switch wants to install its verified network helper into /Library/PrivilegedHelperTools and open a temporary split-routing interface."
        } else {
            "Green Switch wants to start its installed network helper to open a temporary split-routing interface for your selected door."
        }
    } else if is_installing_helper {
        "Green Switch, ağ yardımcısını /Library/PrivilegedHelperTools altına kurup yalnızca seçili kapı için geçici sanal ağ arayüzü açmak istiyor."
    } else {
        "Green Switch, kurulu ağ yardımcısını başlatıp yalnızca seçili kapı için geçici sanal ağ arayüzü açmak istiyor."
    };

    let apple_script = format!(
        "do shell script \"{}\" with administrator privileges with prompt \"{}\"",
        escape_applescript_string(shell_cmd),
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

fn shell_single_quote(input: &str) -> String {
    format!("'{}'", input.replace('\'', "'\\''"))
}

fn escape_applescript_string(input: &str) -> String {
    input
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\r', "\\r")
        .replace('\n', "\\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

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

        let cmd =
            build_verified_launch_shell_cmd("/var/run/com.greenswitch.app.helper.sock", 501, 12345);
        assert!(cmd.contains("/Library/PrivilegedHelperTools/com.greenswitch.app.helper"));
        assert!(!cmd.contains("nohup"));
        assert!(cmd.ends_with("</dev/null >/dev/null 2>&1 &"));
    }

    #[test]
    fn release_mode_excludes_cwd_and_target_dev_fallbacks() {
        let exe = Path::new("/Applications/GreenSwitch.app/Contents/MacOS/green-switch");
        let cwd = Path::new("/tmp/attacker_cwd");

        let release_candidates = source_helper_candidates(Some(exe), Some(cwd), false);
        assert_eq!(
            release_candidates,
            vec![PathBuf::from(
                "/Applications/GreenSwitch.app/Contents/MacOS/green-switch-helper"
            )]
        );
        assert!(
            release_candidates
                .iter()
                .all(|p| !p.starts_with(cwd) && !p.to_string_lossy().contains("target/"))
        );

        let debug_candidates = source_helper_candidates(Some(exe), Some(cwd), true);
        assert!(debug_candidates.len() > 1);
    }

    #[test]
    fn validate_source_helper_rejects_symlink_dir_empty_and_writable_files() {
        let base = std::env::temp_dir().join(format!("gs_a3_src_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        assert!(fs::create_dir_all(&base).is_ok());

        // 1. Geçerli normal çalıştırılabilir dosya (0o755)
        let good = base.join("green-switch-helper");
        assert!(fs::write(&good, b"#!/bin/sh\necho green-switch-helper 0.1.0\n").is_ok());
        assert!(fs::set_permissions(&good, fs::Permissions::from_mode(0o755)).is_ok());
        let valid = validate_source_helper_binary(&good);
        assert!(valid.is_ok(), "valid 0755 file must pass: {valid:?}");

        // 2. Symlink kaynak reddedilmeli
        let link = base.join("helper-symlink");
        assert!(symlink(&good, &link).is_ok());
        assert!(validate_source_helper_binary(&link).is_err());

        // 3. Dizin reddedilmeli
        let dir = base.join("helper-dir");
        assert!(fs::create_dir_all(&dir).is_ok());
        assert!(validate_source_helper_binary(&dir).is_err());

        // 4. Boş dosya reddedilmeli
        let empty = base.join("helper-empty");
        assert!(fs::write(&empty, b"").is_ok());
        assert!(fs::set_permissions(&empty, fs::Permissions::from_mode(0o755)).is_ok());
        assert!(validate_source_helper_binary(&empty).is_err());

        // 5. Grup/dünya yazılabilir (0o775 / 0o777) reddedilmeli
        let writable = base.join("helper-writable");
        assert!(fs::write(&writable, b"#!/bin/sh\n").is_ok());
        assert!(fs::set_permissions(&writable, fs::Permissions::from_mode(0o775)).is_ok());
        assert!(validate_source_helper_binary(&writable).is_err());

        // 6. Çalıştırılabilir olmayan (0o644) reddedilmeli
        let non_exec = base.join("helper-nonexec");
        assert!(fs::write(&non_exec, b"#!/bin/sh\n").is_ok());
        assert!(fs::set_permissions(&non_exec, fs::Permissions::from_mode(0o644)).is_ok());
        assert!(validate_source_helper_binary(&non_exec).is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn inspect_installed_helper_verifies_ownership_mode_symlink_version_and_hash() {
        let base = std::env::temp_dir().join(format!("gs_a3_inspect_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let dir = base.join("PrivilegedHelperTools");
        assert!(fs::create_dir_all(&dir).is_ok());
        assert!(fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).is_ok());

        let bin = dir.join("com.greenswitch.app.helper");
        let script = format!("#!/bin/sh\necho 'green-switch-helper {EXPECTED_HELPER_VERSION}'\n");
        assert!(fs::write(&bin, script.as_bytes()).is_ok());
        assert!(fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).is_ok());

        let dir_meta = fs::symlink_metadata(&dir);
        assert!(dir_meta.is_ok());
        let (uid, gid) = dir_meta.map(|m| (m.uid(), m.gid())).unwrap_or((0, 0));
        let sha = sha256_file_nofollow(&bin).unwrap_or_default();

        // 1. Tüm koşullar sağlandığında UpToDate
        let ok =
            inspect_installed_helper_at(&dir, &bin, uid, gid, EXPECTED_HELPER_VERSION, Some(&sha));
        assert!(
            matches!(ok, InstalledHelperStatus::UpToDate { .. }),
            "got {ok:?}"
        );

        // 2. Yanlış sahip (uid uyuşmazlığı) -> NeedsInstall
        let bad_uid = inspect_installed_helper_at(
            &dir,
            &bin,
            uid.wrapping_add(1),
            gid,
            EXPECTED_HELPER_VERSION,
            Some(&sha),
        );
        assert!(matches!(
            bad_uid,
            InstalledHelperStatus::NeedsInstall { .. }
        ));

        // 3. Hash uyuşmazlığı -> NeedsInstall (güvenli güncelleme)
        let bad_hash = inspect_installed_helper_at(
            &dir,
            &bin,
            uid,
            gid,
            EXPECTED_HELPER_VERSION,
            Some(&"0".repeat(64)),
        );
        assert!(matches!(
            bad_hash,
            InstalledHelperStatus::NeedsInstall { .. }
        ));

        // 4. Sürüm uyuşmazlığı -> NeedsInstall
        let bad_ver = inspect_installed_helper_at(&dir, &bin, uid, gid, "9.9.9", Some(&sha));
        assert!(matches!(
            bad_ver,
            InstalledHelperStatus::NeedsInstall { .. }
        ));

        // 5. İzin zayıflaması (0o775) -> NeedsInstall
        assert!(fs::set_permissions(&bin, fs::Permissions::from_mode(0o775)).is_ok());
        let bad_mode =
            inspect_installed_helper_at(&dir, &bin, uid, gid, EXPECTED_HELPER_VERSION, Some(&sha));
        assert!(matches!(
            bad_mode,
            InstalledHelperStatus::NeedsInstall { .. }
        ));

        // 6. Symlink hedef dizin -> NeedsInstall
        let symlink_dir = base.join("SymlinkTools");
        assert!(symlink(&dir, &symlink_dir).is_ok());
        let bad_dir = inspect_installed_helper_at(
            &symlink_dir,
            &symlink_dir.join("com.greenswitch.app.helper"),
            uid,
            gid,
            EXPECTED_HELPER_VERSION,
            Some(&sha),
        );
        assert!(matches!(
            bad_dir,
            InstalledHelperStatus::NeedsInstall { .. }
        ));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn atomic_install_and_launch_never_executes_from_app_bundle() {
        let app_source =
            Path::new("/Applications/GreenSwitch.app/Contents/MacOS/green-switch-helper");
        let fake_sha = "a".repeat(64);
        let cmd_res = build_atomic_install_and_launch_shell_cmd(
            app_source,
            &fake_sha,
            "/var/run/com.greenswitch.app.helper.sock",
            501,
            4242,
        );
        assert!(cmd_res.is_ok());
        if let Ok(cmd) = cmd_res {
            assert!(cmd.contains(
                "/usr/bin/mktemp -d '/Library/PrivilegedHelperTools/.greenswitch-stage.XXXXXX'"
            ));
            assert!(cmd.contains("/usr/sbin/chown 0:0"));
            assert!(cmd.contains("/usr/bin/shasum -a 256"));
            assert!(cmd.contains("/bin/mv -f \"$STAGE_DIR/helper\" '/Library/PrivilegedHelperTools/com.greenswitch.app.helper'"));
            // Başlatma kısmı YALNIZCA `/Library/PrivilegedHelperTools/com.greenswitch.app.helper` çalıştırır!
            assert!(cmd.contains(
                "trap '' HUP; '/Library/PrivilegedHelperTools/com.greenswitch.app.helper' --socket"
            ));
            assert!(
                !cmd.contains("trap '' HUP; '/Applications/GreenSwitch.app"),
                "helper must NEVER be executed from .app bundle"
            );
        }
    }

    #[test]
    fn atomic_staging_script_rejects_hash_mismatch_and_symlink_and_succeeds_on_match() {
        let base = std::env::temp_dir().join(format!("gs_a3_stage_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let dest_dir = base.join("tools");
        let dest_bin = dest_dir.join("com.greenswitch.app.helper");
        let src_bin = base.join("source-helper");
        assert!(fs::create_dir_all(&dest_dir).is_ok());
        assert!(fs::write(&src_bin, b"#!/bin/sh\necho green-switch-helper 0.1.0\n").is_ok());
        assert!(fs::set_permissions(&src_bin, fs::Permissions::from_mode(0o755)).is_ok());
        let good_sha = sha256_file_nofollow(&src_bin).unwrap_or_default();

        // 1. Hash uyuşmazlığı: kurulum başarısız olmalı, hedef oluşmamalı, staging dizini temizlenmeli
        let wrong_sha = "0".repeat(64);
        let bad_script =
            build_atomic_install_script(&dest_dir, &dest_bin, &src_bin, &wrong_sha, false);
        assert!(bad_script.is_ok());
        if let Ok(script) = bad_script {
            let out = Command::new("/bin/sh").args(["-c", &script]).output();
            assert!(out.is_ok());
            if let Ok(o) = out {
                assert!(
                    !o.status.success(),
                    "hash mismatch must abort atomic install"
                );
            }
            assert!(
                !dest_bin.exists(),
                "target must not be created on hash mismatch"
            );
            let leftover_stage = fs::read_dir(&dest_dir).map(|it| it.count()).unwrap_or(99);
            assert_eq!(
                leftover_stage, 0,
                "staging temp dir must be cleaned on failure"
            );
        }

        // 2. Doğru hash: atomik kurulum başarılı olmalı ve staging artığı kalmamalı
        let ok_script =
            build_atomic_install_script(&dest_dir, &dest_bin, &src_bin, &good_sha, false);
        assert!(ok_script.is_ok());
        if let Ok(script) = ok_script {
            let out = Command::new("/bin/sh").args(["-c", &script]).output();
            assert!(out.is_ok());
            if let Ok(o) = out {
                assert!(
                    o.status.success(),
                    "valid atomic install must succeed; stderr={}",
                    String::from_utf8_lossy(&o.stderr)
                );
            }
            assert!(dest_bin.is_file());
            assert_eq!(sha256_file_nofollow(&dest_bin).ok(), Some(good_sha.clone()));
            let entries: Vec<_> = fs::read_dir(&dest_dir)
                .map(|it| it.flatten().collect())
                .unwrap_or_default();
            assert_eq!(
                entries.len(),
                1,
                "only installed helper should remain in dir"
            );
        }

        // 3. Hedef yol symlink yapılırsa atomik kurulum reddetmeli
        assert!(fs::remove_file(&dest_bin).is_ok());
        let victim = base.join("victim.txt");
        assert!(fs::write(&victim, b"original-victim").is_ok());
        assert!(symlink(&victim, &dest_bin).is_ok());
        let sym_script =
            build_atomic_install_script(&dest_dir, &dest_bin, &src_bin, &good_sha, false);
        if let Ok(script) = sym_script {
            let out = Command::new("/bin/sh").args(["-c", &script]).output();
            assert!(out.is_ok());
            if let Ok(o) = out {
                assert!(!o.status.success(), "symlink destination must be rejected");
            }
            assert_eq!(
                fs::read(&victim).ok().as_deref(),
                Some(&b"original-victim"[..])
            );
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn rejects_newline_and_control_chars_in_paths_and_escapes_applescript_newlines() {
        let evil_path = Path::new("/tmp/foo\nbar/green-switch-helper");
        assert!(
            validate_source_helper_binary(evil_path).is_err(),
            "newline in source helper path must be rejected"
        );
        let sha = "a".repeat(64);
        assert!(
            build_atomic_install_script(
                Path::new("/Library/PrivilegedHelperTools"),
                Path::new("/Library/PrivilegedHelperTools/com.greenswitch.app.helper"),
                evil_path,
                &sha,
                false,
            )
            .is_err(),
            "newline in install script path must be rejected"
        );
        let escaped = escape_applescript_string("line1\nline2\r\"q\"\\");
        assert_eq!(escaped, "line1\\nline2\\r\\\"q\\\"\\\\");
        assert!(!escaped.contains('\n') && !escaped.contains('\r'));
    }
}

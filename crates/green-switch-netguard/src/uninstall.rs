use crate::error::NetGuardError;
use crate::lease::cleanup_managed_resolver_files;
use crate::snapshot::capture_network_baseline_with_resolver_dir;
use crate::{
    APP_IDENTIFIER, LEGACY_APP_IDENTIFIER, LEGACY_RESOLVER_MANAGED_MARKER, RESOLVER_MANAGED_MARKER,
};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

/// Kaldırma planındaki dosya/servis türü.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactKind {
    LaunchDaemonPlist,
    PrivilegedHelperBinary,
    RuntimeSocket,
    SystemAppSupportDir,
    UserAppSupportDir,
    UserPreferencesPlist,
    UserCachesDir,
    UserWebKitDir,
    UserHttpStoragesDir,
    UserSavedStateDir,
    UserLogsDir,
    ManagedResolverFile,
    ApplicationBundle,
}

/// Kaldırma planında listelenen tekil kalıntı öğesi.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UninstallArtifact {
    pub kind: ArtifactKind,
    pub path: PathBuf,
    pub exists: bool,
    pub requires_root: bool,
}

/// Kaldırma kapsamı (A1 yetki sınırı).
/// - `SystemOnly`: Root yardımcı YALNIZCA sabit sistem yollarına ve ağ ayarlarına dokunur;
///   istemciden gelen `user_home` veya kullanıcı dizinlerine ASLA dokunmaz.
/// - `UserOnly`: Yetkisiz UI süreci YALNIZCA kendi kullanıcısının uygulama verilerini siler;
///   sistem yollarına veya LaunchDaemon'a dokunmaz.
/// - `All`: CLI testleri / birleşik salt okunur denetim için tüm kapsam.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UninstallScope {
    #[default]
    All,
    SystemOnly,
    UserOnly,
}

/// Kaldırma seçenekleri.
#[derive(Debug, Clone)]
pub struct UninstallOptions {
    /// Varsayılan `true`: hiçbir şey silmeden yalnızca nelerin silineceğini gösterir.
    pub dry_run: bool,
    /// `/Applications/GreenSwitch.app` paketinin de silinip silinmeyeceği.
    pub include_app_bundle: bool,
    /// Yetki sınırı kapsamı (`SystemOnly`, `UserOnly`, `All`).
    pub scope: UninstallScope,
    /// Test edilebilirlik için kök yolların özelleştirilebilmesi (üretimde gerçek macOS yolları).
    pub paths: UninstallRoots,
}

impl Default for UninstallOptions {
    fn default() -> Self {
        Self {
            dry_run: true,
            include_app_bundle: false,
            scope: UninstallScope::All,
            paths: UninstallRoots::macos_default(),
        }
    }
}

impl UninstallOptions {
    /// Root yardımcı süreci için: yalnızca sabit sistem yolları (`/Library/...`, `/var/run/...`,
    /// `/etc/resolver`, isteğe bağlı `/Applications/GreenSwitch.app`). Kullanıcı ev dizinine ASLA dokunmaz.
    pub fn system_only(dry_run: bool, include_app_bundle: bool) -> Self {
        Self {
            dry_run,
            include_app_bundle,
            scope: UninstallScope::SystemOnly,
            paths: UninstallRoots::macos_system_only(),
        }
    }

    /// Yetkisiz UI süreci için: yalnızca mevcut kullanıcının kendi doğrulanmış `$HOME` dizinindeki
    /// uygulama verilerini hedefler. `$HOME` geçersizse hata döndürür.
    pub fn user_only(dry_run: bool) -> Result<Self, NetGuardError> {
        Ok(Self {
            dry_run,
            include_app_bundle: false,
            scope: UninstallScope::UserOnly,
            paths: UninstallRoots::macos_user_only()?,
        })
    }
}

/// Kullanıcı ev dizini yolunu doğrular: boş, göreli, `..`/`.` içeren, sistem kökü olan,
/// var olmayan, symlink olan veya dizin olmayan yolları kesin olarak reddeder.
pub fn validate_user_home_dir(path: &Path) -> Result<PathBuf, NetGuardError> {
    if path.as_os_str().is_empty() || !path.is_absolute() {
        return Err(NetGuardError::UnsafeUninstallPath(
            path.display().to_string(),
        ));
    }
    if path
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(NetGuardError::UnsafeUninstallPath(
            path.display().to_string(),
        ));
    }

    // Sistem kökleri ve paylaşılan dizinler hiçbir koşulda user_home olamaz.
    const FORBIDDEN_ROOTS: &[&str] = &[
        "/",
        "/Applications",
        "/Library",
        "/System",
        "/Users",
        "/Volumes",
        "/bin",
        "/cores",
        "/dev",
        "/etc",
        "/private",
        "/private/etc",
        "/private/var",
        "/sbin",
        "/usr",
        "/var",
    ];
    if let Some(s) = path.to_str() {
        let trimmed = s.trim_end_matches('/');
        let normalized = if trimmed.is_empty() { "/" } else { trimmed };
        if FORBIDDEN_ROOTS.contains(&normalized) {
            return Err(NetGuardError::UnsafeUninstallPath(
                path.display().to_string(),
            ));
        }
    }

    // Symlink olmamalı ve gerçekten mevcut bir dizin olmalı.
    let meta = fs::symlink_metadata(path)
        .map_err(|_| NetGuardError::UnsafeUninstallPath(path.display().to_string()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(NetGuardError::UnsafeUninstallPath(
            path.display().to_string(),
        ));
    }

    Ok(path.to_path_buf())
}

/// Kullanıcı ev dizininin hem yapısal olarak güvenli olduğunu hem de beklenen Unix UID'ye
/// ait olduğunu doğrular (başka kullanıcının veya root'un dizinini reddeder).
#[cfg(unix)]
pub fn validate_user_home_dir_for_uid(
    path: &Path,
    expected_uid: u32,
) -> Result<PathBuf, NetGuardError> {
    use std::os::unix::fs::MetadataExt;
    let valid = validate_user_home_dir(path)?;
    let meta = fs::symlink_metadata(&valid)
        .map_err(|_| NetGuardError::UnsafeUninstallPath(valid.display().to_string()))?;
    if meta.uid() != expected_uid {
        return Err(NetGuardError::UnsafeUninstallPath(format!(
            "{} (owner uid {} != expected {})",
            valid.display(),
            meta.uid(),
            expected_uid
        )));
    }
    Ok(valid)
}

#[cfg(unix)]
fn current_effective_uid() -> Option<u32> {
    // Mevcut sürecin etkin UID'si (`id -u` — `unsafe` kullanmadan).
    let out = Command::new("/usr/bin/id").arg("-u").output().ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8_lossy(&out.stdout).trim().parse().ok()
}

/// Yeşil Anahtar'ın macOS üzerinde dokunabileceği tüm sabit kök yollar.
#[derive(Debug, Clone)]
pub struct UninstallRoots {
    pub launch_daemon_plist: PathBuf,
    pub helper_binary: PathBuf,
    pub helper_socket: PathBuf,
    pub system_app_support: PathBuf,
    pub user_app_support: PathBuf,
    pub user_preferences_plist: PathBuf,
    pub user_caches: PathBuf,
    pub user_webkit: PathBuf,
    pub user_http_storages: PathBuf,
    pub user_saved_state: PathBuf,
    pub user_logs: PathBuf,
    pub etc_resolver_dir: PathBuf,
    pub app_bundle: PathBuf,
}

impl UninstallRoots {
    pub fn macos_default() -> Self {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .and_then(|p| validate_user_home_dir(&p).ok())
            .unwrap_or_default();
        Self::from_base_dirs(Path::new("/"), &home)
    }

    /// Yalnızca sabit sistem yollarını içeren kök haritası (root yardımcı için).
    pub fn macos_system_only() -> Self {
        Self::system_only_from_root(Path::new("/"))
    }

    /// Test edilebilirlik için verilen sistem kökünden yalnızca sistem yollarını üretir.
    pub fn system_only_from_root(sys_root: &Path) -> Self {
        Self {
            launch_daemon_plist: sys_root
                .join("Library/LaunchDaemons")
                .join(format!("{APP_IDENTIFIER}.helper.plist")),
            helper_binary: sys_root
                .join("Library/PrivilegedHelperTools")
                .join(format!("{APP_IDENTIFIER}.helper")),
            helper_socket: sys_root
                .join("var/run")
                .join(format!("{APP_IDENTIFIER}.helper.sock")),
            system_app_support: sys_root
                .join("Library/Application Support")
                .join(APP_IDENTIFIER),
            user_app_support: PathBuf::new(),
            user_preferences_plist: PathBuf::new(),
            user_caches: PathBuf::new(),
            user_webkit: PathBuf::new(),
            user_http_storages: PathBuf::new(),
            user_saved_state: PathBuf::new(),
            user_logs: PathBuf::new(),
            etc_resolver_dir: sys_root.join("etc/resolver"),
            app_bundle: sys_root.join("Applications/GreenSwitch.app"),
        }
    }

    /// Yalnızca mevcut yetkisiz kullanıcının doğrulanmış ev dizinindeki yolları üretir.
    pub fn macos_user_only() -> Result<Self, NetGuardError> {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .ok_or_else(|| NetGuardError::UnsafeUninstallPath("HOME is not set".to_string()))?;
        #[cfg(unix)]
        let valid_home = if let Some(euid) = current_effective_uid() {
            validate_user_home_dir_for_uid(&home, euid)?
        } else {
            validate_user_home_dir(&home)?
        };
        #[cfg(not(unix))]
        let valid_home = validate_user_home_dir(&home)?;
        Ok(Self::user_only_from_home(&valid_home))
    }

    /// Verilen doğrulanmış kullanıcı ev dizininden yalnızca kullanıcı yollarını üretir.
    pub fn user_only_from_home(user_home: &Path) -> Self {
        Self {
            launch_daemon_plist: PathBuf::new(),
            helper_binary: PathBuf::new(),
            helper_socket: PathBuf::new(),
            system_app_support: PathBuf::new(),
            user_app_support: user_home
                .join("Library/Application Support")
                .join(APP_IDENTIFIER),
            user_preferences_plist: user_home
                .join("Library/Preferences")
                .join(format!("{APP_IDENTIFIER}.plist")),
            user_caches: user_home.join("Library/Caches").join(APP_IDENTIFIER),
            user_webkit: user_home.join("Library/WebKit").join(APP_IDENTIFIER),
            user_http_storages: user_home.join("Library/HTTPStorages").join(APP_IDENTIFIER),
            user_saved_state: user_home
                .join("Library/Saved Application State")
                .join(format!("{APP_IDENTIFIER}.savedState")),
            user_logs: user_home.join("Library/Logs").join(APP_IDENTIFIER),
            etc_resolver_dir: PathBuf::new(),
            app_bundle: PathBuf::new(),
        }
    }

    /// Birim testler için geçici kök klasörle birebir aynı macOS yerleşimini üretir.
    pub fn from_base_dirs(sys_root: &Path, user_home: &Path) -> Self {
        let mut sys = Self::system_only_from_root(sys_root);
        if !user_home.as_os_str().is_empty() {
            let usr = Self::user_only_from_home(user_home);
            sys.user_app_support = usr.user_app_support;
            sys.user_preferences_plist = usr.user_preferences_plist;
            sys.user_caches = usr.user_caches;
            sys.user_webkit = usr.user_webkit;
            sys.user_http_storages = usr.user_http_storages;
            sys.user_saved_state = usr.user_saved_state;
            sys.user_logs = usr.user_logs;
        }
        sys
    }

    /// Legacy `tr.yesilanahtar` system paths only (for root helper).
    pub fn legacy_system_paths_from_root(sys_root: &Path) -> Vec<(ArtifactKind, PathBuf, bool)> {
        vec![
            (
                ArtifactKind::LaunchDaemonPlist,
                sys_root
                    .join("Library/LaunchDaemons")
                    .join(format!("{LEGACY_APP_IDENTIFIER}.helper.plist")),
                true,
            ),
            (
                ArtifactKind::PrivilegedHelperBinary,
                sys_root
                    .join("Library/PrivilegedHelperTools")
                    .join(format!("{LEGACY_APP_IDENTIFIER}.helper")),
                true,
            ),
            (
                ArtifactKind::RuntimeSocket,
                sys_root
                    .join("var/run")
                    .join(format!("{LEGACY_APP_IDENTIFIER}.helper.sock")),
                true,
            ),
            (
                ArtifactKind::SystemAppSupportDir,
                sys_root
                    .join("Library/Application Support")
                    .join(LEGACY_APP_IDENTIFIER),
                true,
            ),
            (
                ArtifactKind::ApplicationBundle,
                sys_root.join("Applications/YesilAnahtar.app"),
                true,
            ),
        ]
    }

    /// Legacy `tr.yesilanahtar` user-home paths only (for unprivileged UI process).
    pub fn legacy_user_paths_from_home(user_home: &Path) -> Vec<(ArtifactKind, PathBuf, bool)> {
        if user_home.as_os_str().is_empty() {
            return Vec::new();
        }
        vec![
            (
                ArtifactKind::UserAppSupportDir,
                user_home
                    .join("Library/Application Support")
                    .join(LEGACY_APP_IDENTIFIER),
                false,
            ),
            (
                ArtifactKind::UserPreferencesPlist,
                user_home
                    .join("Library/Preferences")
                    .join(format!("{LEGACY_APP_IDENTIFIER}.plist")),
                false,
            ),
            (
                ArtifactKind::UserCachesDir,
                user_home.join("Library/Caches").join(LEGACY_APP_IDENTIFIER),
                false,
            ),
            (
                ArtifactKind::UserWebKitDir,
                user_home.join("Library/WebKit").join(LEGACY_APP_IDENTIFIER),
                false,
            ),
            (
                ArtifactKind::UserHttpStoragesDir,
                user_home
                    .join("Library/HTTPStorages")
                    .join(LEGACY_APP_IDENTIFIER),
                false,
            ),
            (
                ArtifactKind::UserSavedStateDir,
                user_home
                    .join("Library/Saved Application State")
                    .join(format!("{LEGACY_APP_IDENTIFIER}.savedState")),
                false,
            ),
            (
                ArtifactKind::UserLogsDir,
                user_home.join("Library/Logs").join(LEGACY_APP_IDENTIFIER),
                false,
            ),
        ]
    }

    /// Legacy `tr.yesilanahtar` paths from earlier prototype builds so zero residue is guaranteed.
    pub fn legacy_paths_from_base(
        sys_root: &Path,
        user_home: &Path,
    ) -> Vec<(ArtifactKind, PathBuf, bool)> {
        let mut all = Self::legacy_system_paths_from_root(sys_root);
        all.extend(Self::legacy_user_paths_from_home(user_home));
        all
    }
}

/// Kullanıcıya silme öncesi gösterilen tam şeffaf kaldırma planı.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UninstallPlan {
    pub artifacts: Vec<UninstallArtifact>,
    pub existing_count: usize,
    pub needs_root_for_existing: bool,
    pub system_extensions_used: bool,
    pub root_ca_installed: bool,
}

/// Kaldırma sonrası 0 bayt kalıntı kanıtı.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZeroResidueProof {
    pub clean: bool,
    pub residual_files: Vec<PathBuf>,
    pub residual_daemons: Vec<String>,
    pub residual_sc_dns_present: bool,
    pub residual_split_route_present: bool,
    pub summary_tr: String,
}

/// Kaldırma yürütme raporu.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UninstallExecutionReport {
    pub dry_run: bool,
    pub daemon_bootout_attempted: bool,
    pub removed_paths: Vec<PathBuf>,
    pub skipped_permission_denied: Vec<PathBuf>,
    pub proof: ZeroResidueProof,
}

/// Kalıntısız Tek Tıkla Kaldırma Motoru.
#[derive(Debug)]
pub struct UninstallEngine;

impl UninstallEngine {
    /// Mac'te Green Switch'e ait mevcut tüm izleri kapsamına (`options.scope`) göre tarayıp plan üretir (salt okunur).
    pub fn inspect(options: &UninstallOptions) -> UninstallPlan {
        let r = &options.paths;
        let include_system = matches!(
            options.scope,
            UninstallScope::All | UninstallScope::SystemOnly
        );
        let include_user = matches!(
            options.scope,
            UninstallScope::All | UninstallScope::UserOnly
        );
        let mut artifacts = Vec::new();

        if include_system {
            artifacts.extend([
                mk_artifact(
                    ArtifactKind::LaunchDaemonPlist,
                    &r.launch_daemon_plist,
                    true,
                ),
                mk_artifact(ArtifactKind::RuntimeSocket, &r.helper_socket, true),
                mk_artifact(
                    ArtifactKind::SystemAppSupportDir,
                    &r.system_app_support,
                    true,
                ),
                // Helper binary ve .app paketi sonda listelenir; yarıda kesilmede ağ + yapılandırma
                // zaten temizlenmiş olur ve araç tekrar çalıştırılabilir durumda kalır.
                mk_artifact(ArtifactKind::PrivilegedHelperBinary, &r.helper_binary, true),
            ]);

            if options.include_app_bundle && !r.app_bundle.as_os_str().is_empty() {
                artifacts.push(mk_artifact(
                    ArtifactKind::ApplicationBundle,
                    &r.app_bundle,
                    true,
                ));
            }

            if let Some(sys_root) = r.etc_resolver_dir.parent().and_then(Path::parent) {
                for (kind, path, req_root) in
                    UninstallRoots::legacy_system_paths_from_root(sys_root)
                {
                    if kind == ArtifactKind::ApplicationBundle && !options.include_app_bundle {
                        continue;
                    }
                    if fs::symlink_metadata(&path).is_ok() {
                        artifacts.push(UninstallArtifact {
                            kind,
                            path,
                            exists: true,
                            requires_root: req_root,
                        });
                    }
                }
            }

            // Yalnızca Green Switch sahiplik işaretini taşıyan `/etc/resolver/*` dosyalarını ekle
            if !r.etc_resolver_dir.as_os_str().is_empty()
                && let Ok(entries) = fs::read_dir(&r.etc_resolver_dir)
            {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if let Ok(meta) = fs::symlink_metadata(&path)
                        && meta.is_file()
                        && let Ok(text) = fs::read_to_string(&path)
                        && (text.contains(RESOLVER_MANAGED_MARKER)
                            || text.contains(LEGACY_RESOLVER_MANAGED_MARKER))
                    {
                        artifacts.push(UninstallArtifact {
                            kind: ArtifactKind::ManagedResolverFile,
                            path,
                            exists: true,
                            requires_root: true,
                        });
                    }
                }
            }
        }

        if include_user && !r.user_app_support.as_os_str().is_empty() {
            artifacts.extend([
                mk_artifact(ArtifactKind::UserAppSupportDir, &r.user_app_support, false),
                mk_artifact(
                    ArtifactKind::UserPreferencesPlist,
                    &r.user_preferences_plist,
                    false,
                ),
                mk_artifact(ArtifactKind::UserCachesDir, &r.user_caches, false),
                mk_artifact(ArtifactKind::UserWebKitDir, &r.user_webkit, false),
                mk_artifact(
                    ArtifactKind::UserHttpStoragesDir,
                    &r.user_http_storages,
                    false,
                ),
                mk_artifact(ArtifactKind::UserSavedStateDir, &r.user_saved_state, false),
                mk_artifact(ArtifactKind::UserLogsDir, &r.user_logs, false),
            ]);

            if let Some(user_home) = r
                .user_app_support
                .parent()
                .and_then(Path::parent)
                .and_then(Path::parent)
            {
                for (kind, path, req_root) in UninstallRoots::legacy_user_paths_from_home(user_home)
                {
                    if fs::symlink_metadata(&path).is_ok() {
                        artifacts.push(UninstallArtifact {
                            kind,
                            path,
                            exists: true,
                            requires_root: req_root,
                        });
                    }
                }
            }
        }

        let existing_count = artifacts.iter().filter(|a| a.exists).count();
        let needs_root_for_existing = artifacts.iter().any(|a| a.exists && a.requires_root);

        UninstallPlan {
            artifacts,
            existing_count,
            needs_root_for_existing,
            system_extensions_used: false,
            root_ca_installed: false,
        }
    }

    /// Kaldırma planını yürütür (`dry_run: true` ise hiçbir dosya silmez).
    /// Yarıda kesilme tutarlılığı: önce ağ ayarları ve resolver dosyaları geri yüklenir,
    /// ardından daemon kapatılır, en son sabit uygulama dosyaları idempotent olarak silinir.
    pub fn execute(options: &UninstallOptions) -> Result<UninstallExecutionReport, NetGuardError> {
        let plan = Self::inspect(options);
        let mut removed_paths = Vec::new();
        let mut skipped_permission_denied = Vec::new();
        let mut daemon_bootout_attempted = false;
        let include_system = matches!(
            options.scope,
            UninstallScope::All | UninstallScope::SystemOnly
        );

        if !options.dry_run {
            if include_system {
                // 1. ÖNCE geçici SCDynamicStore DNS anahtarı ve 198.18.0.0/15 rotasını temizle;
                //    kaldırma herhangi bir noktada yarıda kesilse bile kullanıcının ağı sağlam kalır.
                #[cfg(target_os = "macos")]
                {
                    let _ = crate::darwin_scstore::force_remove_green_switch_sc_keys();
                    let _ = crate::darwin_utun::delete_split_route_if_present();
                }

                // 2. Yalnızca etiketli resolver dosyalarını temizle
                if !options.paths.etc_resolver_dir.as_os_str().is_empty()
                    && let Ok(cleaned_resolvers) =
                        cleanup_managed_resolver_files(&options.paths.etc_resolver_dir)
                {
                    for file_name in cleaned_resolvers {
                        removed_paths.push(options.paths.etc_resolver_dir.join(file_name));
                    }
                }

                // 3. Varsa arka plan LaunchDaemon servisini temizce durdur (`launchctl bootout`)
                if !options.paths.launch_daemon_plist.as_os_str().is_empty()
                    && options.paths.launch_daemon_plist.exists()
                {
                    daemon_bootout_attempted = true;
                    let _ = Command::new("/bin/launchctl")
                        .args(["bootout", &format!("system/{APP_IDENTIFIER}.helper")])
                        .output();
                }
                if let Some(launch_dir) = options.paths.launch_daemon_plist.parent()
                    && !launch_dir.as_os_str().is_empty()
                    && launch_dir
                        .join(format!("{LEGACY_APP_IDENTIFIER}.helper.plist"))
                        .exists()
                {
                    daemon_bootout_attempted = true;
                    let _ = Command::new("/bin/launchctl")
                        .args(["bootout", &format!("system/{LEGACY_APP_IDENTIFIER}.helper")])
                        .output();
                }
            }

            // 4. Kapsam ve izinli yol koruyucusundan geçirerek `openat`/`O_NOFOLLOW` ile sil (A4)
            let sys_anchor = options
                .paths
                .etc_resolver_dir
                .parent()
                .and_then(Path::parent)
                .map(Path::to_path_buf)
                .unwrap_or_else(|| PathBuf::from("/"));
            let user_anchor = options
                .paths
                .user_app_support
                .parent()
                .and_then(Path::parent)
                .and_then(Path::parent)
                .map(Path::to_path_buf);

            for item in &plan.artifacts {
                if !item.exists || item.kind == ArtifactKind::ManagedResolverFile {
                    continue;
                }
                // Yetki sınırı savunma katmanı: SystemOnly asla user dosyasını, UserOnly asla root dosyasını silmez.
                match options.scope {
                    UninstallScope::SystemOnly if !item.requires_root => continue,
                    UninstallScope::UserOnly if item.requires_root => continue,
                    _ => {}
                }
                if !is_allowed_uninstall_path(&item.path) {
                    return Err(NetGuardError::UnsafeUninstallPath(
                        item.path.display().to_string(),
                    ));
                }
                let anchor: &Path = if item.requires_root {
                    &sys_anchor
                } else if let Some(ref uh) = user_anchor {
                    uh.as_path()
                } else {
                    return Err(NetGuardError::UnsafeUninstallPath(
                        item.path.display().to_string(),
                    ));
                };
                let allow_socket = item.kind == ArtifactKind::RuntimeSocket;
                match remove_path_safely(anchor, &item.path, allow_socket) {
                    Ok(true) => removed_paths.push(item.path.clone()),
                    Ok(false) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                        skipped_permission_denied.push(item.path.clone());
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::InvalidInput => {
                        return Err(NetGuardError::UnsafeUninstallPath(format!(
                            "{} ({err})",
                            item.path.display()
                        )));
                    }
                    Err(err) => return Err(NetGuardError::Io(err)),
                }
            }
        }

        let proof = Self::verify_zero_residue(options);
        Ok(UninstallExecutionReport {
            dry_run: options.dry_run,
            daemon_bootout_attempted,
            removed_paths,
            skipped_permission_denied,
            proof,
        })
    }

    /// Sistemde Green Switch'ten tek bir dosya, servis, DNS kaydı veya rota kalmadığını doğrular.
    pub fn verify_zero_residue(options: &UninstallOptions) -> ZeroResidueProof {
        let plan = Self::inspect(options);
        let residual_files: Vec<PathBuf> = plan
            .artifacts
            .into_iter()
            .filter(|a| a.exists)
            .map(|a| a.path)
            .collect();

        let include_system = matches!(
            options.scope,
            UninstallScope::All | UninstallScope::SystemOnly
        );
        let residual_daemons = if include_system {
            detect_running_green_switch_daemons()
        } else {
            Vec::new()
        };

        let (residual_sc_dns_present, residual_split_route_present) = if include_system {
            match capture_network_baseline_with_resolver_dir(&options.paths.etc_resolver_dir) {
                Ok(snap) => (
                    snap.green_switch_sc_dns_present,
                    snap.split_cidr_route_interface
                        .as_deref()
                        .is_some_and(|iface| iface.starts_with("utun")),
                ),
                Err(_) => (false, false),
            }
        } else {
            (false, false)
        };

        let clean = residual_files.is_empty()
            && residual_daemons.is_empty()
            && !residual_sc_dns_present
            && !residual_split_route_present;

        let summary_tr = if clean {
            "Doğrulandı: Mac'inizde Green Switch'e ait 0 kalıntı dosya, 0 arka plan servisi, 0 DNS kaydı ve 0 sanal rota bulunmaktadır."
                .to_string()
        } else {
            format!(
                "Kalan iz tespit edildi: {} dosya, {} servis, DNS={}, Rota={}.",
                residual_files.len(),
                residual_daemons.len(),
                residual_sc_dns_present,
                residual_split_route_present
            )
        };

        ZeroResidueProof {
            clean,
            residual_files,
            residual_daemons,
            residual_sc_dns_present,
            residual_split_route_present,
            summary_tr,
        }
    }
}

/// Güvenlik koruyucusu: Kaldırma motorunun YALNIZCA `tr.yesilanahtar` veya `YesilAnahtar.app`
/// yollarına dokunabileceğini garanti eder; yol geçişi (`..`) ve sistem köklerini kesin reddeder.
pub fn is_allowed_uninstall_path(path: &Path) -> bool {
    if !path.is_absolute() {
        return false;
    }
    if path
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return false;
    }

    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };

    matches!(
        file_name,
        "com.greenswitch.app"
            | "com.greenswitch.app.plist"
            | "com.greenswitch.app.savedState"
            | "com.greenswitch.app.helper"
            | "com.greenswitch.app.helper.plist"
            | "com.greenswitch.app.helper.sock"
            | "GreenSwitch.app"
            | "tr.yesilanahtar"
            | "tr.yesilanahtar.plist"
            | "tr.yesilanahtar.savedState"
            | "tr.yesilanahtar.helper"
            | "tr.yesilanahtar.helper.plist"
            | "tr.yesilanahtar.helper.sock"
            | "YesilAnahtar.app"
    )
}

#[cfg(unix)]
fn remove_path_safely(anchor: &Path, path: &Path, allow_socket: bool) -> std::io::Result<bool> {
    crate::safe_fs::remove_path_anchored(anchor, path, allow_socket)
}

#[cfg(not(unix))]
fn remove_path_safely(_anchor: &Path, path: &Path, _allow_socket: bool) -> std::io::Result<bool> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err),
    };

    if meta.file_type().is_symlink() || meta.is_file() {
        fs::remove_file(path)?;
    } else if meta.is_dir() {
        fs::remove_dir_all(path)?;
    } else {
        fs::remove_file(path)?;
    }
    Ok(true)
}

fn mk_artifact(kind: ArtifactKind, path: &Path, requires_root: bool) -> UninstallArtifact {
    UninstallArtifact {
        kind,
        path: path.to_path_buf(),
        exists: fs::symlink_metadata(path).is_ok(),
        requires_root,
    }
}

fn detect_running_green_switch_daemons() -> Vec<String> {
    let Ok(out) = Command::new("/bin/launchctl").arg("list").output() else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines()
        .filter(|line| line.contains(APP_IDENTIFIER) || line.contains(LEGACY_APP_IDENTIFIER))
        .map(|line| line.trim().to_string())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_allowlist_blocks_traversal_and_system_paths() {
        assert!(!is_allowed_uninstall_path(Path::new("/")));
        assert!(!is_allowed_uninstall_path(Path::new("/Library")));
        assert!(!is_allowed_uninstall_path(Path::new("/Applications")));
        assert!(!is_allowed_uninstall_path(Path::new("/Users/duhan")));
        assert!(!is_allowed_uninstall_path(Path::new(
            "/Library/LaunchDaemons/com.apple.something.plist"
        )));
        assert!(!is_allowed_uninstall_path(Path::new(
            "/Library/Application Support/tr.yesilanahtar/../../etc/hosts"
        )));
        assert!(!is_allowed_uninstall_path(Path::new(
            "relative/tr.yesilanahtar"
        )));

        assert!(is_allowed_uninstall_path(Path::new(
            "/Library/LaunchDaemons/com.greenswitch.app.helper.plist"
        )));
        assert!(is_allowed_uninstall_path(Path::new(
            "/Users/duhan/Library/Application Support/com.greenswitch.app"
        )));
        assert!(is_allowed_uninstall_path(Path::new(
            "/Applications/GreenSwitch.app"
        )));
        assert!(is_allowed_uninstall_path(Path::new(
            "/Library/LaunchDaemons/tr.yesilanahtar.helper.plist"
        )));
        assert!(is_allowed_uninstall_path(Path::new(
            "/Users/duhan/Library/Application Support/tr.yesilanahtar"
        )));
        assert!(is_allowed_uninstall_path(Path::new(
            "/Applications/YesilAnahtar.app"
        )));
    }

    #[test]
    fn zero_residue_uninstall_also_cleans_legacy_prototype_paths() {
        let base = std::env::temp_dir().join(format!("gs_uninstall_legacy_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let sys_root = base.join("sys");
        let user_home = base.join("home");
        let roots = UninstallRoots::from_base_dirs(&sys_root, &user_home);

        let legacy_user_support = user_home.join("Library/Application Support/tr.yesilanahtar");
        let legacy_user_caches = user_home.join("Library/Caches/tr.yesilanahtar");
        assert!(fs::create_dir_all(&legacy_user_support).is_ok());
        assert!(fs::create_dir_all(&legacy_user_caches).is_ok());
        assert!(fs::write(legacy_user_support.join("preferences.json"), "{}").is_ok());

        let opts = UninstallOptions {
            dry_run: false,
            include_app_bundle: false,
            scope: UninstallScope::All,
            paths: roots,
        };
        let rep = UninstallEngine::execute(&opts);
        assert!(rep.is_ok());
        if let Ok(r) = rep {
            assert!(r.proof.residual_files.is_empty());
            assert!(!legacy_user_support.exists());
            assert!(!legacy_user_caches.exists());
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn zero_residue_uninstall_removes_all_app_artifacts_and_preserves_user_files() {
        let base = std::env::temp_dir().join(format!("gs_uninstall_sim_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let sys_root = base.join("sys");
        let user_home = base.join("home");
        let roots = UninstallRoots::from_base_dirs(&sys_root, &user_home);

        // Simüle edilmiş tüm Yeşil Anahtar kalıntılarını oluştur
        for dir in [
            &roots.system_app_support,
            &roots.user_app_support,
            &roots.user_caches,
            &roots.user_webkit,
            &roots.user_http_storages,
            &roots.user_saved_state,
            &roots.user_logs,
            &roots.etc_resolver_dir,
            &roots.app_bundle,
        ] {
            assert!(fs::create_dir_all(dir).is_ok());
        }
        if let Some(p) = roots.launch_daemon_plist.parent() {
            assert!(fs::create_dir_all(p).is_ok());
        }
        if let Some(p) = roots.helper_binary.parent() {
            assert!(fs::create_dir_all(p).is_ok());
        }
        if let Some(p) = roots.user_preferences_plist.parent() {
            assert!(fs::create_dir_all(p).is_ok());
        }

        assert!(fs::write(roots.user_app_support.join("baseline.json"), "{}").is_ok());
        assert!(fs::write(&roots.user_preferences_plist, "plist").is_ok());
        assert!(fs::write(&roots.helper_binary, "bin").is_ok());
        assert!(
            fs::write(
                roots.etc_resolver_dir.join("discord.com"),
                format!("{RESOLVER_MANAGED_MARKER}\nnameserver 198.18.0.1\n")
            )
            .is_ok()
        );
        // Kullanıcının kendi dosyası — KESİNLİKLE SİLİNMEMELİ!
        let user_resolver = roots.etc_resolver_dir.join("home.lan");
        assert!(fs::write(&user_resolver, "nameserver 192.168.1.1\n").is_ok());

        // 1. Dry-run hiçbir şeyi silmemeli
        let dry_opts = UninstallOptions {
            dry_run: true,
            include_app_bundle: true,
            scope: UninstallScope::All,
            paths: roots.clone(),
        };
        let dry_report = UninstallEngine::execute(&dry_opts);
        assert!(dry_report.is_ok());
        if let Ok(rep) = dry_report {
            assert!(rep.removed_paths.is_empty());
            assert!(!rep.proof.clean);
        }
        assert!(roots.user_app_support.exists());

        // 2. Gerçek silme tüm izleri temizleyip kullanıcı dosyasını korumalı
        let real_opts = UninstallOptions {
            dry_run: false,
            include_app_bundle: true,
            scope: UninstallScope::All,
            paths: roots.clone(),
        };
        let real_report = UninstallEngine::execute(&real_opts);
        assert!(real_report.is_ok());
        if let Ok(rep) = real_report {
            assert!(rep.proof.residual_files.is_empty());
            assert!(!roots.user_app_support.exists());
            assert!(!roots.user_preferences_plist.exists());
            assert!(!roots.helper_binary.exists());
            assert!(!roots.app_bundle.exists());
            assert!(!roots.etc_resolver_dir.join("discord.com").exists());
            assert!(
                user_resolver.exists(),
                "Kullanıcı resolver dosyası korunmalı"
            );
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn validate_user_home_rejects_empty_fake_malformed_symlink_and_other_uid() {
        // Boş, göreli, traversal ve sistem yolları reddedilmeli
        for bad in [
            "",
            "relative/home",
            "/Users/alice/../bob",
            "/Users/alice/.",
            "/",
            "/Users",
            "/Library",
            "/System",
            "/etc",
            "/var",
            "/Applications",
            "/tmp/gs_nonexistent_fake_home_path_999999",
        ] {
            assert!(
                validate_user_home_dir(Path::new(bad)).is_err(),
                "path '{bad}' must be rejected as user_home"
            );
        }

        let base = std::env::temp_dir().join(format!("gs_validate_home_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let real_home = base.join("real_home");
        let file_not_dir = base.join("file_home");
        let symlink_home = base.join("symlink_home");
        assert!(fs::create_dir_all(&real_home).is_ok());
        assert!(fs::write(&file_not_dir, "not a dir").is_ok());

        // Normal dosya reddedilmeli
        assert!(validate_user_home_dir(&file_not_dir).is_err());

        // Symlink user_home reddedilmeli
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, symlink};
            assert!(symlink(&real_home, &symlink_home).is_ok());
            assert!(
                validate_user_home_dir(&symlink_home).is_err(),
                "symlink user_home must be rejected"
            );

            // Başka kullanıcı UID'si reddedilmeli, gerçek sahibi kabul edilmeli
            let owner_uid = fs::symlink_metadata(&real_home)
                .map(|m| m.uid())
                .unwrap_or(0);
            assert!(validate_user_home_dir_for_uid(&real_home, owner_uid).is_ok());
            assert!(
                validate_user_home_dir_for_uid(&real_home, owner_uid.wrapping_add(1)).is_err(),
                "other user's home directory must be rejected"
            );
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn system_only_and_user_only_scopes_enforce_strict_privilege_boundary() {
        let base = std::env::temp_dir().join(format!("gs_scope_boundary_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let sys_root = base.join("sys");
        let user_home = base.join("home");
        let roots = UninstallRoots::from_base_dirs(&sys_root, &user_home);

        // Sistem ve kullanıcı dosyaları + korunması gereken sistem/kullanıcı dosyaları
        for dir in [
            &roots.system_app_support,
            &roots.user_app_support,
            &roots.user_caches,
            &roots.etc_resolver_dir,
            &roots.app_bundle,
        ] {
            assert!(fs::create_dir_all(dir).is_ok());
        }
        if let Some(p) = roots.launch_daemon_plist.parent() {
            assert!(fs::create_dir_all(p).is_ok());
        }
        if let Some(p) = roots.helper_binary.parent() {
            assert!(fs::create_dir_all(p).is_ok());
        }
        let system_keep = sys_root.join("Library/LaunchDaemons/com.apple.keep.plist");
        let user_resolver_keep = roots.etc_resolver_dir.join("corp.local");
        let user_doc_keep = user_home.join("Documents/important.txt");
        if let Some(p) = user_doc_keep.parent() {
            assert!(fs::create_dir_all(p).is_ok());
        }
        assert!(fs::write(&system_keep, "apple").is_ok());
        assert!(fs::write(&user_resolver_keep, "nameserver 10.0.0.1\n").is_ok());
        assert!(fs::write(&user_doc_keep, "keep me").is_ok());
        assert!(fs::write(&roots.helper_binary, "bin").is_ok());
        assert!(fs::write(roots.user_app_support.join("preferences.json"), "{}").is_ok());
        assert!(
            fs::write(
                roots.etc_resolver_dir.join("discord.com"),
                format!("{RESOLVER_MANAGED_MARKER}\nnameserver 198.18.0.1\n")
            )
            .is_ok()
        );

        // 1. Root yardımcı kapsamı (SystemOnly): YALNIZCA sistem yollarını silmeli, kullanıcıya DOKUNMAMALI
        let sys_opts = UninstallOptions {
            dry_run: false,
            include_app_bundle: true,
            scope: UninstallScope::SystemOnly,
            paths: UninstallRoots::system_only_from_root(&sys_root),
        };
        let sys_rep = UninstallEngine::execute(&sys_opts);
        assert!(sys_rep.is_ok());
        if let Ok(rep) = sys_rep {
            assert!(rep.proof.residual_files.is_empty());
        }
        assert!(!roots.system_app_support.exists());
        assert!(!roots.helper_binary.exists());
        assert!(!roots.app_bundle.exists());
        assert!(!roots.etc_resolver_dir.join("discord.com").exists());
        // Korunan sistem dosyaları + kullanıcı dizinindeki HER ŞEY olduğu gibi kalmalı
        assert!(system_keep.exists(), "system file must be preserved");
        assert!(
            user_resolver_keep.exists(),
            "user resolver file must be preserved"
        );
        assert!(
            roots.user_app_support.exists(),
            "SystemOnly must NEVER touch user_home"
        );
        assert!(
            roots.user_caches.exists(),
            "SystemOnly must NEVER touch user caches"
        );

        // 2. Sistem dosyasını yeniden oluşturup UserOnly çalıştır: YALNIZCA kullanıcı dosyalarını silmeli
        assert!(fs::create_dir_all(&roots.system_app_support).is_ok());
        let usr_opts = UninstallOptions {
            dry_run: false,
            include_app_bundle: true,
            scope: UninstallScope::UserOnly,
            paths: UninstallRoots::user_only_from_home(&user_home),
        };
        let usr_rep = UninstallEngine::execute(&usr_opts);
        assert!(usr_rep.is_ok());
        if let Ok(rep) = usr_rep {
            assert!(rep.proof.residual_files.is_empty());
        }
        assert!(!roots.user_app_support.exists());
        assert!(!roots.user_caches.exists());
        assert!(
            roots.system_app_support.exists(),
            "UserOnly must NEVER touch system paths"
        );
        assert!(user_doc_keep.exists(), "user documents must be preserved");
        assert!(system_keep.exists(), "system file must remain untouched");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn interrupted_uninstall_leaves_consistent_state_and_completes_idempotently() {
        let base = std::env::temp_dir().join(format!("gs_interrupt_sim_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let sys_root = base.join("sys");
        let roots = UninstallRoots::system_only_from_root(&sys_root);

        assert!(fs::create_dir_all(&roots.system_app_support).is_ok());
        assert!(fs::create_dir_all(&roots.etc_resolver_dir).is_ok());
        assert!(fs::create_dir_all(&roots.app_bundle).is_ok());
        assert!(
            fs::write(
                roots.etc_resolver_dir.join("discord.com"),
                format!("{RESOLVER_MANAGED_MARKER}\nnameserver 198.18.0.1\n")
            )
            .is_ok()
        );
        // Bir dizini salt-okunur olmayan üst dizinle değil, kilitli alt dosya ile yarıda kesme simülasyonu:
        // Önce ilk silme sırasında helper_binary zaten yok (yarım kalmış durum).
        let opts = UninstallOptions {
            dry_run: false,
            include_app_bundle: true,
            scope: UninstallScope::SystemOnly,
            paths: roots.clone(),
        };

        // İlk çalıştırma: ağ/resolver önce temizlenir, eksik dosyalar hata vermez.
        let first = UninstallEngine::execute(&opts);
        assert!(first.is_ok());
        assert!(!roots.etc_resolver_dir.join("discord.com").exists());
        assert!(!roots.system_app_support.exists());
        assert!(!roots.app_bundle.exists());

        // İkinci çalıştırma (yarıda kesilme sonrası tekrar deneme): tamamen idempotent olmalı.
        let second = UninstallEngine::execute(&opts);
        assert!(second.is_ok());
        if let Ok(rep) = second {
            assert!(rep.removed_paths.is_empty());
            assert!(rep.proof.residual_files.is_empty());
        }

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn a4_regression_intermediate_dir_symlink_must_not_delete_victim_dir() {
        use std::os::unix::fs::symlink;

        let base = std::env::temp_dir().join(format!("gs_a4_symlink_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let user_home = base.join("home");
        let victim_dir = base.join("victim_caches");
        let victim_target = victim_dir.join(APP_IDENTIFIER);
        let victim_file = victim_target.join("precious.txt");

        assert!(fs::create_dir_all(user_home.join("Library")).is_ok());
        assert!(fs::create_dir_all(&victim_target).is_ok());
        assert!(fs::write(&victim_file, "DO NOT DELETE").is_ok());

        // Saldırı: `home/Library/Caches` ara dizini, mağdur dizine symlink!
        assert!(symlink(&victim_dir, user_home.join("Library/Caches")).is_ok());

        let opts = UninstallOptions {
            dry_run: false,
            include_app_bundle: false,
            scope: UninstallScope::UserOnly,
            paths: UninstallRoots::user_only_from_home(&user_home),
        };
        let res = UninstallEngine::execute(&opts);
        assert!(
            matches!(res, Err(NetGuardError::UnsafeUninstallPath(_))),
            "intermediate dir symlink must be rejected with UnsafeUninstallPath, got {res:?}"
        );

        assert!(
            victim_file.exists(),
            "intermediate directory symlink attack MUST NOT follow symlink and delete victim files!"
        );

        let _ = fs::remove_dir_all(&base);
    }
}

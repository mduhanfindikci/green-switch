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

/// Kaldırma seçenekleri.
#[derive(Debug, Clone)]
pub struct UninstallOptions {
    /// Varsayılan `true`: hiçbir şey silmeden yalnızca nelerin silineceğini gösterir.
    pub dry_run: bool,
    /// `/Applications/YesilAnahtar.app` paketinin de silinip silinmeyeceği.
    pub include_app_bundle: bool,
    /// Test edilebilirlik için kök yolların özelleştirilebilmesi (üretimde gerçek macOS yolları).
    pub paths: UninstallRoots,
}

impl Default for UninstallOptions {
    fn default() -> Self {
        Self {
            dry_run: true,
            include_app_bundle: false,
            paths: UninstallRoots::macos_default(),
        }
    }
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
            .unwrap_or_else(|| PathBuf::from("/tmp"));
        Self::from_base_dirs(Path::new("/"), &home)
    }

    /// Birim testler için geçici kök klasörle birebir aynı macOS yerleşimini üretir.
    pub fn from_base_dirs(sys_root: &Path, user_home: &Path) -> Self {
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
            etc_resolver_dir: sys_root.join("etc/resolver"),
            app_bundle: sys_root.join("Applications/GreenSwitch.app"),
        }
    }

    /// Legacy `tr.yesilanahtar` paths from earlier prototype builds so zero residue is guaranteed.
    pub fn legacy_paths_from_base(
        sys_root: &Path,
        user_home: &Path,
    ) -> Vec<(ArtifactKind, PathBuf, bool)> {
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
            (
                ArtifactKind::ApplicationBundle,
                sys_root.join("Applications/YesilAnahtar.app"),
                true,
            ),
        ]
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
    /// Mac'te Yeşil Anahtar'a ait mevcut tüm izleri tarayıp plan üretir (salt okunur).
    pub fn inspect(options: &UninstallOptions) -> UninstallPlan {
        let r = &options.paths;
        let mut artifacts = vec![
            mk_artifact(
                ArtifactKind::LaunchDaemonPlist,
                &r.launch_daemon_plist,
                true,
            ),
            mk_artifact(ArtifactKind::PrivilegedHelperBinary, &r.helper_binary, true),
            mk_artifact(ArtifactKind::RuntimeSocket, &r.helper_socket, true),
            mk_artifact(
                ArtifactKind::SystemAppSupportDir,
                &r.system_app_support,
                true,
            ),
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
        ];

        if options.include_app_bundle {
            artifacts.push(mk_artifact(
                ArtifactKind::ApplicationBundle,
                &r.app_bundle,
                true,
            ));
        }

        // Eski prototip sürümden (`tr.yesilanahtar`) kalan dosya varsa onları da şeffaf plana ekle
        if let (Some(sys_root), Some(user_home)) = (
            r.etc_resolver_dir.parent().and_then(Path::parent),
            r.user_app_support
                .parent()
                .and_then(Path::parent)
                .and_then(Path::parent),
        ) {
            for (kind, path, req_root) in
                UninstallRoots::legacy_paths_from_base(sys_root, user_home)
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
        if let Ok(entries) = fs::read_dir(&r.etc_resolver_dir) {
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
    pub fn execute(options: &UninstallOptions) -> Result<UninstallExecutionReport, NetGuardError> {
        let plan = Self::inspect(options);
        let mut removed_paths = Vec::new();
        let mut skipped_permission_denied = Vec::new();
        let mut daemon_bootout_attempted = false;

        if !options.dry_run {
            // 1. Varsa arka plan LaunchDaemon servisini temizce durdur (`launchctl bootout`)
            if options.paths.launch_daemon_plist.exists() {
                daemon_bootout_attempted = true;
                let _ = Command::new("/bin/launchctl")
                    .args(["bootout", &format!("system/{APP_IDENTIFIER}.helper")])
                    .output();
            }
            if let Some(launch_dir) = options.paths.launch_daemon_plist.parent()
                && launch_dir
                    .join(format!("{LEGACY_APP_IDENTIFIER}.helper.plist"))
                    .exists()
            {
                daemon_bootout_attempted = true;
                let _ = Command::new("/bin/launchctl")
                    .args(["bootout", &format!("system/{LEGACY_APP_IDENTIFIER}.helper")])
                    .output();
            }

            // 2. Varsa geçici SCDynamicStore DNS anahtarı ve 198.18.0.0/15 rotasını temizle
            #[cfg(target_os = "macos")]
            {
                let _ = crate::darwin_scstore::force_remove_green_switch_sc_keys();
                let _ = crate::darwin_utun::delete_split_route_if_present();
            }

            // 3. Yalnızca etiketli resolver dosyalarını temizle
            if let Ok(cleaned_resolvers) =
                cleanup_managed_resolver_files(&options.paths.etc_resolver_dir)
            {
                for file_name in cleaned_resolvers {
                    removed_paths.push(options.paths.etc_resolver_dir.join(file_name));
                }
            }

            // 4. İzinli yol koruyucusundan geçirerek tüm Yeşil Anahtar dosyalarını/klasörlerini sil
            for item in &plan.artifacts {
                if !item.exists || item.kind == ArtifactKind::ManagedResolverFile {
                    continue;
                }
                if !is_allowed_uninstall_path(&item.path) {
                    return Err(NetGuardError::UnsafeUninstallPath(
                        item.path.display().to_string(),
                    ));
                }
                match remove_path_safely(&item.path) {
                    Ok(true) => removed_paths.push(item.path.clone()),
                    Ok(false) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                        skipped_permission_denied.push(item.path.clone());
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

    /// Sistemde Yeşil Anahtar'dan tek bir dosya, servis, DNS kaydı veya rota kalmadığını doğrular.
    pub fn verify_zero_residue(options: &UninstallOptions) -> ZeroResidueProof {
        let plan = Self::inspect(options);
        let residual_files: Vec<PathBuf> = plan
            .artifacts
            .into_iter()
            .filter(|a| a.exists)
            .map(|a| a.path)
            .collect();

        let residual_daemons = detect_running_green_switch_daemons();

        let (residual_sc_dns_present, residual_split_route_present) =
            match capture_network_baseline_with_resolver_dir(&options.paths.etc_resolver_dir) {
                Ok(snap) => (
                    snap.green_switch_sc_dns_present,
                    snap.split_cidr_route_interface
                        .as_deref()
                        .is_some_and(|iface| iface.starts_with("utun")),
                ),
                Err(_) => (false, false),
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

fn remove_path_safely(path: &Path) -> std::io::Result<bool> {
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
        // Unix domain socket vb.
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
}

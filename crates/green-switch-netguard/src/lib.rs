#![deny(unsafe_code)]

//! **Green Switch — Network Protection & Zero-Residue Uninstall Engine (`green-switch-netguard`)**
//!
//! Enforces atomic network backup, crash-safe ephemeral `utun`/Split-DNS leasing,
//! IOKit sleep/wake + network-change healing, live transparency diffs, and
//! allowlist-guarded zero-residue uninstallation with `ZeroResidueProof`.

pub mod atomic_store;
pub mod error;
pub mod lease;
#[cfg(unix)]
pub mod safe_fs;
pub mod snapshot;
pub mod transparency;
pub mod uninstall;

#[cfg(target_os = "macos")]
pub mod darwin_power;
#[cfg(target_os = "macos")]
pub mod darwin_scstore;
#[cfg(target_os = "macos")]
pub mod darwin_utun;

pub use atomic_store::{AtomicBackupEnvelope, AtomicSnapshotStore, sha256_file_nofollow};
pub use error::NetGuardError;
pub use lease::{EphemeralNetworkLease, LeaseConfig, LeaseStatus, RestoreReport};
#[cfg(unix)]
pub use safe_fs::{current_effective_uid, is_process_alive};
pub use snapshot::{NetworkBaselineSnapshot, capture_network_baseline};
pub use transparency::{SystemDiffReport, compute_system_diff};
pub use uninstall::{
    ArtifactKind, UninstallArtifact, UninstallEngine, UninstallExecutionReport, UninstallOptions,
    UninstallPlan, UninstallRoots, UninstallScope, ZeroResidueProof, validate_user_home_dir,
};

/// Green Switch primary reverse-DNS bundle identifier.
pub const APP_IDENTIFIER: &str = "com.greenswitch.app";
/// Legacy identifier from early prototypes (also cleaned on uninstall for zero residue).
pub const LEGACY_APP_IDENTIFIER: &str = "tr.yesilanahtar";
/// Ephemeral Split-DNS service key identifier in `SCDynamicStore`.
pub const SC_SERVICE_ID: &str = "com.greenswitch.splitdns";
/// Legacy `SCDynamicStore` service key from early prototypes (also cleaned on restore/uninstall).
pub const LEGACY_SC_SERVICE_ID: &str = "tr.yesilanahtar.splitdns";
/// `utun` virtual interface local IPv4 address (client side, RFC 2544).
pub const UTUN_LOCAL_IPV4: &str = "198.18.0.1";
/// `utun` virtual interface peer and in-tunnel Split-DNS IPv4 address (port 53).
pub const UTUN_DNS_IPV4: &str = "198.18.0.2";
/// `utun` strict split-routing subnet (RFC 2544 — never used on the public internet).
pub const UTUN_SPLIT_CIDR: &str = "198.18.0.0/15";
/// Ownership marker for managed `/etc/resolver/*` fallback files (if ever used).
pub const RESOLVER_MANAGED_MARKER: &str = "# managed-by: com.greenswitch.app";
/// Legacy ownership marker from early prototypes (also matched on cleanup/uninstall).
pub const LEGACY_RESOLVER_MANAGED_MARKER: &str = "# managed-by: tr.yesilanahtar";

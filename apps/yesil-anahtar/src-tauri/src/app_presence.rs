//! Running-app detection via macOS `lsappinfo` with strict gating and 3-second throttling (B2).
//!
//! # NSWorkspace Evaluation (B2)
//! Switching from throttled `lsappinfo` to `NSWorkspace` launch/terminate notifications
//! (`NSWorkspaceDidLaunchApplicationNotification` / `NSWorkspaceDidTerminateApplicationNotification`)
//! was evaluated and intentionally rejected for v0.1.1:
//! - Adding `objc2` / `objc2-app-kit` / `block2` introduces new Objective-C FFI dependencies and
//!   forces dropping `#![forbid(unsafe_code)]` on the UI crate.
//! - On Apple Silicon M4, a single `/usr/bin/lsappinfo list` invocation averages ~14.0 ms (33 KB stdout).
//! - With B2 gating (`!window_visible && !any_auto` -> **0 invocations/min**) and a 3-second
//!   per-window throttle (**at most 1 invocation per 3 s** only while the popover is visible or
//!   "Only run when app is open" is enabled, ~0.47% duty cycle), `lsappinfo` keeps `#![forbid(unsafe_code)]`
//!   intact with negligible CPU cost and zero macOS Accessibility/Input Monitoring permissions.

use std::process::Command;
use std::time::{Duration, Instant};

/// Minimum interval between consecutive `lsappinfo list` invocations (B2: max 1x per 3 s).
pub const PRESENCE_MIN_POLL_INTERVAL: Duration = Duration::from_secs(3);

/// Determines whether querying running macOS apps is actually needed right now (B2).
///
/// When the popover window is hidden AND no door has "Only run when app is open" enabled,
/// invoking `lsappinfo` is completely unnecessary and must be skipped.
pub fn should_query_app_presence(window_visible: bool, any_auto_enabled: bool) -> bool {
    window_visible || any_auto_enabled
}

/// Captures raw `lsappinfo list` output once without requesting Accessibility or Screen Recording.
pub fn run_lsappinfo_list() -> Option<String> {
    let output = Command::new("/usr/bin/lsappinfo")
        .arg("list")
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Checks whether any of `bundle_ids` appears as an exact `bundleID="<id>"` match in a
/// previously captured `lsappinfo list` snapshot.
pub fn contains_running_bundle_id(lsappinfo_output: &str, bundle_ids: &[String]) -> bool {
    if bundle_ids.is_empty() {
        return false;
    }
    bundle_ids.iter().any(|id| {
        let needle = format!("bundleID=\"{id}\"");
        lsappinfo_output.contains(&needle)
    })
}

/// Evaluates multiple door bundle lists against a single `lsappinfo` snapshot.
pub fn evaluate_bundle_groups(snapshot: &str, bundle_groups: &[Vec<String>]) -> Vec<bool> {
    bundle_groups
        .iter()
        .map(|ids| contains_running_bundle_id(snapshot, ids))
        .collect()
}

/// Bounded 3-second cache ensuring `lsappinfo` runs at most once per polling window
/// and never runs when both the window is hidden and auto-mode is disabled.
#[derive(Debug)]
pub struct AppPresenceCache {
    min_interval: Duration,
    last_snapshot: Option<(Instant, String)>,
}

impl AppPresenceCache {
    pub fn new(min_interval: Duration) -> Self {
        Self {
            min_interval,
            last_snapshot: None,
        }
    }

    /// Returns a fresh cached snapshot if within `min_interval`, otherwise `None` (caller should refresh).
    pub fn fresh_snapshot_at(&self, now: Instant) -> Option<&str> {
        let (captured_at, text) = self.last_snapshot.as_ref()?;
        if now.saturating_duration_since(*captured_at) < self.min_interval {
            Some(text.as_str())
        } else {
            None
        }
    }

    /// Stores a newly captured `lsappinfo` snapshot timestamped at `now`.
    pub fn store_snapshot_at(&mut self, now: Instant, text: String) {
        self.last_snapshot = Some((now, text));
    }

    /// Synchronous helper (for deterministic unit testing with an injectable probe):
    /// enforces both the `(window_visible || any_auto_enabled)` gate and the `min_interval` throttle.
    #[cfg(test)]
    pub fn query_groups_with<F>(
        &mut self,
        now: Instant,
        window_visible: bool,
        any_auto_enabled: bool,
        bundle_groups: &[Vec<String>],
        mut probe: F,
    ) -> Vec<bool>
    where
        F: FnMut() -> Option<String>,
    {
        if !should_query_app_presence(window_visible, any_auto_enabled) {
            return vec![false; bundle_groups.len()];
        }

        if let Some(cached) = self.fresh_snapshot_at(now) {
            return evaluate_bundle_groups(cached, bundle_groups);
        }

        if let Some(fresh) = probe() {
            let flags = evaluate_bundle_groups(&fresh, bundle_groups);
            self.store_snapshot_at(now, fresh);
            flags
        } else {
            vec![false; bundle_groups.len()]
        }
    }
}

impl Default for AppPresenceCache {
    fn default() -> Self {
        Self::new(PRESENCE_MIN_POLL_INTERVAL)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_LSAPPINFO: &str = r#"
 4) "Discord" ASN:0x0-0x2a02a:
    bundleID="com.hnc.Discord"
    bundle path="/Applications/Discord.app"
 5) "Finder" ASN:0x0-0x1001:
    bundleID="com.apple.finder"
"#;

    #[test]
    fn matches_exact_bundle_id_in_lsappinfo_output() {
        let ids = vec![
            "com.hnc.Discord".to_string(),
            "com.hnc.DiscordPTB".to_string(),
        ];
        assert!(contains_running_bundle_id(SAMPLE_LSAPPINFO, &ids));

        let other = vec!["com.example.NotRunning".to_string()];
        assert!(!contains_running_bundle_id(SAMPLE_LSAPPINFO, &other));
    }

    #[test]
    fn b2_skips_lsappinfo_completely_when_window_hidden_and_auto_mode_disabled() {
        let mut cache = AppPresenceCache::new(Duration::from_secs(3));
        let groups = vec![vec!["com.hnc.Discord".to_string()]];
        let mut invocations = 0usize;
        let t0 = Instant::now();

        for secs in 0..10 {
            let flags = cache.query_groups_with(
                t0 + Duration::from_secs(secs * 3),
                false,
                false,
                &groups,
                || {
                    invocations += 1;
                    Some(SAMPLE_LSAPPINFO.to_string())
                },
            );
            assert_eq!(flags, vec![false]);
        }

        assert_eq!(
            invocations, 0,
            "lsappinfo MUST NOT be invoked when window is hidden and auto-mode is off"
        );
    }

    #[test]
    fn b2_throttles_lsappinfo_to_at_most_once_per_3s_turn_across_reconcile_and_snapshot() {
        let mut cache = AppPresenceCache::new(Duration::from_secs(3));
        let groups = vec![
            vec!["com.hnc.Discord".to_string()],
            vec!["com.example.Other".to_string()],
        ];
        let mut invocations = 0usize;
        let t0 = Instant::now();

        // Aynı 3 sn'lik turda hem reconcile hem build_ui_snapshot çağrılıyor: yalnız 1 kez çalışmalı!
        let f1 = cache.query_groups_with(t0, true, true, &groups, || {
            invocations += 1;
            Some(SAMPLE_LSAPPINFO.to_string())
        });
        let f2 =
            cache.query_groups_with(t0 + Duration::from_millis(50), true, true, &groups, || {
                invocations += 1;
                Some(SAMPLE_LSAPPINFO.to_string())
            });
        let f3 = cache.query_groups_with(
            t0 + Duration::from_millis(2_900),
            false,
            true,
            &groups,
            || {
                invocations += 1;
                Some(SAMPLE_LSAPPINFO.to_string())
            },
        );

        assert_eq!(f1, vec![true, false]);
        assert_eq!(f2, vec![true, false]);
        assert_eq!(f3, vec![true, false]);
        assert_eq!(
            invocations, 1,
            "lsappinfo must run at most once within a 3-second polling window"
        );

        // 3 sn dolduktan sonra yeni bir turda 1 kez daha yenilenmeli
        let f4 = cache.query_groups_with(t0 + Duration::from_secs(3), false, true, &groups, || {
            invocations += 1;
            Some(SAMPLE_LSAPPINFO.to_string())
        });
        assert_eq!(f4, vec![true, false]);
        assert_eq!(invocations, 2);
    }
}

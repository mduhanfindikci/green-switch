use std::process::Command;

/// macOS üzerinde Erişilebilirlik, Ekran Kaydı veya Giriş İzleme izni OLMADAN
/// belirtilen bundle ID'lerden herhangi birinin o an çalışıp çalışmadığını denetler.
pub fn is_any_bundle_running(bundle_ids: &[String]) -> bool {
    if bundle_ids.is_empty() {
        return false;
    }
    let Ok(output) = Command::new("/usr/bin/lsappinfo").arg("list").output() else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    contains_running_bundle_id(&text, bundle_ids)
}

/// `lsappinfo list` çıktısı içinde tam `bundleID="<id>"` eşleşmesini arar.
pub fn contains_running_bundle_id(lsappinfo_output: &str, bundle_ids: &[String]) -> bool {
    bundle_ids.iter().any(|id| {
        let needle = format!("bundleID=\"{id}\"");
        lsappinfo_output.contains(&needle)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_exact_bundle_id_in_lsappinfo_output() {
        let sample = r#"
 4) "Discord" ASN:0x0-0x2a02a:
    bundleID="com.hnc.Discord"
    bundle path="/Applications/Discord.app"
 5) "Finder" ASN:0x0-0x1001:
    bundleID="com.apple.finder"
"#;
        let ids = vec![
            "com.hnc.Discord".to_string(),
            "com.hnc.DiscordPTB".to_string(),
        ];
        assert!(contains_running_bundle_id(sample, &ids));

        let other = vec!["com.example.NotRunning".to_string()];
        assert!(!contains_running_bundle_id(sample, &other));
    }
}

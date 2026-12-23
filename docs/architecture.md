# Architecture Overview

This document records the core architectural design of Green Switch for macOS Apple Silicon (`aarch64-apple-darwin`).

## 1. Door (Profile) Data Model

User settings and network profile definitions are strictly separated:

- `UserPreferences` / `UserDoorPreference`: The minimal user-controlled state (`language`, `door_id`, `enabled`, `only_when_app_running`). No technical jargon (DNS, ports, SNI, CIDR, or routing rules) is exposed to the user.
- `DoorProfile`: Built-in, read-only, open-source profile compiled directly into the binary (MVP: `discord` — Text & Voice). No remote rules or scripts are ever downloaded.
- **Permissionless App Detection:** `only_when_app_running` checks running macOS bundle IDs (`com.hnc.Discord`, `com.hnc.DiscordPTB`, `com.hnc.DiscordCanary`) via `/usr/bin/lsappinfo list` without requiring Accessibility, Screen Recording, or Input Monitoring permissions.

## 2. Layered Read-Only Diagnostic Engine

`green-switch-core` isolates censorship layers without modifying any system setting or writing disk logs:

1. **Layer 0 — Baseline Control:** Verifies general internet health via neutral unblocked targets.
2. **Layer 1 — DNS Isolation:** Compares System DNS (`mDNSResponder`), plain UDP/53 (`1.1.1.1:53`), and direct IP-literal encrypted DoH (`1.1.1.1:443` / `9.9.9.9:443` / `8.8.8.8:443`) to detect DNS poisoning and transparent UDP/53 interception.
3. **Layer 2 — TCP & TLS/SNI (DPI) Isolation:** Uses real DoH-resolved IPs directly to separate hard IP blocking from active SNI DPI (`TCP RST` / timeout), and probes read-only RFC 8446 TLS record fragmentation and TCP segmentation while verifying genuine server certificates against macOS's native trust store.
4. **Layer 3 — UDP / STUN & Voice Signaling:** Sends pure-Rust RFC 5389 STUN Binding requests, checks voice signaling TLS endpoints, and supports optional 74-byte Discord Voice IP Discovery probes.

## 3. Selected macOS Split-Routing Architecture

**Hybrid In-Tunnel Split-DNS + RFC 2544 (`198.18.0.0/15`) Fake-IP `utun` + Privilege-Separated Helper**

- **Why not `Network Extension` (`NEPacketTunnelProvider`)?**
  - Requires a paid \$99/year Apple Developer account plus special Apple Developer ID System Extension approval, Xcode Swift/Obj-C appex packaging, displays as a "VPN" in System Settings, and leaves SIP-protected System Extension metadata that complicates zero-residue uninstall.
- **How Green Switch achieves strict split-routing & guaranteed recovery:**
  - Opens an ephemeral kernel `utunN` (`198.18.0.1 <-> 198.18.0.2`) and routes **only** non-public RFC 2544 `198.18.0.0/15` to it.
  - Registers a RAM-only `SCDynamicStoreAddTemporaryValue` Split-DNS entry (`SupplementalMatchDomains` strictly for active door domains) pointing to in-tunnel `198.18.0.2:53`.
  - Handles DNS directly inside the tunnel (resolving via direct IP DoH, returning `NODATA` for `AAAA`/`HTTPS` so Safari/Chrome don't bypass Fake-IPv4, `REFUSED` for any non-profile domain, 5-second client TTL).
  - Bridges TCP via `smoltcp` (`0BSD`) + 256 KiB buffers + batched `kqueue` `utun` reads and applies RFC 8446 2-byte TLS record fragmentation on the first `ClientHello` (including full gathering of ~1.8 KiB Post-Quantum `X25519MLKEM768` ClientHellos) with **zero TLS decryption**.
  - Voice Opus UDP flows directly over `en0`/`en1` with 0 ms overhead when ISP UDP is open; hostname-targeted Fake-IP UDP is transparently relayed via `UdpNatBridge`.
  - On normal quit, `panic`, `SIGKILL` (`kill -9`), or reboot, the kernel destroys `utunN` + its route and `configd` destroys the temporary `SCDynamicStore` DNS key automatically.

## 4. Zero-Residue Uninstall Inventory

Green Switch tracks and cleans every path it (or macOS WebKit/AppKit on its behalf) can ever touch, followed by a headless post-exit sweeper that removes any WebKit cache flushed during window shutdown:

- `/Applications/GreenSwitch.app` (optional checkbox)
- `/Library/LaunchDaemons/com.greenswitch.app.helper.plist` (if installed)
- `/Library/PrivilegedHelperTools/com.greenswitch.app.helper` (if installed)
- `/var/run/com.greenswitch.app.helper.sock`
- `/Library/Application Support/com.greenswitch.app/`
- `~/Library/Application Support/com.greenswitch.app/`
- `~/Library/Preferences/com.greenswitch.app.plist`
- `~/Library/Caches/com.greenswitch.app/`
- `~/Library/WebKit/com.greenswitch.app/`
- `~/Library/HTTPStorages/com.greenswitch.app/`
- `~/Library/Saved Application State/com.greenswitch.app.savedState/`
- `~/Library/Logs/com.greenswitch.app/`
- Plus automatic legacy cleanup of earlier `tr.yesilanahtar` prototype paths if present.

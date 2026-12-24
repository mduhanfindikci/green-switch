# Troubleshooting, Uninstall & FAQ / Sorun Giderme, Kaldırma ve SSS

## Installation & First Launch / Kurulum ve İlk Açılış

**Q: macOS says "Green Switch cannot be opened because the developer cannot be verified". Is it safe?**
**S: macOS "geliştirici doğrulanamıyor" uyarısı veriyor, ne yapmalıyım?**

- Green Switch is currently distributed without a paid Apple Developer ID certificate (ad-hoc signed only, not Apple notarized).
- First verify the archive checksum: `shasum -a 256 -c SHA256SUMS.txt`.
- Then approve **only this app** in **System Settings → Privacy & Security → Open Anyway** (Sistem Ayarları → Gizlilik ve Güvenlik → Yine de Aç).
- **Never** run `spctl --master-disable` (do not disable Gatekeeper globally).

**Q: Why does Green Switch ask for my macOS administrator password?**
**S: Neden yönetici şifresi istiyor?**

- Creating a macOS virtual `utun` interface, registering an ephemeral `SCDynamicStore` Split-DNS entry, and installing `/Library/PrivilegedHelperTools/com.greenswitch.app.helper` (`root:wheel`) all require root privileges.
- The UI itself runs without root, and your personal files are never touched by the root helper.

---

## Network & Discord Issues / Ağ ve Discord Sorunları

**Q: Discord still does not open or voice stays on "RTC Connecting".**
**S: Discord açılmıyor veya ses "RTC Bağlanıyor" ekranında kalıyor.**

1. Click **Test Connection** (`Bağlantıyı Test Et`) inside Green Switch (read-only, 0 disk writes).
2. Confirm that **DNS** and **TLS / DPI** show local bypass confirmed and **UDP / STUN** is open.
3. If you use Discord in Safari or Chrome, make sure **"Only run when selected app is open"** (`Sadece seçili uygulama açıkken çalıştır`) is **unchecked** (that option detects the native macOS Discord desktop app).
4. If your ISP applies stateful DPI or hard IP blocking beyond RFC 8446 TLS record fragmentation, Green Switch will report this honestly instead of silently routing you through an unknown third-party server.

**Q: I already use another VPN (Clash, Sing-Box, WireGuard, corporate VPN). Will they conflict?**
**S: Başka bir VPN kullanıyorum, çakışır mı?**

- Standard VPNs using `10.x`, `100.64.x`, or `172.16.x` do not overlap with `198.18.0.0/15`, though full-tunnel VPNs override system DNS and routing.
- Fake-IP tunnels (such as Clash/Mihomo/Sing-Box) also use `198.18.0.0/15`. Green Switch detects if another `utun` already owns `198.18.0.0/15` and refuses to overwrite its route, showing a clear message to close the other VPN first.

**Q: My Mac woke from sleep or switched Wi-Fi/Ethernet and Discord stalled.**
**S: Mac uykudan uyandı veya Wi-Fi değiştirdim, bağlantı durdu.**

- Green Switch listens to macOS `IOKit` sleep/wake and `SCDynamicStore` network-change events and re-verifies its `utun` route and temporary Split-DNS automatically.
- If your network still feels stuck, click **Restore Network** (`Ağı İlk Haline Döndür`) and toggle the door back on.

**Q: How do I restore my network manually if something goes wrong?**
**S: Bir sorun olursa ağ ayarlarımı elle nasıl ilk haline döndürürüm?**

- Click **Restore Network** (`Ağı İlk Haline Döndür`) in the menubar app or tray menu.
- Even if the app or helper crashes (`kill -9`) or the Mac reboots, the kernel destroys `utun` and `configd` clears the RAM-only Split-DNS automatically.
- From Terminal (optional): `cargo run -p green-switch-guard-cli -- restore` (or `diff` to inspect live changes).

---

## Complete Zero-Residue Uninstall / Kalıntısız Kaldırma

1. Open Green Switch from the menubar and click **Uninstall** (`Tamamen Kaldır`).
2. Review the exact list of paths that will be removed.
3. Check **"Also delete /Applications/GreenSwitch.app"** if you want the app bundle removed too.
4. Click **Remove App and All Traces** (`Uygulamayı ve Tüm İzlerini Sil`).
   - System helper paths (`/Library/PrivilegedHelperTools/com.greenswitch.app.helper`, `/var/run/com.greenswitch.app.helper.sock`, `/Library/Application Support/com.greenswitch.app`, optional `/Applications/GreenSwitch.app`) are removed via the helper after restoring the network first.
   - Your user folder (`~/Library/Application Support`, `Preferences`, `Caches`, `WebKit`, `HTTPStorages`, `Saved Application State`, `Logs`) is cleaned **without root** by the unprivileged UI process.
5. Click **Close App** (`Uygulamayı Kapat`) so the headless unprivileged post-exit sweeper cleans any final WebKit shutdown caches.

To independently verify zero residue from Terminal:

```zsh
ls -la /Library/PrivilegedHelperTools/com.greenswitch.app.helper \
       "/Library/Application Support/com.greenswitch.app" \
       "$HOME/Library/Application Support/com.greenswitch.app" \
       "$HOME/Library/Caches/com.greenswitch.app" \
       "$HOME/Library/Preferences/com.greenswitch.app.plist" 2>&1
scutil --dns | grep -i greenswitch || echo "0 DNS residue"
netstat -rn -f inet | grep 198.18 || echo "0 route residue"
```

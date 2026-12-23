# Aşama 6 — Güvenlik, Mahremiyet ve Mimari Denetim Raporu

Bu belge, Yeşil Anahtar'ın 6 değiştirilemez güvenlik ve mahremiyet kuralının kaynak kod düzeyinde nasıl garanti altına alındığını ve herhangi bir kullanıcının bunları kendi M4 Mac'inde nasıl bağımsızca doğrulayabileceğini açıklar.

## 1. Sıfır İçerik Okuma (No MITM / No Root CA)

- **Kod Kanıtı:**
  - `green-switch-core` yalnızca macOS sistem kök deposunu (`rustls-native-certs`) salt okunur olarak yükler; sisteme hiçbir sertifika eklemez (`SecTrustSettings` / `security add-trusted-cert` çağrısı 0 adettir).
  - `green-switch-engine/src/tcp_outbound.rs` TLS bağlantısını sonlandırmaz; yalnızca ilk `0x16` (TLS Handshake `ClientHello`) kaydını RFC 8446 uyumlu biçimde 2 geçerli TLS kaydına böler, ardından tüm şifreli baytları olduğu gibi gerçek Discord sunucusuna iletir.
  - `green-switch-core/src/profile.rs` içinde `SecurityInvariants::validate()` çalışma zamanında `allow_root_ca_or_mitm == false`, `strict_split_only == true`, `allow_external_relay == false`, `persist_traffic_logs == false` koşullarını zorunlu doğrular.
- **Bağımsız Doğrulama:** Motor aktifken `curl -sv https://discord.com/api/v10/gateway` çıktısındaki `issuer:` doğrudan gerçek sertifika otoritesini (Google Trust Services / Cloudflare) gösterir.

## 2. Katı Split-Routing (Banka, e-Devlet ve Oyunlara Sıfır Dokunuş)

- **Kod Kanıtı:**
  - `utun` arayüzüne yalnızca kamusal internette kullanılmayan RFC 2544 aralığı (`198.18.0.0/15`) yönlendirilir.
  - `SCDynamicStoreAddTemporaryValue` yalnızca aktif kapının 9 Discord alan adını (`SupplementalMatchDomains`) `198.18.0.2:53` tünel içi Split-DNS'e yönlendirir.
  - `FakeIpTable::is_domain_allowed()` kesin nokta sınır kontrolü yapar (`notdiscord.com` reddedilir); profil dışı tüm DNS sorgularına `REFUSED` dönülür.
  - Sistem genel DNS'i (`State:/Network/Global/DNS`) ve sistem proxy ayarları (`Setup:/Network/Service/*/Proxies`) hiç değiştirilmez.

## 3. Sıfır Veri, Sıfır Telemetri, Sıfır Gizli Log

- **Kod Kanıtı:**
  - Tauri v2 WebView İçerik Güvenlik Politikası (`tauri.conf.json`): `connect-src 'none'` — arayüz hiçbir dış sunucuya ağ isteği atamaz.
  - Arayüz dosyalarında (`apps/yesil-anahtar/ui/`) `0` adet harici URL (`http://` / `https://`) veya 3. parti CDN kaynağı bulunur.
  - Teşhis olayları yalnızca sabit boyutlu bellek içi `InMemoryRingLog` (256 kayıt) içinde tutulur; diske log yazılmaz.
  - `green-switch-helper` başlatıldığında `stdout`/`stderr` `/dev/null`'a yönlendirilir; diske trafik veya ziyaret kaydı yazılmaz.

## 4. Atomik Ağ Yedekleme ve Garantili Geri Yükleme

- **Çekirdek Garantisi (`SIGKILL` / `panic` / Güç Kesintisi):**
  - `utun` dosya tanımlayıcısı `OwnedFd` + `FD_CLOEXEC` ile yönetilir; süreç öldüğünde macOS çekirdeği arayüzü ve `198.18.0.0/15` rotasını otomatik siler.
  - `SCDynamicStoreAddTemporaryValue` yalnızca `configd` RAM'inde yaşar; süreç kapanınca veya Mac yeniden başlatılınca otomatik silinir.
  - `green-switch-helper` `--parent-pid` bekçisi ile arayüz sürecini izler; arayüz çökerse 2 saniye içinde ağı geri yükleyip çıkar.
  - `PowerNetworkWatcher` (`IOKit` `IORegisterForSystemPower` + `SCDynamicStore`) uyku onayını (`IOAllowPowerChange`) geciktirmeden verir, uyanma sonrası ağ tutarlılığını doğrular.
  - `AtomicSnapshotStore` yedekleri `temp -> fsync -> atomic rename -> dir fsync` ve `ring` SHA-256 doğrulaması ile yazar.

## 5. Kalıntısız Tek Tıkla Kaldırma

- `UninstallEngine` yalnızca `is_allowed_uninstall_path()` izin listesindeki sabit `tr.yesilanahtar` ve `YesilAnahtar.app` yollarına dokunabilir; `..` yol geçişleri, sembolik bağlantılar ve sistem dizinleri kod düzeyinde reddedilir.
- Kullanıcıya ait `/etc/resolver/*` dosyalarına dokunulmaz; yalnızca `# managed-by: tr.yesilanahtar` etiketli dosyalar (varsa) temizlenir.
- Kaldırma sonrası `ZeroResidueProof` dosya, servis (`launchctl`), DNS ve rota kalmadığını canlı doğrular.

## 6. Bellek Güvenliği (`unsafe` Sınır Denetimi) ve Açık Kaynak Şeffaflığı

- Workspace genelinde `clippy::unwrap_used = "deny"`, `clippy::expect_used = "deny"`, `clippy::panic = "deny"` etkindir.
- `green-switch-core`, `green-switch-diag`, `green-switch-guard-cli`, `green-switch-engine-cli`, `green-switch-helper` ve `green-switch-app` paketlerinde **`#![forbid(unsafe_code)]`** etkindir (`0` satır `unsafe`).
- `unsafe` blokları yalnızca 4 dar, yorumlu macOS C-ABI sarmalayıcısında izole edilmiştir:
  1. `crates/green-switch-netguard/src/darwin_utun.rs` (`PF_SYSTEM`/`utun` ioctl)
  2. `crates/green-switch-netguard/src/darwin_scstore.rs` (`SystemConfiguration.framework`)
  3. `crates/green-switch-netguard/src/darwin_power.rs` (`IOKit` güç bildirimleri)
  4. `crates/green-switch-engine/src/utun_io.rs` (`dup`/`O_NONBLOCK`/`read`/`write`/`AsyncFd::register`)
- Tüm bağımlılıklar (`287/287` Apple Silicon crate) izin verici açık kaynak lisanslıdır ([THIRD_PARTY_LICENSES.md](../THIRD_PARTY_LICENSES.md)); `0` adet `npm`/`node_modules` paketi ve `0` adet kapalı kaynaklı harici yürütülebilir dosya vardır.

### Bağımsız Denetim Komutları (Kendi Mac'inizde Doğrulayın)

```zsh
# 1. Sıfır uyarı + tüm birim testleri
cargo clippy --all-targets -- -D warnings && cargo test

# 2. `unsafe` sınır denetimi (yalnızca 4 macOS FFI dosyası görünmeli)
grep -rn "unsafe " crates/ apps/yesil-anahtar/src-tauri/src/

# 3. Arayüzde sıfır dış URL doğrulaması
grep -rnE "https?://" apps/yesil-anahtar/ui/ || echo "0 dış URL (TEMİZ)"

# 4. SPDX lisans denetimi
cargo metadata --offline --filter-platform aarch64-apple-darwin --format-version 1
```

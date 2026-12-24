# Green Switch

**macOS Apple Silicon (`aarch64-apple-darwin`)** için Rust ve Tauri v2 ile geliştirilmiş açık kaynaklı, **sıfır-MITM** ve **katı split-routing** tabanlı yerel erişim aracı — yerleşik **Türkçe ve İngilizce** arayüz desteğiyle.

> [English README (README.md)](README.md) · [Sürümler (Releases)](https://github.com/mduhanfindikci/green-switch/releases) · [GitHub'da Yıldızla (Star)](https://github.com/mduhanfindikci/green-switch)

## Sürümler (Releases)

Hazır Apple Silicon `.zip` paketini ve `SHA256SUMS.txt` doğrulama dosyasını [GitHub Releases](https://github.com/mduhanfindikci/green-switch/releases) sayfasından indirebilir veya aşağıda anlatıldığı gibi doğrudan kaynak koddan kendiniz derleyebilirsiniz.

## Ekran Görüntüsü

> *[Ekran görüntüsü yer tutucusu — v0.1.1 elle test listesi tamamlandıktan sonra doğrulanmış Açık/Koyu Mod menü çubuğu görüntüleri buraya eklenecektir.]*

## 3 Adımda Sade Kurulum (macOS Apple Silicon, macOS 13+)

1. **İndir:** [Releases](https://github.com/mduhanfindikci/green-switch/releases) sayfasından `GreenSwitch-0.1.1-aarch64-apple-darwin.zip` ve `SHA256SUMS.txt` dosyalarını aynı klasöre indirin.
2. **SHA-256 Doğrula:** Arşivi açmadan önce aşağıdaki doğrulama komutunu Terminal'de çalıştırın.
3. **Aç ve İzin Ver:** ZIP'i açıp `GreenSwitch.app` uygulamasını `/Applications` (Uygulamalar) klasörüne taşıyın, ilk açılışta macOS Gizlilik ve Güvenlik ekranından yalnızca bu uygulamaya izin verin ve **Discord** anahtarını açın.

### SHA-256 Doğrulama Komutu

```zsh
shasum -a 256 -c SHA256SUMS.txt
```

Devam etmeden önce `GreenSwitch-0.1.1-aarch64-apple-darwin.zip: OK` çıktısını gördüğünüzden emin olun.

### İmzasız / Notarize Edilmemiş Uygulama Uyarısı

Green Switch bireysel bir geliştirici tarafından ücretli Apple Developer ID sertifikası olmadan dağıtıldığı için yayınlanan paketler yalnızca **yerel (ad-hoc) imzalıdır** ve **Apple notarization sürecinden geçmemiştir**. İlk açılışta macOS Gatekeeper *"tanımlanamayan geliştirici"* uyarısı gösterir.

- **Gatekeeper'ı ASLA sistem genelinde kapatmayın** (`spctl --master-disable` komutunu kullanmayın).
- Önce yukarıdaki SHA-256 doğrulamasını yapın; ardından **Sistem Ayarları → Gizlilik ve Güvenlik → Yine de Aç** seçeneğiyle **yalnızca bu uygulamaya** izin verin veya doğrudan kaynak koddan derleyin.

### Yönetici Şifresi Neden İsteniyor?

macOS güvenlik modeli gereği sanal ağ arayüzü (`utun`) açma, geçici bellek içi Split-DNS kaydı (`SCDynamicStore`) ekleme ve `/Library/PrivilegedHelperTools/` dizinine yardımcı kurma/silme işlemleri yalnızca yönetici (`root`) yetkisiyle yapılabilir.

- Arayüz (UI) süreci her zaman **standart, yetkisiz kullanıcı** olarak çalışır.
- Yalnızca `/Library/PrivilegedHelperTools/com.greenswitch.app.helper` (`root:wheel`, `0755`) yoluna kurulan minimal yardımcı ikili yükseltilmiş yetkiyle çalışır; işi yalnızca geçici `198.18.0.0/15` split-routing arayüzünü yönetmek ve kaldırmada sabit sistem yollarını temizlemektir.
- Kişisel dosyalarınıza **asla dokunmaz**, sisteme Kök Sertifika (Root CA) **yüklemez** ve HTTPS/TLS trafiğini **çözüp okuyamaz**. Kullanıcı klasörünüzdeki temizlik işlemleri her zaman yetkisiz arayüz süreci tarafından yapılır.

---

## Güvenlik ve Mahremiyet Garantileri

1. **Sıfır İçerik Okuma (No MITM / No Root CA):** Sisteme özel Kök Sertifika yüklenmez ve hiçbir şifreli TLS/HTTPS trafiği çözülmez. Yalnızca Discord için ilk düz-metin TLS `ClientHello` kaydı RFC 8446 uyumlu olarak iki parçaya bölünür.
2. **Katı Split-Routing (`198.18.0.0/15`):** Yalnızca aktif kapı profiline (Discord) ait alan adları geçici `utun` arayüzünden geçer. Bankalar, e-Devlet, oyunlar ve diğer tüm siteler doğrudan Wi-Fi/Ethernet bağlantınızdan akar.
3. **Sıfır Telemetri ve Sıfır Kalıcı Trafik Logu:** Analitik, hata raporu veya ziyaret kaydı toplanmaz ve diske yazılmaz. WebView CSP `connect-src 'none'` zorunlu kılar (UI dosyalarında `0` dış URL).
4. **Atomik Yedekleme ve Çökme / Uyku / Yeniden Başlatma Kurtarması:** Herhangi bir ağ ayarından önce mevcut durum SHA-256 bütünlük zarfıyla atomik yedeklenir. `utun` ve `SCDynamicStoreAddTemporaryValue` çekirdek/oturum ömrüne bağlıdır; çökme veya yeniden başlatmada otomatik temizlenir.
5. **Kalıntısız Tek Tıkla Kaldırma:** Uygulama içindeki **"Uygulamayı ve Tüm İzlerini Sil"** seçeneği önce ağ ayarlarını geri yükler, ardından `openat`/`O_NOFOLLOW` yol bileşeni doğrulamasıyla sabit sistem izlerini yardımcı üzerinden, kullanıcı verilerini yetkisiz UI üzerinden temizler.
6. **%100 Açık Kaynak Bağımlılıklar:** Apple Silicon derlemesindeki **287** Rust crate'inin tamamı izinli SPDX lisanslarına sahiptir ([THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md)); `npm`/`node_modules` kullanılmaz.

---

## Kaynak Koddan Derleme (Node.js Gerekmez)

macOS 13+ Apple Silicon üzerinde yalnızca Rust ([rust-toolchain.toml](rust-toolchain.toml) ile sabitlenmiş) gerekir:

```zsh
git clone https://github.com/mduhanfindikci/green-switch.git
cd green-switch
./scripts/package-macos-arm64.sh
open dist/GreenSwitch.app
```

### Salt Okunur Teşhis ve Doğrulama Komutları

```zsh
# Salt okunur katman bazlı bağlantı teşhisi (sudo gerekmez, diske 0 bayt yazar)
cargo run -p green-switch-diag -- --trace

# Sistemde sıfır kalıntı kaldığını doğrula
cargo run -p green-switch-guard-cli -- verify-zero-residue
```

---

## Topluluk ve Destek

- Hata bildirmek veya özellik önermek için [Hata Bildirimi](.github/ISSUE_TEMPLATE/bug_report.md) veya [Özellik İsteği](.github/ISSUE_TEMPLATE/feature_request.md) şablonlarını kullanabilirsiniz.
- Genel sorular, ISS gözlemleri ve geri bildirimler için depo ayarlarından **GitHub Discussions** özelliğinin açılması önerilir (sorular hata kayıtlarından ayrı ve düzenli kalır).
- Projeyi faydalı bulduysanız [GitHub reposuna yıldız (Star)](https://github.com/mduhanfindikci/green-switch) vererek görünürlüğüne destek olabilirsiniz.

## Belgeler

- [English README](README.md)
- [Mimari ve Taşıma Karşılaştırması](docs/architecture.md)
- [Güvenlik ve Mahremiyet Denetim Raporu](docs/security-audit.md)
- [Gizlilik Politikası](docs/privacy.md)
- [Sorun Giderme, Kaldırma ve SSS](docs/troubleshooting-faq.md)
- [Derleme, İmzalama ve Dağıtım Rehberi](docs/distribution.md)
- [Güvenlik Politikası](SECURITY.md)
- [Değişiklik Günlüğü (CHANGELOG)](CHANGELOG.md)
- [Katkı Rehberi (CONTRIBUTING)](CONTRIBUTING.md)
- [Üçüncü Parti SPDX Lisansları](THIRD_PARTY_LICENSES.md)

## Lisans

[MIT Lisansı](LICENSE) altında açık kaynak olarak yayınlanmıştır.

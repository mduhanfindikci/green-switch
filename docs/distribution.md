# Bireysel Geliştirici Dağıtım ve Güvenli Derleme Rehberi (macOS Apple Silicon)

Yeşil Anahtar, bireysel bir geliştirici tarafından ücretli Apple Developer Programı (\$99/yıl) zorunluluğu olmadan da güvenle derlenip kullanılabilmesi için tasarlanmıştır.

---

## Seçenek A — Kaynak Koddan Ücretsiz ve Doğrulanabilir Derleme (Önerilen)

Herhangi bir macOS Apple Silicon (M1/M2/M3/M4) kullanıcısı, hiçbir üçüncü parti ikili dosyaya güvenmek zorunda kalmadan uygulamayı kendi bilgisayarında 2 dakikada derleyebilir (Node.js gerekmez, yalnızca Rust araç zinciri yeterlidir):

```zsh
git clone https://github.com/mduhanfindikci/green-switch.git
cd green-switch
./scripts/package-macos-arm64.sh
```

Bu komut sırasıyla:
1. Katı `cargo clippy --all-targets -- -D warnings` denetimini çalıştırır,
2. Apple Silicon (`aarch64-apple-darwin`) Release ikililerini LTO ve sembol temizliğiyle derler,
3. Bağımsız **`dist/YesilAnahtar.app`** paketini (`yesil-anahtar` + `green-switch-helper` + `LICENSE` + `THIRD_PARTY_LICENSES.md` dahil) oluşturur,
4. Yerel ad-hoc kod imzası (`codesign --force --deep --sign -`) uygular ve doğrular,
5. `dist/YesilAnahtar-0.1.0-aarch64-apple-darwin.zip` arşivini ve **`dist/SHA256SUMS.txt`** özet dosyasını üretir.

Kurulum için:

```zsh
cp -R dist/YesilAnahtar.app /Applications/
open /Applications/YesilAnahtar.app
```

---

## Seçenek B — GitHub Releases ile Ücretsiz Paylaşım ve SHA-256 Doğrulama

Ücretli Apple Developer ID sertifikası olmadan GitHub Releases üzerinden `.zip` paylaşıldığında, indirilen paket macOS Gatekeeper tarafından *"Geliştirici doğrulanamıyor"* uyarısı gösterebilir. Bu durum macOS'un standart güvenlik davranışıdır; kullanıcılara asla Gatekeeper'ı sistem genelinde kapatmaları (`spctl --master-disable`) önerilmez.

Bunun yerine dürüst ve güvenli doğrulama adımları:

1. **Önce SHA-256 doğrulaması yapın:**
   ```zsh
   shasum -a 256 -c SHA256SUMS.txt
   ```
2. Arşivi açıp `YesilAnahtar.app` paketini `/Applications` klasörüne taşıyın.
3. İlk açılışta **Sistem Ayarları → Gizlilik ve Güvenlik** altından yalnızca bu uygulama için **"Yine de Aç"** onayı verin (veya şüphe duyuyorsanız Seçenek A ile doğrudan kaynak koddan derleyin).

---

## Seçenek C — İleride Apple Developer ID + Notarization Eklendiğinde

İleride Apple Developer Programı (\$99/yıl) alındığında, mimaride **hiçbir kod değişikliği yapmadan** (System Extension / özel entitlement onayı gerekmeden) aynı paketleme betiğiyle imzalayıp notarize edebilirsiniz:

```zsh
# 1. Developer ID ile Hardened Runtime imzalı paketleme
APPLE_SIGNING_IDENTITY="Developer ID Application: Ad Soyad (TEAMID)" \
  ./scripts/package-macos-arm64.sh

# 2. Apple Notarization servisine gönderme
xcrun notarytool submit dist/YesilAnahtar-0.1.0-aarch64-apple-darwin.zip \
  --keychain-profile "yesil-anahtar-notary" \
  --wait

# 3. Notarization biletini .app paketine zımbalama (çevrimdışı Gatekeeper geçişi)
xcrun stapler staple dist/YesilAnahtar.app
spctl --assess --type execute --verbose=4 dist/YesilAnahtar.app
```

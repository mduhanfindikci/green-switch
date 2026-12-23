# Aşama 1 — Mimari Tasarım, Kapı Veri Modeli ve Taşıma Karşılaştırması

Bu belge, Yeşil Anahtar'ın kod yazılmadan önce onaylanan temel mimari kararlarını ve güvenlik sınırlarını kalıcı olarak belgeler.

## 1. Kapı (Profil) Veri Modeli

Kullanıcı arayüzü ile ağ motoru iki ayrı veri yapısıyla ayrılır:

- `UserDoorPreference`: Kullanıcının değiştirebildiği tek ayar kümesidir (`door_id`, `enabled`, `only_when_app_running`). Teknik ağ terimi içermez.
- `DoorProfile`: Derleme zamanında ikili dosyanın içine salt okunur olarak gömülen, açık kaynaklı ve denetlenebilir kapı tanımıdır. İlk profil `discord` (Yazı ve Ses) olarak tanımlanır.
- Uygulama algılama (`only_when_app_running`) macOS `NSWorkspace` uygulama açılış/kapanış bildirimleriyle çalışır; Erişilebilirlik, Ekran Kaydı veya Tam Disk Erişimi istemez.

## 2. Katman Bazlı Salt Okunur Teşhis Motoru

Teşhis aracı sisteme tek bir ayar bile yazmadan 4 katmanı izole biçimde ölçer:

1. **Katman 0 — Kontrol Grubu:** Genel internet sağlığını ölçer (internet kesintisini ISS engeli sanmayı önler).
2. **Katman 1 — DNS İzolasyonu:** Sistem DNS (`mDNSResponder`), düz UDP/53 (`1.1.1.1:53`) ve doğrudan IP üzerinden şifreli DoH (`1.1.1.1:443` / `9.9.9.9:443`) yanıtlarını karşılaştırır. DNS zehirlenmesini ve şeffaf UDP/53 müdahalesini ayırt eder.
3. **Katman 2 — TCP & TLS/SNI (DPI) İzolasyonu:** Katman 1'de DoH ile alınan **gerçek IP**'yi kullanır. Sırasıyla (2a) saf TCP `SYN/ACK`, (2b) standart TLS `ClientHello`, (2c) salt okunur yerel `TCP Segment Split` ve `RFC 8446 TLS Record Fragmentation` problarını çalıştırır. Tüm TLS problarında sunucu sertifikası macOS kök deposuyla doğrulanır (sıfır MITM).
4. **Katman 3 — UDP / Ses İzolasyonu:** Saf Rust RFC 5389 STUN Binding paketi, ses sinyalleşme TLS kontrolü ve isteğe bağlı canlı Discord ses sunucusuna 74 baytlık Discord Voice IP Discovery paketi ile UDP erişilebilirliğini ölçer.

## 3. Seçilen macOS Taşıma Mimarisi (Aşama 3–4 Hedefi)

**Hibrit B: Ephemeral `SCDynamicStore` Split-DNS + RFC 2544 (`198.18.0.0/15`) `utun` + Yetki Ayrıştırılmış Minimal Yardımcı (`green-switch-helper`)**

- **Ücretli Apple Developer Hesabı Gerektirmez:** `Network Extension` (`.systemextension`) ve özel Apple entitlement onayı gerektirmez; bireysel geliştirici yerel derleme ile ücretsiz geliştirebilir, ileride isterse standart Developer ID + Notarization ekleyebilir.
- **En Katı Split-Routing:** `utun` arayüzüne yalnızca kamusal internette kullanılmayan `198.18.0.0/15` aralığı yönlendirilir. Ephemeral Split-DNS yalnızca aktif kapı alan adlarını bu aralığa eşler. Bankalar, e-Devlet, oyunlar ve paylaşımlı CDN siteleri dahil başka hiçbir trafik `utun`'a girmez.
- **Çökme / Yeniden Başlatma Garantisi:** `utun` FD'si kapandığında çekirdek arayüzü ve rotayı anında siler; `SCDynamicStoreAddTemporaryValue` geçici DNS kaydı süreç bitiminde `configd` tarafından anında temizlenir. (Aşama 3'te macOS 26.7.4 ve Electron üzerinde doğrulanacak; gerekirse atomik yedekli `/etc/resolver` + boot-cleanup fallback hazır tutulacaktır.)
- **Kalıntısız Tek Tıkla Silme:** Sistem Ayarları → VPN veya System Extensions altında SIP korumalı kalıntı bırakmaz.

## 4. Kalıntısız Kaldırma Envanteri (Aşama 3 & 5 Hedefi)

Uygulama Mac'te yalnızca şu sabit yolları kullanabilir ve "Tamamen Kaldır" bunların tamamını eksiksiz temizler:

- Uygulama paketi (`/Applications/YesilAnahtar.app` veya kurulu yol)
- `/Library/LaunchDaemons/tr.yesilanahtar.helper.plist` ve yardımcı yürütülebilir dosya (kurulduysa)
- `~/Library/Application Support/tr.yesilanahtar/`
- `~/Library/Preferences/tr.yesilanahtar.plist`
- `~/Library/Caches/tr.yesilanahtar/`

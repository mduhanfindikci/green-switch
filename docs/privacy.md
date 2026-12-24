# Privacy Policy / Gizlilik Politikası

## English

Green Switch collects **zero** personal data, **zero** telemetry, and **zero** browsing or traffic logs.

- **No Traffic Inspection:** Green Switch never installs a Root CA certificate and never decrypts TLS/HTTPS connections. It cannot see passwords, messages, voice payloads, or banking sessions.
- **No External Backends or Analytics:** The application does not phone home, does not send crash reports, does not assign device IDs, and does not embed any third-party analytics or update trackers. The UI WebView enforces `connect-src 'none'`.
- **Direct Connection to Discord & Standard DoH Only:** When the Discord door is enabled, only Discord domain DNS lookups go over encrypted DNS-over-HTTPS (Cloudflare `1.1.1.1` / Google `8.8.8.8` direct IP) and Discord traffic connects directly to official Discord servers — never through an unknown third-party VPN or proxy relay.
- **Local Files Stored:** Only minimal non-sensitive preferences (`~/Library/Application Support/com.greenswitch.app/preferences.json`: language and door toggle state) and a temporary network baseline snapshot (`baseline.json`, deleted automatically on stop/restore/uninstall) are stored locally.
- **Zero-Residue Removal:** Clicking **Remove App and All Traces** deletes all local files, helper binaries, and temporary network settings.

---

## Türkçe

Green Switch **sıfır** kişisel veri, **sıfır** telemetri ve **sıfır** ziyaret/trafik kaydı toplar.

- **Trafik İçeriği Okunmaz:** Sisteme Kök Sertifika (Root CA) yüklenmez ve şifreli HTTPS/TLS bağlantıları asla çözülmez. Şifreler, mesajlar, ses verileri veya bankacılık oturumları mimari olarak görülemez.
- **Harici Sunucu veya Analitik Yoktur:** Uygulama dışarıya telemetri, çökme raporu, cihaz kimliği veya kullanım istatistiği göndermez. Arayüz WebView katmanı `connect-src 'none'` kuralını zorunlu kılar.
- **Yalnızca Resmi Discord ve Standart DoH:** Discord kapısı açıkken yalnızca Discord alan adlarının DNS sorgusu şifreli DoH (Cloudflare `1.1.1.1` / Google `8.8.8.8`) üzerinden çözülür ve trafik doğrudan resmi Discord sunucularına gider — üçüncü parti bilinmeyen VPN/proxy sunucuları kullanılmaz.
- **Yerel Saklanan Dosyalar:** Yalnızca hassas olmayan temel tercihler (`~/Library/Application Support/com.greenswitch.app/preferences.json`: dil ve kapı seçimi) ve geçici ağ temel yedeği (`baseline.json`, kapı kapatılınca veya kaldırılınca silinir) yerelde tutulur.
- **Kalıntısız Silme:** **"Uygulamayı ve Tüm İzlerini Sil"** seçeneği tüm yerel dosyaları, yardımcı ikiliyi ve geçici ağ ayarlarını eksiksiz temizler.

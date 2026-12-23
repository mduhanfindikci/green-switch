# Yeşil Anahtar (Green Switch)

macOS Apple Silicon (`aarch64-apple-darwin`) için Rust + Tauri v2 tabanlı, açık kaynaklı, **sıfır MITM** ve **katı split-routing** ilkesiyle tasarlanmış yerel kapı açıcı.

> **Felsefe:** İnternetin tamamını bir tünele sokan ağır bir VPN değildir. Yalnızca kullanıcının seçtiği kapıların (ilk aşamada Discord) kilidini yerel olarak açar; bankacılık, e-Devlet, oyunlar ve günlük internet trafiği dokunulmadan doğrudan kendi bağlantınızdan akar.

## Değiştirilemez Güvenlik ve Mahremiyet İlkeleri

1. **Sıfır İçerik Okuma (No MITM / No Root CA):** Sisteme asla özel bir Kök Sertifika (Root CA) yüklenmez, hiçbir HTTPS/TLS trafiği çözülüp okunmaz.
2. **Katı Split-Routing:** Yalnızca aktif seçili kapıya (MVP: Discord) ait alan adı/IP/ses trafiği işlenir. Sistemin geri kalanı etkilenmez; ping ve hız değişmez.
3. **Sıfır Veri, Sıfır Telemetri, Sıfır Gizli Log:** Hiçbir veri toplanmaz ve dışarı gönderilmez. Varsayılan olarak diske kalıcı log yazılmaz; teşhis çıktıları yalnızca bellek içinde (in-memory) tutulur.
4. **Atomik Ağ Yedekleme ve Garantili Geri Yükleme:** Çökme (`panic` / `SIGKILL`), uyku/uyanma veya yeniden başlatmada ağ ayarları otomatik olarak ilk haline döner.
5. **Kalıntısız Tek Tıkla Kaldırma:** Uygulama kaldırıldığında arka plan servisleri, tercih dosyaları ve önbellekler eksiksiz temizlenir.
6. **Açık Kaynak Şeffaflığı:** Tüm bağımlılıklar ve SPDX lisansları [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md) dosyasında belgelenir. Kapalı kaynaklı harici yürütülebilir dosya içermez.

## Yol Haritası ve Mevcut Durum

- [x] **Aşama 1:** Mimari tasarım, kapı veri modeli, macOS taşıma karşılaştırması ([docs/architecture.md](docs/architecture.md))
- [x] **Aşama 2:** Salt okunur teşhis aracı (sisteme dokunmadan DNS, TCP/TLS SNI, yerel DPI parçalama ve UDP/STUN ölçümü)
- [x] **Aşama 3:** Atomik ağ yedekleme, çökme/uyku geri yükleme ve kalıntısız tek tıkla kaldırma motoru (`green-switch-netguard` + `green-switch-guard`)
- [x] **Aşama 4:** Çekirdek yönlendirme motoru (MVP Kapısı: Discord Yazı + Ses/UDP — `green-switch-engine`)
- [x] **Aşama 5:** Sade macOS menü bar arayüzü (Tauri v2, sıfır Node.js, yetki ayrıştırılmış yardımcı — `yesil-anahtar` + `green-switch-helper`)
- [x] **Aşama 6:** Güvenlik denetimi ([docs/security-audit.md](docs/security-audit.md)), Release `YesilAnahtar.app` paketleme, SHA-256 doğrulama ve bireysel dağıtım rehberi ([docs/distribution.md](docs/distribution.md))

## Aşama 2 — Salt Okunur Teşhis Aracını Çalıştırma

Sisteme hiçbir ayar yazmadan, yönetici (`sudo`) yetkisi gerektirmeden çalıştırabilirsiniz:

```zsh
cargo run -p green-switch-diag
```

JSON çıktısı veya ayrıntılı bellek içi olay izi için:

```zsh
cargo run -p green-switch-diag -- --trace
cargo run -p green-switch-diag -- --json
```

Belirli bir canlı Discord ses sunucusu (IP:Port) için UDP IP Discovery testi:

```zsh
cargo run -p green-switch-diag -- --voice-udp 66.22.244.12:50012
```

## Aşama 5 — Menü Bar Uygulamasını Çalıştırma (Sıfır Node.js / Saf Rust + Tauri v2)

```zsh
cargo build -p green-switch-helper -p green-switch-app
./target/debug/yesil-anahtar
```

*(Arayüz standart kullanıcı yetkisiyle çalışır; yalnızca kapıyı açtığınızda macOS yönetici onayıyla minimal `green-switch-helper` başlatılır. Uygulamadan çıktığınızda yardımcı da otomatik kapanır ve ağı ilk haline döndürür.)*

## Aşama 6 — Release `YesilAnahtar.app` Paketleme ve SHA-256 Doğrulama

```zsh
./scripts/package-macos-arm64.sh
```

Ayrıntılı güvenlik denetim raporu için [docs/security-audit.md](docs/security-audit.md), ücretsiz kaynak koddan derleme ve ileride Apple Developer ID/Notarization adımları için [docs/distribution.md](docs/distribution.md) dosyasına bakın.

## Lisans

Bu proje [MIT Lisansı](LICENSE) altında açık kaynaklıdır. Üçüncü parti crate lisansları için bkz. [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).

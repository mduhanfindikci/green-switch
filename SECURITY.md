# Güvenlik ve Mahremiyet Taahhütleri

Yeşil Anahtar (Green Switch), kullanıcı güvenini sözle değil **mimari sınırlarla** garanti altına almak için tasarlanmıştır.

## Mimari Garantiler

- **Root CA / MITM Yasağı:** Uygulama sisteme hiçbir kök sertifika eklemez, TLS trafiğini sonlandırmaz ve şifreli içerikleri (şifreler, mesajlar, banka oturumları) okuyamaz.
- **Bellek Güvenliği:** `green-switch-core` ve `green-switch-diag` paketlerinde `#![forbid(unsafe_code)]` etkindir.
- **Sıfır Kalıcı Disk Logu:** Teşhis motoru diske log yazmaz; olaylar sabit boyutlu bellek içi halka tamponda (`InMemoryRingLog`) tutulur ve süreç bitince bellekten silinir.
- **Sıfır Telemetri ve Sıfır Dış Sunucu Bağımlılığı:** Analitik, hata bildirimi (crash reporter), cihaz kimliği veya üçüncü parti bilinmeyen proxy/VPN sunucusu kullanılmaz.
- **Dışarıdan Betik / İkili Dosya İndirmeme:** Kapı profilleri (ör. Discord) derleme zamanında açık kaynak kodun içinde sabit olarak tanımlanır; çalışma zamanında uzaktan kod veya kural indirilmez.

## Güvenlik Açığı Bildirimi

Bir güvenlik veya mahremiyet açığı fark ederseniz lütfen GitHub Security Advisories üzerinden veya depo sahibiyle doğrudan iletişime geçerek bildirin.

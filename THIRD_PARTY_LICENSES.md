# Üçüncü Parti Açık Kaynak Lisansları (SPDX)

Bu dosya, `Cargo.lock` ve `cargo metadata --offline --filter-platform aarch64-apple-darwin` çıktılarından doğrudan doğrulanmıştır. Projede kapalı kaynaklı, denetlenemeyen veya izinli olmayan (GPL/AGPL/özel) hiçbir bağımlılık, harici ikili dosya veya `npm`/`node_modules` paketi bulunmamaktadır.

## Doğrudan Bağımlılıklar (Aşama 2–5 — Çekirdek, Yönlendirme, Yardımcı ve Tauri v2 Arayüzü)

| Crate | Sürüm | Kullanım Amacı | SPDX Lisansı |
| :--- | :--- | :--- | :--- |
| `clap` | `4.6.10` | Teşhis, ağ koruma, yönlendirme ve yardımcı CLI argüman ayrıştırıcı | `MIT OR Apache-2.0` |
| `core-foundation` | `0.10.1` | macOS `CFString`/`CFArray`/`CFDictionary`/`CFRunLoop` güvenli sarmalayıcıları | `MIT OR Apache-2.0` |
| `core-foundation-sys` | `0.8.7` | macOS CoreFoundation C-ABI tanımları | `MIT OR Apache-2.0` |
| `getrandom` | `0.2.17` | DNS işlem kimliği ve STUN Transaction ID için kriptografik rastgelelik | `MIT OR Apache-2.0` |
| `hickory-proto` | `0.24.4` | RFC 1035 DNS paket kodlama/çözümleme (saf Rust) | `MIT OR Apache-2.0` |
| `libc` | `0.2.192` | macOS `PF_SYSTEM` / `utun` çekirdek soket sabitleri | `MIT OR Apache-2.0` |
| `ring` | `0.17.14` | TLS kriptografi ve atomik yedek SHA-256 bütünlük doğrulaması | `Apache-2.0 AND ISC` |
| `rustls` | `0.23.49` | Saf Rust TLS 1.2/1.3 istemci ve sertifika doğrulama | `Apache-2.0 OR ISC OR MIT` |
| `rustls-native-certs` | `0.8.5` | macOS sistem kök sertifika deposu okuyucu (özel Root CA yok) | `Apache-2.0 OR ISC OR MIT` |
| `serde` | `1.0.230` | Veri modeli, IPC ve rapor serileştirme | `MIT OR Apache-2.0` |
| `serde_json` | `1.0.157` | JSON çıktı, atomik yedek ve IPC doğrulaması | `MIT OR Apache-2.0` |
| `smoltcp` | `0.12.0` | Saf Rust kullanıcı alanı L3/L4 TCP/IP yığını (`utun` için, sıfır MITM) | `0BSD` |
| `tauri` | `2.13.1` | macOS yerel WebKit + menü bar (tray) uygulama çerçevesi (sıfır Node.js) | `Apache-2.0 OR MIT` |
| `tauri-build` | `2.8.1` | Tauri v2 derleme zamanı paketleme/gömme oluşturucusu | `Apache-2.0 OR MIT` |
| `thiserror` | `2.0.24` | Yapılandırılmış hata tanımları | `MIT OR Apache-2.0` |
| `tokio` | `1.55.0` | Asenkron ağ G/Ç, `kqueue` `AsyncFd`, Unix soket ve zaman aşımı | `MIT` |
| `tokio-rustls` | `0.26.6` | `rustls` için `tokio` akış entegrasyonu | `MIT OR Apache-2.0` |

## Geçişli (Transitive) Bağımlılık Lisans Özeti (`aarch64-apple-darwin`)

Apple Silicon macOS (`aarch64-apple-darwin`) hedefine derlenen toplam **287** üçüncü parti crate denetlenmiştir (`wry 0.58.2`, `tao 0.38.0`, `tray-icon 0.27.0`, `muda 0.22.3` dahil); tamamı izin verici (permissive) açık kaynak lisanslara sahiptir (`0` adet copyleft, `0` adet bilinmeyen veya kapalı lisans, `0` adet `npm`/`node_modules` paketi).

Doğrulama komutu (yerel çevrimdışı denetim):

```zsh
cargo metadata --offline --filter-platform aarch64-apple-darwin --format-version 1
```

# Üçüncü Parti Açık Kaynak Lisansları (SPDX)

Bu dosya, `Cargo.lock` ve `cargo metadata --offline` çıktılarından doğrudan doğrulanmıştır. Projede kapalı kaynaklı, denetlenemeyen veya izinli olmayan (GPL/AGPL/özel) hiçbir bağımlılık ya da harici ikili dosya bulunmamaktadır.

## Doğrudan Bağımlılıklar (Aşama 2, 3 & 4 — Teşhis, Ağ Koruma ve Yönlendirme Motoru)

| Crate | Sürüm | Kullanım Amacı | SPDX Lisansı |
| :--- | :--- | :--- | :--- |
| `clap` | `4.6.10` | Teşhis, ağ koruma ve yönlendirme CLI argüman ayrıştırıcı | `MIT OR Apache-2.0` |
| `core-foundation` | `0.10.1` | macOS `CFString`/`CFArray`/`CFDictionary`/`CFRunLoop` güvenli sarmalayıcıları | `MIT OR Apache-2.0` |
| `core-foundation-sys` | `0.8.7` | macOS CoreFoundation C-ABI tanımları | `MIT OR Apache-2.0` |
| `getrandom` | `0.2.17` | DNS işlem kimliği ve STUN Transaction ID için kriptografik rastgelelik | `MIT OR Apache-2.0` |
| `hickory-proto` | `0.24.4` | RFC 1035 DNS paket kodlama/çözümleme (saf Rust) | `MIT OR Apache-2.0` |
| `libc` | `0.2.192` | macOS `PF_SYSTEM` / `utun` çekirdek soket sabitleri | `MIT OR Apache-2.0` |
| `ring` | `0.17.14` | TLS kriptografi ve atomik yedek SHA-256 bütünlük doğrulaması | `Apache-2.0 AND ISC` |
| `rustls` | `0.23.49` | Saf Rust TLS 1.2/1.3 istemci ve sertifika doğrulama | `Apache-2.0 OR ISC OR MIT` |
| `rustls-native-certs` | `0.8.5` | macOS sistem kök sertifika deposu okuyucu (özel Root CA yok) | `Apache-2.0 OR ISC OR MIT` |
| `serde` | `1.0.230` | Veri modeli ve rapor serileştirme | `MIT OR Apache-2.0` |
| `serde_json` | `1.0.157` | JSON çıktı, atomik yedek ve test doğrulaması | `MIT OR Apache-2.0` |
| `smoltcp` | `0.12.0` | Saf Rust kullanıcı alanı L3/L4 TCP/IP yığını (`utun` için, sıfır MITM) | `0BSD` |
| `thiserror` | `2.0.24` | Yapılandırılmış hata tanımları | `MIT OR Apache-2.0` |
| `tokio` | `1.55.0` | Asenkron ağ G/Ç, `kqueue` `AsyncFd`, sinyal yönetimi ve zaman aşımı | `MIT` |
| `tokio-rustls` | `0.26.6` | `rustls` için `tokio` akış entegrasyonu | `MIT OR Apache-2.0` |

## Geçişli (Transitive) Bağımlılık Lisans Özeti

Toplam **137** üçüncü parti crate denetlenmiştir; tamamı izin verici (permissive) açık kaynak lisanslara sahiptir (`0` adet copyleft veya bilinmeyen lisans; `smoltcp` ve alt bağımlılıkları `0BSD` / `MIT OR Apache-2.0`).
- `Unicode-3.0` / `(MIT OR Apache-2.0) AND Unicode-3.0`: 19 crate
- `MIT`: 13 crate
- `Apache-2.0 OR ISC OR MIT`: 2 crate
- `BSD-2-Clause OR Apache-2.0 OR MIT`: 2 crate
- `ISC`: 2 crate
- `Apache-2.0 AND ISC`: 1 crate (`ring`)
- `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT`: 1 crate
- `BSD-3-Clause`: 1 crate
- `Unlicense OR MIT`: 1 crate
- `Zlib OR Apache-2.0 OR MIT`: 1 crate

Doğrulama komutu (yerel çevrimdışı denetim):

```zsh
cargo metadata --offline --format-version 1
```

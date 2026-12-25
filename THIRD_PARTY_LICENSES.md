# Third-Party Open-Source Licenses (SPDX)

This inventory is verified directly against `Cargo.lock` and `cargo metadata --offline --filter-platform aarch64-apple-darwin`. Green Switch includes **zero** proprietary, copyleft (GPL/LGPL/AGPL), or unauditable third-party binaries and **zero** `npm`/`node_modules` packages.

## Direct Dependencies (Apple Silicon macOS)

| Crate | Version | Purpose | SPDX License |
| :--- | :--- | :--- | :--- |
| `clap` | `4.6.10` | CLI argument parsing for diagnostics, netguard, engine, and helper | `MIT OR Apache-2.0` |
| `core-foundation` | `0.10.1` | Safe macOS CoreFoundation wrappers (`CFString`, `CFArray`, `CFDictionary`, `CFRunLoop`) | `MIT OR Apache-2.0` |
| `core-foundation-sys` | `0.8.7` | macOS CoreFoundation C-ABI declarations | `MIT OR Apache-2.0` |
| `getrandom` | `0.2.17` | Cryptographic randomness for DNS query IDs and STUN Transaction IDs | `MIT OR Apache-2.0` |
| `hickory-proto` | `0.26.4` | Pure-Rust RFC 1035 DNS wire encoding and decoding | `MIT OR Apache-2.0` |
| `libc` | `0.2.192` | Darwin `PF_SYSTEM` / `utun` kernel socket constants | `MIT OR Apache-2.0` |
| `ring` | `0.17.14` | TLS cryptography and atomic backup SHA-256 integrity hashing | `Apache-2.0 AND ISC` |
| `rustls` | `0.23.49` | Pure-Rust TLS 1.2/1.3 client and certificate verification | `Apache-2.0 OR ISC OR MIT` |
| `rustls-native-certs` | `0.8.5` | Read-only macOS system root certificate store loader (no custom Root CA) | `Apache-2.0 OR ISC OR MIT` |
| `serde` | `1.0.230` | Data model, IPC, and report serialization | `MIT OR Apache-2.0` |
| `serde_json` | `1.0.157` | JSON encoding for reports, IPC, and atomic snapshots | `MIT OR Apache-2.0` |
| `smoltcp` | `0.12.0` | Pure-Rust userspace L3/L4 TCP/IP stack for `utun` (zero MITM) | `0BSD` |
| `tauri` | `2.13.1` | Native macOS WebKit + menubar tray framework (zero Node.js) | `Apache-2.0 OR MIT` |
| `tauri-build` | `2.8.1` | Tauri v2 compile-time asset embedding | `Apache-2.0 OR MIT` |
| `thiserror` | `2.0.24` | Structured typed error definitions | `MIT OR Apache-2.0` |
| `tokio` | `1.55.0` | Async networking, `kqueue` `AsyncFd`, Unix domain sockets, and timers | `MIT` |
| `tokio-rustls` | `0.26.6` | Async `tokio` stream adapter for `rustls` | `MIT OR Apache-2.0` |

## Transitive Dependency Summary (`aarch64-apple-darwin`)

All **274** third-party crates compiled for Apple Silicon macOS (including `wry 0.58.2`, `tao 0.38.0`, `tray-icon 0.27.0`, `muda 0.22.3`) use permissive open-source licenses (`0` copyleft, `0` proprietary, `0` unknown licenses, `0` npm packages).

Verify locally at any time:

```zsh
cargo metadata --offline --filter-platform aarch64-apple-darwin --format-version 1
```

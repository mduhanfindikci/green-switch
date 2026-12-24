#![allow(unsafe_code)]

//! Denetimli macOS `utun` asenkron (`kqueue` / `AsyncFd`) paket okuyucu ve yazıcı.
//!
//! macOS `utun` her paketin başına 4 baytlık büyük uçlu adres ailesi başlığı ekler:
//! IPv4 için `[0x00, 0x00, 0x00, 0x02]` (`AF_INET = 2`).

use crate::error::EngineError;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use tokio::io::unix::AsyncFd;

const UTUN_IPV4_HEADER: [u8; 4] = [0x00, 0x00, 0x00, 0x02];
const MAX_PACKET_SIZE: usize = 2048;

/// `kqueue` tabanlı, boşta %0 CPU tüketen asenkron `utun` G/Ç tutamacı.
#[derive(Debug)]
pub struct AsyncUtunIo {
    inner: AsyncFd<OwnedFd>,
}

impl AsyncUtunIo {
    /// Mevcut `utun` dosya tanımlayıcısını `dup()` ile çoğaltır, `FD_CLOEXEC` ve `O_NONBLOCK`
    /// bayraklarını ayarlayıp `tokio::io::unix::AsyncFd` içine sarar.
    pub fn from_duplicated_fd(source_fd: RawFd) -> Result<Self, EngineError> {
        // SAFETY: `source_fd` aktif `EphemeralNetworkLease` tarafından tutulan geçerli bir `utun` FD'sidir.
        let dup_fd = unsafe { libc::dup(source_fd) };
        if dup_fd < 0 {
            return Err(EngineError::UtunIo(format!(
                "utun FD çoğaltılamadı: {}",
                io::Error::last_os_error()
            )));
        }

        // SAFETY: `dup_fd >= 0` yeni oluşturulmuş geçerli bir dosya tanımlayıcısıdır.
        let owned = unsafe { OwnedFd::from_raw_fd(dup_fd) };

        // SAFETY: Geçerli FD üzerinde `FD_CLOEXEC` ve `O_NONBLOCK` bayrakları ayarlanır.
        unsafe {
            let _ = libc::fcntl(owned.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
            let flags = libc::fcntl(owned.as_raw_fd(), libc::F_GETFL);
            if flags < 0 {
                return Err(EngineError::UtunIo(format!(
                    "F_GETFL başarısız: {}",
                    io::Error::last_os_error()
                )));
            }
            if libc::fcntl(owned.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
                return Err(EngineError::UtunIo(format!(
                    "O_NONBLOCK ayarlanamadı: {}",
                    io::Error::last_os_error()
                )));
            }
        }

        // SAFETY: `owned` bu `AsyncFd` tarafından münhasıran sahiplenilen geçerli, `O_NONBLOCK`
        // ayarlı bir `OwnedFd`'dir; `AsyncFd` düşene kadar dışarıdan kapatılmaz.
        let inner = unsafe { AsyncFd::register(owned) }
            .map_err(|err| EngineError::UtunIo(format!("AsyncFd kaydı başarısız: {err}")))?;
        Ok(Self { inner })
    }

    /// `utun` üzerinden bir ham IPv4 paketi okur (4 baytlık macOS `AF_INET` başlığını soyarak).
    /// IPv6 veya geçersiz paketler `Ok(None)` olarak sessizce atlanır.
    pub async fn read_ipv4_packet(&self) -> io::Result<Option<Vec<u8>>> {
        let mut raw = [0_u8; MAX_PACKET_SIZE];
        loop {
            let mut guard = self.inner.readable().await?;
            match guard.try_io(|inner| read_fd_once(inner.get_ref().as_raw_fd(), &mut raw)) {
                Ok(Ok(n)) => {
                    if n <= 4 {
                        return Ok(None);
                    }
                    if raw[0..4] != UTUN_IPV4_HEADER {
                        return Ok(None);
                    }
                    return Ok(Some(raw[4..n].to_vec()));
                }
                Ok(Err(err)) => return Err(err),
                Err(_would_block) => continue,
            }
        }
    }

    /// `utun` üzerinden bekleyen en fazla `max_packets` IPv4 paketini tek uyanışta toplu okur
    /// (yüksek bant genişliğinde kqueue/syscall ve `smoltcp` poll yükünü belirgin azaltır).
    pub async fn read_ipv4_batch(
        &self,
        out: &mut Vec<Vec<u8>>,
        max_packets: usize,
    ) -> io::Result<()> {
        let limit = max_packets.max(1);
        let mut raw = [0_u8; MAX_PACKET_SIZE];

        // İlk paketi bekle (boşta kqueue ile %0 CPU)
        loop {
            let mut guard = self.inner.readable().await?;
            match guard.try_io(|inner| read_fd_once(inner.get_ref().as_raw_fd(), &mut raw)) {
                Ok(Ok(n)) => {
                    if n > 4 && raw[0..4] == UTUN_IPV4_HEADER {
                        out.push(raw[4..n].to_vec());
                    }
                    // Çekirdek kuyruğunda hâlâ hazır olan paketleri beklemeden (non-blocking) topla
                    while out.len() < limit {
                        match read_fd_once(self.inner.get_ref().as_raw_fd(), &mut raw) {
                            Ok(m) if m > 4 && raw[0..4] == UTUN_IPV4_HEADER => {
                                out.push(raw[4..m].to_vec());
                            }
                            Ok(_) => continue,
                            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                                guard.clear_ready();
                                break;
                            }
                            Err(_) => break,
                        }
                    }
                    return Ok(());
                }
                Ok(Err(err)) => return Err(err),
                Err(_would_block) => continue,
            }
        }
    }

    /// Ham bir IPv4 paketini 4 baytlık macOS `AF_INET` başlığı ekleyerek `utun` arayüzüne yazar.
    /// Stack tamponu kullanır: paket başına heap tahsisi (0 `malloc`) ve ek `unsafe` yoktur (B6).
    pub async fn write_ipv4_packet(&self, ipv4_packet: &[u8]) -> io::Result<()> {
        if ipv4_packet.is_empty() || ipv4_packet.len() + 4 > MAX_PACKET_SIZE {
            return Ok(());
        }
        let total = 4 + ipv4_packet.len();
        let mut framed = [0_u8; MAX_PACKET_SIZE];
        framed[0..4].copy_from_slice(&UTUN_IPV4_HEADER);
        framed[4..total].copy_from_slice(ipv4_packet);
        let slice = &framed[..total];

        loop {
            let mut guard = self.inner.writable().await?;
            match guard.try_io(|inner| write_fd_once(inner.get_ref().as_raw_fd(), slice)) {
                Ok(Ok(_)) => return Ok(()),
                Ok(Err(err)) => return Err(err),
                Err(_would_block) => continue,
            }
        }
    }
}

fn read_fd_once(fd: RawFd, buf: &mut [u8]) -> io::Result<usize> {
    // SAFETY: `fd` geçerli non-blocking `utun` FD'si, `buf` geçerli yazılabilir dilimdir.
    let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len()) };
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(usize::try_from(n).unwrap_or(0))
    }
}

fn write_fd_once(fd: RawFd, buf: &[u8]) -> io::Result<usize> {
    // SAFETY: `fd` geçerli non-blocking `utun` FD'si, `buf` geçerli okunabilir dilimdir.
    let n = unsafe { libc::write(fd, buf.as_ptr().cast::<libc::c_void>(), buf.len()) };
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(usize::try_from(n).unwrap_or(0))
    }
}

#![allow(unsafe_code)]

//! Denetimli macOS `utun` çekirdek arayüz sarmalayıcısı.
//!
//! `utun` arayüzünün yaşam döngüsü çekirdek dosya tanımlayıcısına (`OwnedFd`) bağlıdır:
//! süreç normal kapandığında (`Drop`), `panic` ettiğinde veya `SIGKILL` (`kill -9`)
//! aldığında macOS çekirdeği arayüzü ve ona bağlı `198.18.0.0/15` rotasını otomatik olarak siler.

use crate::error::NetGuardError;
use crate::{UTUN_DNS_IPV4, UTUN_LOCAL_IPV4, UTUN_SPLIT_CIDR};
use std::ffi::CStr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::process::Command;

const UTUN_CONTROL_NAME: &[u8] = b"com.apple.net.utun_control\0";
const UTUN_OPT_IFNAME: libc::c_int = 2;
const MAX_KCTL_NAME: usize = 96;
/// `_IOWR('N', 3, struct ctl_info)` — macOS SDK `sys/kern_control.h` doğrulamalı sabit.
const CTLIOCGINFO: libc::c_ulong = 0xC064_4E03;
const UTUN_MTU: u16 = 1500;

#[repr(C)]
struct CtlInfo {
    ctl_id: u32,
    ctl_name: [u8; MAX_KCTL_NAME],
}

#[repr(C)]
struct SockaddrCtl {
    sc_len: u8,
    sc_family: u8,
    ss_sysaddr: u16,
    sc_id: u32,
    sc_unit: u32,
    sc_reserved: [u32; 5],
}

/// Çekirdek ömrüne bağlı, katı split-routing (`198.18.0.0/15`) için açılmış `utun` arayüzü.
#[derive(Debug)]
pub struct EphemeralUtun {
    fd: OwnedFd,
    interface_name: String,
    local_ipv4: String,
    dns_ipv4: String,
    split_cidr: String,
}

impl EphemeralUtun {
    /// Yeni bir `utunN` arayüzü açar, `198.18.0.1 <-> 198.18.0.2` nokta-nokta adreslerini atar ve
    /// yalnızca `198.18.0.0/15` (RFC 2544) rotasını bu arayüze bağlar.
    pub fn open_and_configure() -> Result<Self, NetGuardError> {
        let (fd, interface_name) = open_kernel_utun()?;
        let utun = Self {
            fd,
            interface_name,
            local_ipv4: UTUN_LOCAL_IPV4.to_string(),
            dns_ipv4: UTUN_DNS_IPV4.to_string(),
            split_cidr: UTUN_SPLIT_CIDR.to_string(),
        };

        utun.configure_address_and_route()?;
        Ok(utun)
    }

    pub fn interface_name(&self) -> &str {
        &self.interface_name
    }

    pub fn local_ipv4(&self) -> &str {
        &self.local_ipv4
    }

    pub fn dns_ipv4(&self) -> &str {
        &self.dns_ipv4
    }

    pub fn split_cidr(&self) -> &str {
        &self.split_cidr
    }

    pub fn raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// Arayüz IP'lerini (`198.18.0.1 -> 198.18.0.2`) ve tekil `198.18.0.0/15` rotasını yapılandırır.
    pub fn configure_address_and_route(&self) -> Result<(), NetGuardError> {
        run_checked_cmd(
            "/sbin/ifconfig",
            &[
                &self.interface_name,
                "inet",
                &self.local_ipv4,
                &self.dns_ipv4,
                "netmask",
                "255.254.0.0",
                "mtu",
                &UTUN_MTU.to_string(),
                "up",
            ],
        )?;

        // Önce olası eski/kısmi rota varsa sil (hata vermesi sorun değil)
        let _ = Command::new("/sbin/route")
            .args(["-n", "delete", "-net", &self.split_cidr])
            .output();

        run_checked_cmd(
            "/sbin/route",
            &[
                "-n",
                "add",
                "-net",
                &self.split_cidr,
                "-interface",
                &self.interface_name,
            ],
        )?;

        Ok(())
    }

    /// Uyku/uyanma veya arayüz değişiminden sonra `198.18.0.0/15` rotasının hâlâ bu `utun`'a
    /// baktığını doğrular; kopmuşsa yeniden kurar.
    pub fn verify_or_reassert_route(&self) -> Result<bool, NetGuardError> {
        let current_if = query_route_interface(&self.dns_ipv4)?;
        if current_if.as_deref() == Some(self.interface_name.as_str()) {
            return Ok(false);
        }
        self.configure_address_and_route()?;
        Ok(true)
    }
}

impl Drop for EphemeralUtun {
    fn drop(&mut self) {
        // Açık rota temizliği (ek güvence); hemen ardından `OwnedFd` kapandığında çekirdek
        // zaten `utunN` arayüzünü ve tüm bağlı rotaları kesin olarak siler.
        let _ = Command::new("/sbin/route")
            .args(["-n", "delete", "-net", &self.split_cidr])
            .output();
    }
}

fn open_kernel_utun() -> Result<(OwnedFd, String), NetGuardError> {
    // SAFETY: Standart Darwin `socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL)` çağrısı.
    let raw_fd = unsafe { libc::socket(libc::PF_SYSTEM, libc::SOCK_DGRAM, libc::SYSPROTO_CONTROL) };
    if raw_fd < 0 {
        let err = std::io::Error::last_os_error();
        return Err(map_utun_os_error("socket(PF_SYSTEM)", err));
    }

    // SAFETY: `raw_fd >= 0` geçerli ve yeni oluşturulmuş bir dosya tanımlayıcısıdır;
    // tüm erken çıkış yollarında `OwnedFd` tarafından otomatik kapatılır.
    let owned_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    // FD_CLOEXEC ayarla ki alt süreçlere (ifconfig/route) utun FD'si sızmasın!
    // SAFETY: Geçerli FD üzerinde `fcntl(F_SETFD, FD_CLOEXEC)` çağrısı.
    let cloexec_res = unsafe { libc::fcntl(owned_fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) };
    if cloexec_res < 0 {
        let err = std::io::Error::last_os_error();
        return Err(NetGuardError::UtunError(format!(
            "FD_CLOEXEC ayarlanamadı: {err}"
        )));
    }

    let mut ctl_info = CtlInfo {
        ctl_id: 0,
        ctl_name: [0_u8; MAX_KCTL_NAME],
    };
    ctl_info.ctl_name[..UTUN_CONTROL_NAME.len()].copy_from_slice(UTUN_CONTROL_NAME);

    // SAFETY: `ctl_info` C-ABI uyumlu ve NUL-sonlandırmalıdır; `CTLIOCGINFO` tam `sizeof(CtlInfo)` okur/yazar.
    let ioctl_res = unsafe {
        libc::ioctl(
            owned_fd.as_raw_fd(),
            CTLIOCGINFO,
            &mut ctl_info as *mut CtlInfo,
        )
    };
    if ioctl_res < 0 {
        let err = std::io::Error::last_os_error();
        return Err(map_utun_os_error("ioctl(CTLIOCGINFO)", err));
    }

    let addr = SockaddrCtl {
        sc_len: u8::try_from(std::mem::size_of::<SockaddrCtl>()).unwrap_or(32),
        sc_family: u8::try_from(libc::AF_SYSTEM).unwrap_or(32),
        ss_sysaddr: u16::try_from(libc::AF_SYS_CONTROL).unwrap_or(2),
        sc_id: ctl_info.ctl_id,
        // `sc_unit = 0`: çekirdek bir sonraki boş `utunN` numarasını otomatik atar.
        sc_unit: 0,
        sc_reserved: [0_u32; 5],
    };

    // SAFETY: `addr` geçerli `sockaddr_ctl` yapısını temsil eder; uzunluk tam `sizeof(SockaddrCtl)`.
    let connect_res = unsafe {
        libc::connect(
            owned_fd.as_raw_fd(),
            (&addr as *const SockaddrCtl).cast::<libc::sockaddr>(),
            u32::try_from(std::mem::size_of::<SockaddrCtl>()).unwrap_or(32),
        )
    };
    if connect_res < 0 {
        let err = std::io::Error::last_os_error();
        return Err(map_utun_os_error("connect(utun_control)", err));
    }

    let mut name_buf = [0_u8; 64];
    let mut name_len = u32::try_from(name_buf.len()).unwrap_or(64);
    // SAFETY: `name_buf` geçerli yazılabilir tampon, `name_len` boyutunu gösterir.
    let opt_res = unsafe {
        libc::getsockopt(
            owned_fd.as_raw_fd(),
            libc::SYSPROTO_CONTROL,
            UTUN_OPT_IFNAME,
            name_buf.as_mut_ptr().cast::<libc::c_void>(),
            &mut name_len as *mut u32,
        )
    };
    if opt_res < 0 {
        let err = std::io::Error::last_os_error();
        return Err(NetGuardError::UtunError(format!(
            "utun arayüz adı alınamadı: {err}"
        )));
    }

    let if_name = CStr::from_bytes_until_nul(&name_buf)
        .map_err(|_| {
            NetGuardError::UtunError("utun arayüz adı NUL-sonlandırmalı değil".to_string())
        })?
        .to_str()
        .map_err(|_| NetGuardError::UtunError("utun arayüz adı geçerli UTF-8 değil".to_string()))?
        .to_string();

    Ok((owned_fd, if_name))
}

fn map_utun_os_error(op: &str, err: std::io::Error) -> NetGuardError {
    if err.kind() == std::io::ErrorKind::PermissionDenied || err.raw_os_error() == Some(libc::EPERM)
    {
        NetGuardError::PrivilegeRequired(format!("{op}: {err}"))
    } else {
        NetGuardError::UtunError(format!("{op}: {err}"))
    }
}

fn run_checked_cmd(program: &str, args: &[&str]) -> Result<String, NetGuardError> {
    let output = Command::new(program).args(args).output()?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        if stderr
            .to_ascii_lowercase()
            .contains("operation not permitted")
            || stderr.to_ascii_lowercase().contains("must be root")
        {
            Err(NetGuardError::PrivilegeRequired(format!(
                "{program} {}: {stderr}",
                args.join(" ")
            )))
        } else {
            Err(NetGuardError::SystemCommandFailed {
                command: format!("{program} {}", args.join(" ")),
                detail: stderr,
            })
        }
    }
}

/// Sistemde o an mevcut olan tüm `utun*` arayüz adlarını sıralı listeler (salt okunur).
pub fn list_utun_interfaces() -> Vec<String> {
    let Ok(output) = Command::new("/sbin/ifconfig").arg("-l").output() else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&output.stdout);
    let mut utuns: Vec<String> = text
        .split_whitespace()
        .filter(|name| name.starts_with("utun"))
        .map(ToString::to_string)
        .collect();
    utuns.sort();
    utuns
}

/// Belirli bir IP adresinin hangi macOS arayüzünden yönlendirildiğini okur (`route -n get`).
pub fn query_route_interface(dest_ip: &str) -> Result<Option<String>, NetGuardError> {
    let output = Command::new("/sbin/route")
        .args(["-n", "get", dest_ip])
        .output()?;
    if !output.status.success() {
        return Ok(None);
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("interface:") {
            return Ok(Some(rest.trim().to_string()));
        }
    }
    Ok(None)
}

/// `198.18.0.0/15` için kalmış bir statik rota varsa siler (kurtarma/kaldırma yardımcısı).
pub fn delete_split_route_if_present() -> bool {
    Command::new("/sbin/route")
        .args(["-n", "delete", "-net", UTUN_SPLIT_CIDR])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

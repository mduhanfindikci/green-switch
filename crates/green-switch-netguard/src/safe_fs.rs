#![allow(unsafe_code)]

//! Race-resistant, symlink-safe filesystem deletion built on POSIX `*at` syscalls
//! (`openat`, `fstatat`, `unlinkat`, `fdopendir`, `readdir`) with `O_NOFOLLOW` (A4).
//!
//! Every intermediate directory component from the verified anchor root down to the target
//! leaf is traversed exclusively via `openat(dirfd, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`.
//! Directory trees are removed bottom-up using directory file descriptors rather than paths,
//! eliminating path-based symlink swaps and preventing traversal outside the intended root.

use std::ffi::{CStr, CString, OsStr};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

/// Recursion cap to defend against pathological deeply nested directory trees.
const MAX_DELETE_DEPTH: usize = 64;

/// Maximum managed `/etc/resolver/*` file size read into memory (64 KiB).
const MAX_RESOLVER_FILE_BYTES: u64 = 65_536;

/// On macOS, Apple ships `/var -> private/var`, `/etc -> private/etc`, and `/tmp -> private/tmp`
/// as immutable root-level symlinks. When anchoring at `/`, translate only those fixed OS roots
/// to their real `/private/*` anchor before enforcing strict `O_NOFOLLOW` on every subsequent
/// component.
fn normalize_anchor_and_target(
    anchor: &Path,
    target: &Path,
) -> io::Result<(PathBuf, Vec<CString>)> {
    let (effective_anchor, effective_target) = if anchor == Path::new("/") {
        if let Ok(rest) = target.strip_prefix("/var") {
            (
                PathBuf::from("/private/var"),
                PathBuf::from("/private/var").join(rest),
            )
        } else if let Ok(rest) = target.strip_prefix("/etc") {
            (
                PathBuf::from("/private/etc"),
                PathBuf::from("/private/etc").join(rest),
            )
        } else if let Ok(rest) = target.strip_prefix("/tmp") {
            (
                PathBuf::from("/private/tmp"),
                PathBuf::from("/private/tmp").join(rest),
            )
        } else {
            (anchor.to_path_buf(), target.to_path_buf())
        }
    } else {
        (anchor.to_path_buf(), target.to_path_buf())
    };

    let rel = effective_target
        .strip_prefix(&effective_anchor)
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "target '{}' is outside anchor '{}'",
                    effective_target.display(),
                    effective_anchor.display()
                ),
            )
        })?;

    let mut comps = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(os) => {
                comps.push(os_to_cstring(os)?);
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "unsafe non-normal path component in '{}'",
                        effective_target.display()
                    ),
                ));
            }
        }
    }

    if comps.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "refusing to delete anchor directory itself",
        ));
    }

    Ok((effective_anchor, comps))
}

fn os_to_cstring(os: &OsStr) -> io::Result<CString> {
    CString::new(os.as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "path component contains interior NUL byte",
        )
    })
}

fn open_anchor_dir(anchor: &Path) -> io::Result<Option<OwnedFd>> {
    let c_anchor = os_to_cstring(anchor.as_os_str())?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: `c_anchor` is a valid NUL-terminated C string; `open` with O_RDONLY does not
    // require a mode argument. The returned fd is immediately checked and wrapped in `OwnedFd`.
    let fd = unsafe { libc::open(c_anchor.as_ptr(), flags) };
    if fd < 0 {
        let err = io::Error::last_os_error();
        return match err.raw_os_error() {
            Some(libc::ENOENT) => Ok(None),
            Some(libc::ELOOP) | Some(libc::ENOTDIR) => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "anchor directory '{}' is a symlink or not a directory",
                    anchor.display()
                ),
            )),
            _ => Err(err),
        };
    }
    // SAFETY: `fd >= 0` is a freshly opened owned file descriptor.
    Ok(Some(unsafe { OwnedFd::from_raw_fd(fd) }))
}

fn openat_dir_nofollow(parent_fd: &OwnedFd, name: &CStr) -> io::Result<Option<OwnedFd>> {
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    // SAFETY: `parent_fd` is a valid open directory fd and `name` is a valid NUL-terminated CStr.
    let fd = unsafe { libc::openat(parent_fd.as_raw_fd(), name.as_ptr(), flags) };
    if fd < 0 {
        let err = io::Error::last_os_error();
        return match err.raw_os_error() {
            Some(libc::ENOENT) => Ok(None),
            Some(libc::ELOOP) | Some(libc::ENOTDIR) => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "path component '{}' is a symlink or not a directory",
                    name.to_string_lossy()
                ),
            )),
            _ => Err(err),
        };
    }
    // SAFETY: `fd >= 0` is a freshly opened owned file descriptor.
    Ok(Some(unsafe { OwnedFd::from_raw_fd(fd) }))
}

fn fstatat_nofollow(parent_fd: &OwnedFd, name: &CStr) -> io::Result<Option<libc::stat>> {
    let mut st = std::mem::MaybeUninit::<libc::stat>::zeroed();
    // SAFETY: `parent_fd` is a valid open directory fd, `name` is NUL-terminated, and
    // `st.as_mut_ptr()` points to valid writable storage for `libc::stat`.
    let rc = unsafe {
        libc::fstatat(
            parent_fd.as_raw_fd(),
            name.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc < 0 {
        let err = io::Error::last_os_error();
        return if err.raw_os_error() == Some(libc::ENOENT) {
            Ok(None)
        } else {
            Err(err)
        };
    }
    // SAFETY: `fstatat` returned 0, so `st` is fully initialized by the kernel.
    Ok(Some(unsafe { st.assume_init() }))
}

fn unlinkat_checked(parent_fd: &OwnedFd, name: &CStr, flags: libc::c_int) -> io::Result<bool> {
    // SAFETY: `parent_fd` is a valid open directory fd and `name` is a valid NUL-terminated CStr.
    let rc = unsafe { libc::unlinkat(parent_fd.as_raw_fd(), name.as_ptr(), flags) };
    if rc < 0 {
        let err = io::Error::last_os_error();
        return if err.raw_os_error() == Some(libc::ENOENT) {
            Ok(false)
        } else {
            Err(err)
        };
    }
    Ok(true)
}

/// Mevcut sürecin etkin Unix kullanıcı kimliğini (`geteuid`) alt süreç başlatmadan döner (P5).
pub fn current_effective_uid() -> u32 {
    // SAFETY: POSIX `geteuid()` hiçbir önkoşula sahip değildir ve asla başarısız olmaz.
    unsafe { libc::geteuid() }
}

/// Verilen pozitif PID'e sahip sürecin hâlâ hayatta olup olmadığını alt süreç (`/bin/kill`)
/// başlatmadan doğrudan `kill(pid, 0)` sistem çağrısıyla kontrol eder (P5).
///
/// Güvenlik kuralı: `pid == 0` veya `pid > i32::MAX` değerleri kesinlikle reddedilir
/// (süreç grubuna veya `-1`'e yanlışlıkla sinyal gönderilmesi imkânsızdır).
pub fn is_process_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    let Ok(raw_pid) = libc::pid_t::try_from(pid) else {
        return false;
    };
    // SAFETY: `raw_pid > 0` doğrulanmıştır ve sinyal `0` hiçbir sinyal teslim etmeden yalnızca
    // sürecin varlığını denetler.
    let rc = unsafe { libc::kill(raw_pid, 0) };
    if rc == 0 {
        true
    } else {
        io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
}

/// Walks every component from `anchor` to `target` using `openat(..., O_NOFOLLOW | O_DIRECTORY)`
/// and safely removes the leaf entry (or bottom-up directory tree) without following any symlink.
///
/// - Intermediate directory symlinks return `Err(ErrorKind::InvalidInput)` and never touch the target.
/// - Leaf symlinks unlink ONLY the symlink itself (never its target).
/// - Unexpected file types (FIFO, character/block devices, and Unix sockets when `allow_socket == false`)
///   return `Err(ErrorKind::InvalidInput)` instead of silently proceeding.
/// - Concurrent `ENOENT` races (files disappearing mid-traversal) are handled cleanly.
pub fn remove_path_anchored(anchor: &Path, target: &Path, allow_socket: bool) -> io::Result<bool> {
    let (effective_anchor, comps) = normalize_anchor_and_target(anchor, target)?;
    let Some(mut cur_fd) = open_anchor_dir(&effective_anchor)? else {
        return Ok(false);
    };

    // Walk all intermediate directories with strict `O_NOFOLLOW | O_DIRECTORY`.
    for comp in &comps[..comps.len() - 1] {
        match openat_dir_nofollow(&cur_fd, comp)? {
            Some(next_fd) => cur_fd = next_fd,
            None => return Ok(false),
        }
    }

    let Some(leaf) = comps.last() else {
        return Ok(false);
    };
    let Some(st) = fstatat_nofollow(&cur_fd, leaf)? else {
        return Ok(false);
    };

    let ftype = st.st_mode & libc::S_IFMT;
    match ftype {
        libc::S_IFLNK | libc::S_IFREG => unlinkat_checked(&cur_fd, leaf, 0),
        libc::S_IFSOCK if allow_socket => unlinkat_checked(&cur_fd, leaf, 0),
        libc::S_IFDIR => remove_dir_tree_fd(&cur_fd, leaf, 0),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing to delete unexpected file type (mode {:#o}) at '{}'",
                st.st_mode,
                target.display()
            ),
        )),
    }
}

fn remove_dir_tree_fd(parent_fd: &OwnedFd, dir_name: &CStr, depth: usize) -> io::Result<bool> {
    if depth > MAX_DELETE_DEPTH {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "directory nesting exceeded safe deletion depth limit",
        ));
    }

    let Some(dir_fd) = openat_dir_nofollow(parent_fd, dir_name)? else {
        return Ok(false);
    };

    // Collect entry names using `fdopendir` on a duplicated fd so `dir_fd` remains valid
    // for `fstatat` / `unlinkat` / recursion while iterating.
    // SAFETY: `dir_fd` is a valid open directory fd; `F_DUPFD_CLOEXEC` creates an independent fd.
    let dup_fd = unsafe { libc::fcntl(dir_fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return Err(io::Error::last_os_error());
    }

    // SAFETY: `dup_fd` is a valid owned fd; on success `fdopendir` takes ownership of `dup_fd`.
    let dir_ptr = unsafe { libc::fdopendir(dup_fd) };
    if dir_ptr.is_null() {
        let err = io::Error::last_os_error();
        // SAFETY: `fdopendir` failed, so we still own `dup_fd` and must close it.
        unsafe {
            libc::close(dup_fd);
        }
        return Err(err);
    }

    // RAII guard ensures `closedir` always runs even on early error return.
    struct DirGuard(*mut libc::DIR);
    impl Drop for DirGuard {
        fn drop(&mut self) {
            // SAFETY: `self.0` is a valid non-null `DIR*` returned by `fdopendir` and closed once.
            unsafe {
                libc::closedir(self.0);
            }
        }
    }
    let guard = DirGuard(dir_ptr);

    let mut entries = Vec::new();
    loop {
        // SAFETY: `guard.0` is a valid open `DIR*`. `readdir` returns a pointer to the next
        // directory entry or NULL on end-of-stream / error.
        let ent = unsafe { libc::readdir(guard.0) };
        if ent.is_null() {
            break;
        }
        // SAFETY: `ent` is non-null and `d_name` is a NUL-terminated C string within the dirent.
        let name_cstr = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) };
        let bytes = name_cstr.to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        entries.push(name_cstr.to_owned());
    }
    drop(guard);

    for entry_name in entries {
        let Some(st) = fstatat_nofollow(&dir_fd, &entry_name)? else {
            // Concurrent race: file disappeared before we could stat it.
            continue;
        };
        let ftype = st.st_mode & libc::S_IFMT;
        match ftype {
            libc::S_IFDIR => {
                let _ = remove_dir_tree_fd(&dir_fd, &entry_name, depth + 1)?;
            }
            libc::S_IFREG | libc::S_IFLNK => {
                let _ = unlinkat_checked(&dir_fd, &entry_name, 0)?;
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "refusing to delete unexpected file type (mode {:#o}) inside directory: '{}'",
                        st.st_mode,
                        entry_name.to_string_lossy()
                    ),
                ));
            }
        }
    }

    drop(dir_fd);
    unlinkat_checked(parent_fd, dir_name, libc::AT_REMOVEDIR)
}

/// Safely removes only regular files inside `resolver_dir` that contain one of `markers`,
/// walking from `anchor` via `openat(..., O_NOFOLLOW | O_DIRECTORY)` and opening each candidate
/// with `O_NOFOLLOW | O_NONBLOCK` so symlinks and FIFOs are never followed or blocked on.
pub fn remove_managed_files_in_dir_anchored(
    anchor: &Path,
    resolver_dir: &Path,
    markers: &[&str],
) -> io::Result<Vec<String>> {
    use std::io::Read as _;

    let (effective_anchor, comps) = normalize_anchor_and_target(anchor, resolver_dir)?;
    let Some(mut cur_fd) = open_anchor_dir(&effective_anchor)? else {
        return Ok(Vec::new());
    };
    for comp in &comps {
        match openat_dir_nofollow(&cur_fd, comp)? {
            Some(next_fd) => cur_fd = next_fd,
            None => return Ok(Vec::new()),
        }
    }

    // SAFETY: `cur_fd` is a valid open directory fd.
    let dup_fd = unsafe { libc::fcntl(cur_fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `dup_fd` is a valid owned fd.
    let dir_ptr = unsafe { libc::fdopendir(dup_fd) };
    if dir_ptr.is_null() {
        let err = io::Error::last_os_error();
        // SAFETY: `fdopendir` failed, so we close `dup_fd`.
        unsafe {
            libc::close(dup_fd);
        }
        return Err(err);
    }

    struct DirGuard(*mut libc::DIR);
    impl Drop for DirGuard {
        fn drop(&mut self) {
            // SAFETY: `self.0` is a valid `DIR*` closed exactly once.
            unsafe {
                libc::closedir(self.0);
            }
        }
    }
    let guard = DirGuard(dir_ptr);

    let mut names = Vec::new();
    loop {
        // SAFETY: `guard.0` is a valid `DIR*`.
        let ent = unsafe { libc::readdir(guard.0) };
        if ent.is_null() {
            break;
        }
        // SAFETY: `ent` is non-null and `d_name` is NUL-terminated.
        let name_cstr = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) };
        let bytes = name_cstr.to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        names.push(name_cstr.to_owned());
    }
    drop(guard);

    let mut removed = Vec::new();
    for name in names {
        let Some(st) = fstatat_nofollow(&cur_fd, &name)? else {
            continue;
        };
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
            continue;
        }

        // Open with O_NOFOLLOW | O_NONBLOCK so symlink swaps fail (ELOOP) and FIFOs never block.
        let open_flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
        // SAFETY: `cur_fd` is a valid open directory fd and `name` is NUL-terminated.
        let file_fd = unsafe { libc::openat(cur_fd.as_raw_fd(), name.as_ptr(), open_flags) };
        if file_fd < 0 {
            continue;
        }
        // SAFETY: `file_fd >= 0` is a freshly opened owned file descriptor.
        let file = unsafe { std::fs::File::from_raw_fd(file_fd) };
        let Ok(meta) = file.metadata() else {
            continue;
        };
        if !meta.is_file() || meta.len() > MAX_RESOLVER_FILE_BYTES {
            continue;
        }

        let mut content = String::new();
        let mut limited = file.take(MAX_RESOLVER_FILE_BYTES + 1);
        if limited.read_to_string(&mut content).is_err() {
            continue;
        }

        if markers.iter().any(|m| content.contains(m)) && unlinkat_checked(&cur_fd, &name, 0)? {
            removed.push(name.to_string_lossy().to_string());
        }
    }

    removed.sort();
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::os::unix::net::UnixListener;

    #[test]
    fn intermediate_dir_symlink_is_rejected_without_touching_victim() {
        let base = std::env::temp_dir().join(format!("gs_safefs_sym_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let anchor = base.join("anchor");
        let victim = base.join("victim");
        let victim_child = victim.join("com.greenswitch.app");
        assert!(fs::create_dir_all(anchor.join("Library")).is_ok());
        assert!(fs::create_dir_all(&victim_child).is_ok());
        let secret = victim_child.join("secret.txt");
        assert!(fs::write(&secret, "keep").is_ok());
        assert!(symlink(&victim, anchor.join("Library/Caches")).is_ok());

        let target = anchor.join("Library/Caches/com.greenswitch.app");
        let res = remove_path_anchored(&anchor, &target, false);
        assert!(
            matches!(res, Err(ref e) if e.kind() == io::ErrorKind::InvalidInput),
            "expected InvalidInput on intermediate symlink, got {res:?}"
        );
        assert!(secret.exists(), "victim file must remain intact");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn leaf_symlink_removes_only_link_and_preserves_target_dir() {
        let base = std::env::temp_dir().join(format!("gs_safefs_leaf_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let anchor = base.join("anchor");
        let victim_dir = base.join("victim_dir");
        let victim_file = victim_dir.join("stay.txt");
        assert!(fs::create_dir_all(anchor.join("Library/Caches")).is_ok());
        assert!(fs::create_dir_all(&victim_dir).is_ok());
        assert!(fs::write(&victim_file, "safe").is_ok());

        let leaf_link = anchor.join("Library/Caches/com.greenswitch.app");
        assert!(symlink(&victim_dir, &leaf_link).is_ok());

        let res = remove_path_anchored(&anchor, &leaf_link, false);
        assert_eq!(res.ok(), Some(true));
        assert!(
            fs::symlink_metadata(&leaf_link).is_err(),
            "symlink itself should be unlinked"
        );
        assert!(
            victim_file.exists(),
            "target directory and file must NOT be touched"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn unexpected_fifo_and_socket_types_are_rejected_unless_socket_allowed() {
        // Keep path short so UnixListener::bind stays well under macOS SUN_LEN (104 bytes).
        let base = PathBuf::from(format!("/tmp/gs_ft_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let anchor = base.join("a");
        let dir = anchor.join("d");
        assert!(fs::create_dir_all(&dir).is_ok());

        // 1. FIFO (named pipe) reddedilmeli
        let fifo = dir.join("com.greenswitch.app");
        let mk = std::process::Command::new("/usr/bin/mkfifo")
            .arg(&fifo)
            .status();
        assert!(mk.is_ok_and(|s| s.success()));
        let res_fifo = remove_path_anchored(&anchor, &fifo, false);
        assert!(
            matches!(res_fifo, Err(ref e) if e.kind() == io::ErrorKind::InvalidInput),
            "FIFO must be rejected as unexpected file type: {res_fifo:?}"
        );
        let _ = fs::remove_file(&fifo);

        // 2. Unix socket: allow_socket=false iken reddedilmeli, allow_socket=true iken silinmeli
        let sock = dir.join("helper.sock");
        let listener = UnixListener::bind(&sock);
        assert!(listener.is_ok(), "bind failed: {listener:?}");
        drop(listener);

        let res_sock_denied = remove_path_anchored(&anchor, &sock, false);
        assert!(
            matches!(res_sock_denied, Err(ref e) if e.kind() == io::ErrorKind::InvalidInput),
            "socket must be rejected when allow_socket=false: {res_sock_denied:?}"
        );
        let res_sock_allowed = remove_path_anchored(&anchor, &sock, true);
        assert_eq!(res_sock_allowed.ok(), Some(true));
        assert!(fs::symlink_metadata(&sock).is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn concurrent_race_with_disappearing_files_completes_cleanly() {
        let base = std::env::temp_dir().join(format!("gs_safefs_race_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let anchor = base.join("anchor");
        let tree = anchor.join("Library/Caches/com.greenswitch.app");
        let sub = tree.join("nested");
        assert!(fs::create_dir_all(&sub).is_ok());
        for i in 0..80 {
            assert!(fs::write(sub.join(format!("f_{i}.tmp")), "data").is_ok());
        }

        // Paralel iş parçacığı bazı dosyaları aynı anda silerken safe_fs çökmemeli/hata vermemeli
        let racer_sub = sub.clone();
        let racer = std::thread::spawn(move || {
            for i in (0..80).step_by(2) {
                let _ = fs::remove_file(racer_sub.join(format!("f_{i}.tmp")));
            }
        });

        let res = remove_path_anchored(&anchor, &tree, false);
        let _ = racer.join();
        assert!(
            res.is_ok(),
            "concurrent ENOENT race must be handled cleanly: {res:?}"
        );
        assert!(!tree.exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn resolver_cleanup_ignores_symlinks_and_fifos_and_deletes_only_managed_files() {
        let base = std::env::temp_dir().join(format!("gs_safefs_res_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let anchor = base.join("sys");
        let res_dir = anchor.join("etc/resolver");
        let outside = base.join("outside.txt");
        assert!(fs::create_dir_all(&res_dir).is_ok());
        assert!(fs::write(&outside, "# managed-by: com.greenswitch.app\n").is_ok());
        assert!(symlink(&outside, res_dir.join("evil.link")).is_ok());
        let fifo = res_dir.join("evil.fifo");
        let mk = std::process::Command::new("/usr/bin/mkfifo")
            .arg(&fifo)
            .status();
        assert!(mk.is_ok_and(|s| s.success()));
        assert!(
            fs::write(
                res_dir.join("discord.com"),
                "# managed-by: com.greenswitch.app\nnameserver 198.18.0.2\n"
            )
            .is_ok()
        );
        assert!(fs::write(res_dir.join("corp.lan"), "nameserver 10.0.0.1\n").is_ok());

        let removed = remove_managed_files_in_dir_anchored(
            &anchor,
            &res_dir,
            &["# managed-by: com.greenswitch.app"],
        );
        assert_eq!(removed.ok(), Some(vec!["discord.com".to_string()]));
        assert!(outside.exists(), "symlink target must remain intact");
        assert!(
            res_dir.join("corp.lan").exists(),
            "user resolver must remain intact"
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn p5_process_alive_and_euid_syscalls_work_without_fork_and_reject_zero_pid() {
        assert!(!is_process_alive(0), "PID 0 must always return false");
        assert!(
            !is_process_alive(u32::MAX),
            "out-of-range PID must always return false"
        );
        let my_pid = std::process::id();
        assert!(is_process_alive(my_pid), "current process must be alive");

        // Doğrudan syscall vs /usr/bin/id uyumu + 10.000 çağrı gecikme ölçümü
        let euid = current_effective_uid();
        let id_out = std::process::Command::new("/usr/bin/id")
            .arg("-u")
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .and_then(|s| s.trim().parse::<u32>().ok());
        assert_eq!(Some(euid), id_out);

        let t0 = std::time::Instant::now();
        let mut alive_hits = 0usize;
        for _ in 0..10_000 {
            if is_process_alive(my_pid) {
                alive_hits += 1;
            }
        }
        let dur = t0.elapsed();
        assert_eq!(alive_hits, 10_000);
        eprintln!(
            "[P5 measurement] 10,000x direct kill(pid,0)={dur:?} (0 fork+exec vs old 30/min /bin/kill spawns)"
        );
    }
}

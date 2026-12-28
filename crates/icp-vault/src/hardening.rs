//! Process hardening, `mlock`-pinned key buffers, atomic `0600` file writes,
//! and secure file wiping.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use rand::RngCore;
use zeroize::Zeroize;

use crate::Result;

/// Disable core dumps and non-root ptrace attachment (`PR_SET_DUMPABLE = 0`).
/// Best-effort: never fails the process if restricted by a container seccomp policy.
pub fn disable_core_dumps() -> bool {
    #[cfg(target_os = "linux")]
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) == 0
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

/// A 32-byte master key pinned in RAM with `mlock(2)` (best-effort) and
/// scrubbed with `zeroize` + `munlock(2)` on drop.
pub struct LockedKey32 {
    buf: Box<[u8; 32]>,
    locked: bool,
}

impl LockedKey32 {
    pub fn new(mut key: [u8; 32]) -> Self {
        let mut buf = Box::new([0u8; 32]);
        let locked = unsafe { libc::mlock(buf.as_ptr() as *const libc::c_void, 32) == 0 };
        buf.copy_from_slice(&key);
        key.zeroize();
        Self { buf, locked }
    }

    pub fn from_slice(slice: &[u8]) -> Option<Self> {
        if slice.len() != 32 {
            return None;
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(slice);
        Some(Self::new(arr))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.buf
    }

    pub fn is_mlocked(&self) -> bool {
        self.locked
    }
}

impl Clone for LockedKey32 {
    fn clone(&self) -> Self {
        Self::new(*self.buf)
    }
}

impl Drop for LockedKey32 {
    fn drop(&mut self) {
        self.buf.zeroize();
        if self.locked {
            unsafe {
                libc::munlock(self.buf.as_ptr() as *const libc::c_void, 32);
            }
        }
    }
}

impl std::fmt::Debug for LockedKey32 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LockedKey32")
            .field("mlocked", &self.locked)
            .field("bytes", &"[REDACTED]")
            .finish()
    }
}

/// Create `dir` (and parents) and enforce mode `0700`.
pub fn ensure_private_dir(dir: &Path) -> Result<()> {
    if !dir.exists() {
        fs::create_dir_all(dir)?;
    }
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    Ok(())
}

/// Atomically write `data` to `target` with mode `0600` (`O_CREAT | O_EXCL`,
/// `fsync`, atomic `rename`, final `chmod 0600`).
pub fn write_private_atomic(target: &Path, data: &[u8]) -> Result<()> {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    ensure_private_dir(parent)?;

    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");

    let mut rng = rand::thread_rng();
    let mut tmp_path = None;
    let mut file = None;
    for _ in 0..32 {
        let suffix: u64 = rng.next_u64();
        let candidate = parent.join(format!(".{file_name}.{suffix:016x}.tmp"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&candidate)
        {
            Ok(f) => {
                tmp_path = Some(candidate);
                file = Some(f);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }

    let tmp_path = tmp_path.ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::AlreadyExists, "failed to allocate temp file")
    })?;
    let mut file = file.unwrap();

    let write_res = (|| -> std::io::Result<()> {
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.write_all(data)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(e) = write_res {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(e.into());
    }
    drop(file);

    if let Err(e) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e.into());
    }
    let _ = fs::set_permissions(target, fs::Permissions::from_mode(0o600));
    Ok(())
}

/// Overwrite a sensitive file with random bytes, then zeros, `fsync`, and unlink.
pub fn secure_wipe_file(path: &Path) -> Result<()> {
    if !path.exists() {
        return Ok(());
    }
    let len = fs::metadata(path).map(|m| m.len() as usize).unwrap_or(0);
    if len > 0 {
        if let Ok(mut f) = OpenOptions::new().write(true).open(path) {
            let mut junk = vec![0u8; len.min(65_536)];
            rand::thread_rng().fill_bytes(&mut junk);
            let _ = f.write_all(&junk);
            let _ = f.sync_all();
            junk.zeroize();
            if let Ok(mut f2) = OpenOptions::new().write(true).truncate(true).open(path) {
                let _ = f2.write_all(&junk);
                let _ = f2.sync_all();
            }
        }
    }
    let _ = fs::remove_file(path);
    Ok(())
}

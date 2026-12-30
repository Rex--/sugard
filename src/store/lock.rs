//! Advisory `flock(2)` helpers for state-file mutual exclusion and crash-safe daemon liveness.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::path::Path;

/// Held advisory exclusive lock; automatically released when dropped or on process crash.
pub struct FileLock {
    _file: File,
}

impl FileLock {
    fn open_lock_file(path: &Path) -> io::Result<File> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(path)
    }

    /// Acquire a blocking exclusive `flock`.
    pub fn lock_exclusive(path: &Path) -> io::Result<Self> {
        let file = Self::open_lock_file(path)?;
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { _file: file })
    }

    /// Attempt a non-blocking exclusive `flock`. Returns `Ok(None)` if already held by another process.
    pub fn try_lock_exclusive(path: &Path) -> io::Result<Option<Self>> {
        let file = Self::open_lock_file(path)?;
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            return Ok(Some(Self { _file: file }));
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EWOULDBLOCK)
            || err.raw_os_error() == Some(libc::EAGAIN)
        {
            return Ok(None);
        }
        Err(err)
    }
}

/// Probe whether another process currently holds an exclusive `flock` on `path`.
pub fn is_lock_held(path: &Path) -> bool {
    if !path.exists() {
        return false;
    }
    match FileLock::try_lock_exclusive(path) {
        Ok(None) => true,
        Ok(Some(_)) => false,
        Err(_) => false,
    }
}

/// Run `f` while holding an exclusive advisory lock beside `target_path`.
pub fn with_path_lock<T, F>(target_path: &Path, f: F) -> io::Result<T>
where
    F: FnOnce() -> io::Result<T>,
{
    let lock_path = target_path.with_file_name(format!(
        ".{}.lock",
        target_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("state")
    ));
    let _guard = FileLock::lock_exclusive(&lock_path)?;
    f()
}

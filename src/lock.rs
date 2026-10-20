//! `flock(2)`, non-blocking: the lock skeg itself takes on each shard's
//! `.skeg.lock`, exclusive for a writer and shared for a read-only open.

use std::fs::File;
use std::io;

#[derive(Clone, Copy)]
pub(crate) enum Mode {
    Shared,
    Exclusive,
}

/// Take the lock on `file`, or fail with `WouldBlock` when a conflicting one
/// is held.
#[cfg(unix)]
#[allow(unsafe_code)]
pub(crate) fn try_lock(file: &File, mode: Mode) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let op = match mode {
        Mode::Shared => libc::LOCK_SH,
        Mode::Exclusive => libc::LOCK_EX,
    };
    // SAFETY: flock(2) takes no pointers; the descriptor is open for the call.
    if unsafe { libc::flock(file.as_raw_fd(), op | libc::LOCK_NB) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(unix))]
pub(crate) fn try_lock(_: &File, _: Mode) -> io::Result<()> {
    Ok(())
}

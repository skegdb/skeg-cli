//! Reading a password from a private file or from piped stdin.
//!
//! A password never comes from argv or the environment: both are visible
//! to other local users. A file must be a regular file reached without
//! following a final symlink, and on Unix carry no group or other
//! permission bits. Both sources are bounded at [`MAX_SECRET_BYTES`],
//! checked on the raw bytes, before one trailing newline is dropped; an
//! empty result is refused.
//!
//! The bytes are returned in a plain `Vec<u8>`: no promise is made that
//! every copy of the password is wiped from memory.

use std::fmt;
use std::io::Read;
use std::path::PathBuf;

/// The longest secret accepted, newline included.
pub const MAX_SECRET_BYTES: usize = 64 * 1024;

/// Where a password is read from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretSource {
    File(PathBuf),
    Stdin,
}

/// Why a password was refused. Never carries any of its bytes.
#[derive(Debug)]
pub enum SecretError {
    Io(std::io::Error),
    /// The file path names a symlink.
    Symlink,
    /// The file is a directory, FIFO, device or socket.
    NotRegular,
    /// The file grants access beyond its owner; the full mode.
    Permissions(u32),
    /// More than [`MAX_SECRET_BYTES`] bytes.
    TooLarge,
    /// Nothing left once a trailing newline is dropped.
    Empty,
    /// Stdin is a terminal: a typed password would be echoed.
    Terminal,
}

impl fmt::Display for SecretError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "cannot read the password: {e}"),
            Self::Symlink => f.write_str("the password file is a symlink; name the file itself"),
            Self::NotRegular => f.write_str("the password file is not a regular file"),
            Self::Permissions(mode) => write!(
                f,
                "the password file has mode {:04o}; it must be private to its owner (0600)",
                mode & 0o7777
            ),
            Self::TooLarge => write!(
                f,
                "the password is longer than {} KiB",
                MAX_SECRET_BYTES / 1024
            ),
            Self::Empty => f.write_str("the password is empty"),
            Self::Terminal => f.write_str(
                "--password-stdin reads piped input; stdin is a terminal and would echo the password",
            ),
        }
    }
}

impl std::error::Error for SecretError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

/// Read and check a password from `source`.
///
/// # Errors
///
/// [`SecretError`]: the file is not a private regular file, the input is
/// over the limit or empty, stdin is a terminal, or reading failed.
pub fn read_secret(source: &SecretSource) -> Result<Vec<u8>, SecretError> {
    let raw = match source {
        SecretSource::File(path) => read_bounded(open_private(path)?)?,
        SecretSource::Stdin => {
            let stdin = std::io::stdin();
            if std::io::IsTerminal::is_terminal(&stdin) {
                return Err(SecretError::Terminal);
            }
            read_bounded(stdin.lock())?
        }
    };
    finish(raw)
}

/// Bytes read at most: the limit plus one sentinel byte.
pub(crate) const READ_CAP: u64 = MAX_SECRET_BYTES as u64 + 1;

pub(crate) fn over_limit(len: usize) -> bool {
    len > MAX_SECRET_BYTES
}

/// No group or other permission bits.
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) fn private_mode(mode: u32) -> bool {
    mode & 0o077 == 0
}

/// At most [`MAX_SECRET_BYTES`] plus one sentinel byte: reading the
/// sentinel proves the input is over the limit without reading the rest.
fn read_bounded(reader: impl Read) -> Result<Vec<u8>, SecretError> {
    let mut buf = Vec::new();
    reader
        .take(READ_CAP)
        .read_to_end(&mut buf)
        .map_err(SecretError::Io)?;
    if over_limit(buf.len()) {
        buf.fill(0);
        return Err(SecretError::TooLarge);
    }
    Ok(buf)
}

pub(crate) fn finish(mut raw: Vec<u8>) -> Result<Vec<u8>, SecretError> {
    if raw.last() == Some(&b'\n') {
        raw.pop();
    }
    if raw.is_empty() {
        return Err(SecretError::Empty);
    }
    Ok(raw)
}

/// Open without following a final symlink and without blocking on a
/// FIFO, then check type and mode on the opened descriptor, so a path
/// swapped after the check cannot be what is read.
#[cfg(unix)]
fn open_private(path: &std::path::Path) -> Result<std::fs::File, SecretError> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                SecretError::Symlink
            } else {
                SecretError::Io(e)
            }
        })?;
    let meta = file.metadata().map_err(SecretError::Io)?;
    if !meta.file_type().is_file() {
        return Err(SecretError::NotRegular);
    }
    if !private_mode(meta.mode()) {
        return Err(SecretError::Permissions(meta.mode()));
    }
    Ok(file)
}

#[cfg(not(unix))]
fn open_private(path: &std::path::Path) -> Result<std::fs::File, SecretError> {
    let meta = std::fs::symlink_metadata(path).map_err(SecretError::Io)?;
    if meta.file_type().is_symlink() {
        return Err(SecretError::Symlink);
    }
    let file = std::fs::File::open(path).map_err(SecretError::Io)?;
    if !file.metadata().map_err(SecretError::Io)?.is_file() {
        return Err(SecretError::NotRegular);
    }
    Ok(file)
}

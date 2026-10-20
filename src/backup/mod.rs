//! `skeg-full-backup-v1`: a cold, full-installation bundle.
//!
//! A bundle is one zstd frame holding one GNU tar archive. The first entry is
//! `manifest.json`; every other entry is a directory or a regular file under
//! `data/` or `auth/` that the manifest declares, in strictly increasing byte
//! order of path. Nothing else is allowed: no links, devices, FIFOs, PAX
//! headers, undeclared entries, data after the end of the archive or a second
//! zstd frame.
//!
//! [`verify`] reads a bundle as a stream and never writes to the filesystem.
//! [`write_bundle`] produces a bundle from a manifest and a source of file
//! contents, applying the same [`Limits`] so it never emits a bundle that
//! [`verify`] rejects.

pub(crate) mod archive;
pub(crate) mod manifest;
pub mod ops;

use std::fmt;
use std::io;

pub use archive::{Sink, VerifiedManifest, extract, verify, write_bundle};
pub use manifest::{DirEntry, FileEntry, Manifest, Platform, Scope, ServerIdentity};

/// Value of the manifest `schema` field.
pub const SCHEMA: &str = "skeg-full-backup-v1";

/// Name of the first tar entry.
pub const MANIFEST_NAME: &str = "manifest.json";

/// Default and maximum size of `manifest.json`, in bytes.
pub const MAX_MANIFEST_BYTES: u64 = 8 * 1024 * 1024;

/// Default and maximum number of files (and, separately, directories).
pub const MAX_FILES: usize = 100_000;

/// Default and maximum length of a path, in bytes.
pub const MAX_PATH_BYTES: usize = 4096;

/// Input limits applied before allocating for manifest, entry count and path.
///
/// The defaults are also the maxima: a caller can tighten them but not raise
/// them, so a bundle accepted under any `Limits` is accepted by the default
/// verifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    max_manifest_bytes: u64,
    max_files: usize,
    max_path_bytes: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_manifest_bytes: MAX_MANIFEST_BYTES,
            max_files: MAX_FILES,
            max_path_bytes: MAX_PATH_BYTES,
        }
    }
}

impl Limits {
    /// Limits tighter than (or equal to) the defaults.
    ///
    /// # Errors
    ///
    /// [`BackupError::LimitAboveDefault`] if any value exceeds its default.
    pub fn restricted(
        max_manifest_bytes: u64,
        max_files: usize,
        max_path_bytes: usize,
    ) -> Result<Self, BackupError> {
        if max_manifest_bytes > MAX_MANIFEST_BYTES {
            return Err(BackupError::LimitAboveDefault("max_manifest_bytes"));
        }
        if max_files > MAX_FILES {
            return Err(BackupError::LimitAboveDefault("max_files"));
        }
        if max_path_bytes > MAX_PATH_BYTES {
            return Err(BackupError::LimitAboveDefault("max_path_bytes"));
        }
        Ok(Self {
            max_manifest_bytes,
            max_files,
            max_path_bytes,
        })
    }

    #[must_use]
    pub fn max_manifest_bytes(&self) -> u64 {
        self.max_manifest_bytes
    }

    #[must_use]
    pub fn max_files(&self) -> usize {
        self.max_files
    }

    #[must_use]
    pub fn max_path_bytes(&self) -> usize {
        self.max_path_bytes
    }
}

/// Why a bundle or manifest was refused.
#[derive(Debug)]
#[non_exhaustive]
pub enum BackupError {
    /// I/O error from the caller's reader, writer or file source.
    Io(io::Error),
    /// The input ended before the declared end of the bundle.
    Truncated,
    /// The zstd or tar framing is malformed.
    Corrupt(String),
    /// Bytes follow the end of the archive or of the zstd frame.
    TrailingData,
    /// A requested limit is above its default.
    LimitAboveDefault(&'static str),
    /// `manifest.json` is larger than the limit.
    ManifestTooLarge { size: u64, limit: u64 },
    /// The first entry is not a regular file named `manifest.json`.
    ManifestNotFirst,
    /// The manifest is not valid JSON for the schema (includes duplicate and
    /// unknown keys, and values out of range for their type).
    ManifestJson(String),
    /// The manifest names a schema other than [`SCHEMA`].
    UnknownSchema(String),
    /// More files or directories than the limit.
    TooManyFiles { count: usize, limit: usize },
    /// A path is longer than the limit.
    PathTooLong { len: usize, limit: usize },
    /// A path is not a normalized relative path under `data/` or `auth/`.
    InvalidPath { path: String, reason: &'static str },
    /// The same path is declared twice.
    DuplicatePath(String),
    /// Paths are not in strictly increasing byte order.
    UnsortedPaths(String),
    /// An entry's parent directory is not declared.
    InconsistentDirectory(String),
    /// The auth entries do not match the declared scope.
    ScopeMismatch(&'static str),
    /// A manifest field is out of its allowed range or format.
    InvalidField { field: &'static str, reason: String },
    /// Declared sizes overflow a 64-bit counter.
    SizeOverflow,
    /// A tar entry type other than regular file or directory.
    UnsupportedEntryType { path: String, kind: u8 },
    /// A tar header that is not in GNU format.
    UnsupportedHeader,
    /// A tar entry that the manifest does not declare at this position.
    UnexpectedEntry(String),
    /// A declared entry is absent from the archive.
    MissingEntry(String),
    /// A tar entry is a directory where a file is declared, or the reverse.
    KindMismatch(String),
    /// A tar entry's size differs from the manifest.
    SizeMismatch {
        path: String,
        declared: u64,
        actual: u64,
    },
    /// A file's SHA-256 differs from the manifest.
    HashMismatch(String),
    /// A tar entry's mode differs from the manifest.
    ModeMismatch(String),
    /// Writer only: a source file's contents differ from the manifest.
    SourceMismatch { path: String, reason: &'static str },
}

impl fmt::Display for BackupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "i/o error: {e}"),
            Self::Truncated => f.write_str("bundle is truncated"),
            Self::Corrupt(m) => write!(f, "bundle is corrupt: {m}"),
            Self::TrailingData => f.write_str("data after the end of the bundle"),
            Self::LimitAboveDefault(l) => write!(f, "limit {l} is above its default"),
            Self::ManifestTooLarge { size, limit } => {
                write!(f, "manifest is {size} bytes, limit {limit}")
            }
            Self::ManifestNotFirst => write!(f, "first entry is not {MANIFEST_NAME}"),
            Self::ManifestJson(m) => write!(f, "manifest is not valid: {m}"),
            Self::UnknownSchema(s) => write!(f, "unknown schema {s:?}"),
            Self::TooManyFiles { count, limit } => {
                write!(f, "{count} entries, limit {limit}")
            }
            Self::PathTooLong { len, limit } => write!(f, "path of {len} bytes, limit {limit}"),
            Self::InvalidPath { path, reason } => write!(f, "invalid path {path:?}: {reason}"),
            Self::DuplicatePath(p) => write!(f, "duplicate path {p:?}"),
            Self::UnsortedPaths(p) => write!(f, "path {p:?} is out of order"),
            Self::InconsistentDirectory(p) => {
                write!(f, "parent directory of {p:?} is not declared")
            }
            Self::ScopeMismatch(m) => write!(f, "scope mismatch: {m}"),
            Self::InvalidField { field, reason } => write!(f, "field {field}: {reason}"),
            Self::SizeOverflow => f.write_str("declared sizes overflow"),
            Self::UnsupportedEntryType { path, kind } => {
                write!(f, "entry {path:?} has unsupported type {kind:#04x}")
            }
            Self::UnsupportedHeader => f.write_str("tar header is not in GNU format"),
            Self::UnexpectedEntry(p) => write!(f, "undeclared or misplaced entry {p:?}"),
            Self::MissingEntry(p) => write!(f, "declared entry {p:?} is missing"),
            Self::KindMismatch(p) => write!(f, "entry {p:?} has the wrong kind"),
            Self::SizeMismatch {
                path,
                declared,
                actual,
            } => write!(f, "entry {path:?} is {actual} bytes, declared {declared}"),
            Self::HashMismatch(p) => write!(f, "entry {p:?} has the wrong SHA-256"),
            Self::ModeMismatch(p) => write!(f, "entry {p:?} has the wrong mode"),
            Self::SourceMismatch { path, reason } => {
                write!(
                    f,
                    "source for {path:?} does not match the manifest: {reason}"
                )
            }
        }
    }
}

impl std::error::Error for BackupError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

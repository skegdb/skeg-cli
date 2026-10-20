//! `manifest.json` schema, parsing and validation.

use std::borrow::Cow;
use std::cell::Cell;
use std::fmt;

use serde::de::{self, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};

use super::{BackupError, Limits, SCHEMA};

/// Scope of a bundle: `full` carries the auth store, `data-only` does not.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Scope {
    Full,
    DataOnly,
}

/// Platform the bundle was created on.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Platform {
    pub os: String,
    pub arch: String,
}

/// Identity of the server executable the bundle belongs to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerIdentity {
    pub version: String,
    /// Lowercase hex SHA-256 of the executable.
    pub sha256: String,
}

/// A declared directory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirEntry {
    pub path: String,
    pub mode: u32,
}

/// A declared regular file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileEntry {
    pub path: String,
    pub size: u64,
    pub mode: u32,
    /// Lowercase hex SHA-256 of the exact file bytes.
    pub sha256: String,
}

/// Contents of `manifest.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema: String,
    pub created_unix_secs: u64,
    pub platform: Platform,
    pub server: ServerIdentity,
    /// Source revision, present only when release evidence proved it.
    pub source_sha: Option<String>,
    pub shards: u32,
    pub scope: Scope,
    pub dirs: Vec<DirEntry>,
    pub files: Vec<FileEntry>,
}

/// Name of the auth store inside a bundle.
pub(crate) const AUTH_STORE: &str = "auth/auth.kdb";
/// Name of the optional quota sidecar inside a bundle.
pub(crate) const AUTH_QUOTAS: &str = "auth/auth.kdb.quotas";

const MAX_SHARDS: u32 = 1 << 16;
const MAX_TOKEN_BYTES: usize = 64;

impl Manifest {
    /// Parse and validate manifest bytes.
    ///
    /// The size limit is checked first, then the schema name and the number
    /// of entries in a pass that does not materialize them, and only then
    /// the full document.
    ///
    /// # Errors
    ///
    /// Any [`BackupError`] describing the first violation found.
    pub fn parse(bytes: &[u8], limits: &Limits) -> Result<Self, BackupError> {
        let size = bytes.len() as u64;
        if size > limits.max_manifest_bytes() {
            return Err(BackupError::ManifestTooLarge {
                size,
                limit: limits.max_manifest_bytes(),
            });
        }
        let schema = probe(bytes, limits.max_files())?;
        if schema != SCHEMA {
            return Err(BackupError::UnknownSchema(schema));
        }
        let manifest: Self =
            serde_json::from_slice(bytes).map_err(|e| BackupError::ManifestJson(e.to_string()))?;
        manifest.validate(limits)?;
        Ok(manifest)
    }

    /// Check every schema rule against `limits`.
    ///
    /// # Errors
    ///
    /// Any [`BackupError`] describing the first violation found.
    pub fn validate(&self, limits: &Limits) -> Result<(), BackupError> {
        if self.schema != SCHEMA {
            return Err(BackupError::UnknownSchema(self.schema.clone()));
        }
        for count in [self.files.len(), self.dirs.len()] {
            if count > limits.max_files() {
                return Err(BackupError::TooManyFiles {
                    count,
                    limit: limits.max_files(),
                });
            }
        }
        token("platform.os", &self.platform.os)?;
        token("platform.arch", &self.platform.arch)?;
        token("server.version", &self.server.version)?;
        hex("server.sha256", &self.server.sha256, &[64])?;
        if let Some(sha) = &self.source_sha {
            hex("source_sha", sha, &[40, 64])?;
        }
        if self.shards == 0 || self.shards > MAX_SHARDS {
            return Err(field(
                "shards",
                format!("{} is outside 1..={MAX_SHARDS}", self.shards),
            ));
        }

        let mut prev: Option<&str> = None;
        for d in &self.dirs {
            check_path(&d.path, Kind::Dir, limits)?;
            check_mode(d.mode)?;
            check_order(&mut prev, &d.path)?;
        }
        let mut prev: Option<&str> = None;
        for f in &self.files {
            check_path(&f.path, Kind::File, limits)?;
            check_file_mode(&f.path, f.mode)?;
            hex("sha256", &f.sha256, &[64])?;
            check_order(&mut prev, &f.path)?;
        }

        let dirs: std::collections::HashSet<&str> =
            self.dirs.iter().map(|d| d.path.as_str()).collect();
        for f in &self.files {
            if dirs.contains(f.path.as_str()) {
                return Err(BackupError::DuplicatePath(f.path.clone()));
            }
        }
        // Each declared parent must itself be declared, so checking the
        // immediate parent covers every ancestor.
        let paths = self
            .dirs
            .iter()
            .map(|d| &d.path)
            .chain(self.files.iter().map(|f| &f.path));
        for p in paths {
            if let Some((parent, _)) = p.rsplit_once('/')
                && !dirs.contains(parent)
            {
                return Err(BackupError::InconsistentDirectory(p.clone()));
            }
        }

        let shard_dirs = self.dirs.iter().filter(|d| is_shard_dir(&d.path)).count();
        if shard_dirs != self.shards as usize {
            return Err(field(
                "shards",
                format!("{} declared, {shard_dirs} shard directories", self.shards),
            ));
        }

        let has_store = self.files.iter().any(|f| f.path == AUTH_STORE);
        let has_auth =
            dirs.contains("auth") || self.files.iter().any(|f| f.path.starts_with("auth/"));
        match self.scope {
            Scope::Full if !has_store => {
                return Err(BackupError::ScopeMismatch(
                    "full scope without auth/auth.kdb",
                ));
            }
            Scope::DataOnly if has_auth => {
                return Err(BackupError::ScopeMismatch(
                    "data-only scope with auth entries",
                ));
            }
            _ => {}
        }

        self.total_bytes()?;
        Ok(())
    }

    /// Serialize a valid manifest.
    ///
    /// # Errors
    ///
    /// Validation errors, or [`BackupError::ManifestTooLarge`].
    pub fn to_json(&self, limits: &Limits) -> Result<Vec<u8>, BackupError> {
        self.validate(limits)?;
        let json =
            serde_json::to_vec(self).map_err(|e| BackupError::ManifestJson(e.to_string()))?;
        let size = json.len() as u64;
        if size > limits.max_manifest_bytes() {
            return Err(BackupError::ManifestTooLarge {
                size,
                limit: limits.max_manifest_bytes(),
            });
        }
        Ok(json)
    }

    /// Sum of declared file sizes.
    ///
    /// # Errors
    ///
    /// [`BackupError::SizeOverflow`] if the sum does not fit in a `u64`.
    pub fn total_bytes(&self) -> Result<u64, BackupError> {
        checked_total(self.files.iter().map(|f| f.size)).ok_or(BackupError::SizeOverflow)
    }

    /// Declared entries in archive order: strictly increasing byte order of
    /// path, directories and files interleaved. Assumes a validated manifest.
    pub(crate) fn ordered(&self) -> Vec<Item> {
        let mut out = Vec::with_capacity(self.dirs.len() + self.files.len());
        let (mut d, mut f) = (0, 0);
        while d < self.dirs.len() || f < self.files.len() {
            let take_dir = match (self.dirs.get(d), self.files.get(f)) {
                (Some(a), Some(b)) => a.path.as_bytes() < b.path.as_bytes(),
                (Some(_), None) => true,
                _ => false,
            };
            if take_dir {
                out.push(Item::Dir(d));
                d += 1;
            } else {
                out.push(Item::File(f));
                f += 1;
            }
        }
        out
    }
}

/// One declared entry, by index into `dirs` or `files`.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Item {
    Dir(usize),
    File(usize),
}

impl Item {
    pub(crate) fn path(self, m: &Manifest) -> &str {
        match self {
            Self::Dir(i) => &m.dirs[i].path,
            Self::File(i) => &m.files[i].path,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Dir,
    File,
}

fn field(field: &'static str, reason: String) -> BackupError {
    BackupError::InvalidField { field, reason }
}

fn invalid(path: &str, reason: &'static str) -> BackupError {
    BackupError::InvalidPath {
        path: path.to_string(),
        reason,
    }
}

fn check_path(path: &str, kind: Kind, limits: &Limits) -> Result<(), BackupError> {
    path_rule(path.as_bytes(), kind, limits.max_path_bytes()).map_err(|rule| match rule {
        PathRule::TooLong => BackupError::PathTooLong {
            len: path.len(),
            limit: limits.max_path_bytes(),
        },
        PathRule::Invalid(reason) => invalid(path, reason),
    })
}

/// Why a path is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PathRule {
    TooLong,
    Invalid(&'static str),
}

/// The path rules on the bytes of a path; `/` is ASCII, so splitting the
/// bytes splits the string.
pub(crate) fn path_rule(path: &[u8], kind: Kind, max_path_bytes: usize) -> Result<(), PathRule> {
    let invalid = |reason| Err(PathRule::Invalid(reason));
    if path.len() > max_path_bytes {
        return Err(PathRule::TooLong);
    }
    if path.is_empty() {
        return invalid("empty path");
    }
    if path.iter().any(|&b| b < 0x20 || b == 0x7f || b == b'\\') {
        return invalid("control character or backslash");
    }
    if path[0] == b'/' {
        return invalid("absolute path");
    }
    let mut components = 0usize;
    for c in path.split(|&b| b == b'/') {
        if c.is_empty() {
            return invalid("empty component");
        }
        if c == b"." {
            return invalid("current-directory component");
        }
        if c == b".." {
            return invalid("parent component");
        }
        components += 1;
    }
    let root = path.split(|&b| b == b'/').next().unwrap_or_default();
    if root != b"data" && root != b"auth" {
        return invalid("outside data/ and auth/");
    }
    if kind == Kind::File && components < 2 {
        return invalid("a file in place of a root directory");
    }
    if root == b"auth" {
        let allowed = match kind {
            Kind::Dir => path == b"auth",
            Kind::File => path == AUTH_STORE.as_bytes() || path == AUTH_QUOTAS.as_bytes(),
        };
        if !allowed {
            return invalid("auth/ holds only auth.kdb and its quotas");
        }
    }
    Ok(())
}

/// Why a declared mode is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ModeRule {
    /// Bits beyond 0777.
    BeyondPermissions,
    /// Group or other bits on a file under `auth/`.
    Shared,
}

/// A directory's mode: within 0777.
pub(crate) fn dir_mode_rule(mode: u32) -> Result<(), ModeRule> {
    if mode > 0o777 {
        return Err(ModeRule::BeyondPermissions);
    }
    Ok(())
}

/// A file's mode: within 0777, and private to its owner under `auth/`.
pub(crate) fn file_mode_rule(path: &str, mode: u32) -> Result<(), ModeRule> {
    dir_mode_rule(mode)?;
    if path.starts_with("auth/") && mode & 0o077 != 0 {
        return Err(ModeRule::Shared);
    }
    Ok(())
}

fn mode_error(path: &str, mode: u32, rule: ModeRule) -> BackupError {
    match rule {
        ModeRule::BeyondPermissions => field("mode", format!("{mode:o} has bits beyond 0777")),
        ModeRule::Shared => field(
            "mode",
            format!("{path} must not be group or world accessible"),
        ),
    }
}

fn check_mode(mode: u32) -> Result<(), BackupError> {
    dir_mode_rule(mode).map_err(|rule| mode_error("", mode, rule))
}

fn check_file_mode(path: &str, mode: u32) -> Result<(), BackupError> {
    file_mode_rule(path, mode).map_err(|rule| mode_error(path, mode, rule))
}

/// Sum of `sizes`, `None` if it does not fit in a `u64`.
pub(crate) fn checked_total(sizes: impl IntoIterator<Item = u64>) -> Option<u64> {
    sizes
        .into_iter()
        .try_fold(0u64, |acc, size| acc.checked_add(size))
}

fn check_order<'a>(prev: &mut Option<&'a str>, path: &'a str) -> Result<(), BackupError> {
    if let Some(p) = *prev {
        match order_rule(p.as_bytes(), path.as_bytes()) {
            Ok(()) => {}
            Err(OrderRule::Duplicate) => return Err(BackupError::DuplicatePath(path.to_string())),
            Err(OrderRule::Unsorted) => {
                return Err(BackupError::UnsortedPaths(path.to_string()));
            }
        }
    }
    *prev = Some(path);
    Ok(())
}

/// Why a path may not follow the previous one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum OrderRule {
    Duplicate,
    Unsorted,
}

/// `next` may follow `prev` only in strictly increasing byte order.
pub(crate) fn order_rule(prev: &[u8], next: &[u8]) -> Result<(), OrderRule> {
    match prev.cmp(next) {
        std::cmp::Ordering::Less => Ok(()),
        std::cmp::Ordering::Equal => Err(OrderRule::Duplicate),
        std::cmp::Ordering::Greater => Err(OrderRule::Unsorted),
    }
}

fn is_shard_dir(path: &str) -> bool {
    let Some(n) = path.strip_prefix("data/shard-") else {
        return false;
    };
    let canonical =
        !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) && (n == "0" || !n.starts_with('0'));
    canonical && n.parse::<u16>().is_ok()
}

fn token(name: &'static str, value: &str) -> Result<(), BackupError> {
    let ok = !value.is_empty()
        && value.len() <= MAX_TOKEN_BYTES
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'));
    if ok {
        Ok(())
    } else {
        Err(field(
            name,
            format!("{value:?} is not 1..={MAX_TOKEN_BYTES} of [A-Za-z0-9._+-]"),
        ))
    }
}

fn hex(name: &'static str, value: &str, lens: &[usize]) -> Result<(), BackupError> {
    let ok = lens.contains(&value.len())
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    if ok {
        Ok(())
    } else {
        Err(field(
            name,
            format!("{value:?} is not lowercase hex of length {lens:?}"),
        ))
    }
}

/// Read the schema name and count the entries of `files` and `dirs` without
/// materializing them, refusing a count above `max_entries` as soon as it is
/// reached.
fn probe(bytes: &[u8], max_entries: usize) -> Result<String, BackupError> {
    let overflow = Cell::new(None);
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let result = ProbeSeed {
        max: max_entries,
        overflow: &overflow,
    }
    .deserialize(&mut de)
    .and_then(|schema| de.end().map(|()| schema));
    if let Some(count) = overflow.get() {
        return Err(BackupError::TooManyFiles {
            count,
            limit: max_entries,
        });
    }
    match result {
        Ok(Some(schema)) => Ok(schema),
        Ok(None) => Err(BackupError::ManifestJson("missing field `schema`".into())),
        Err(e) => Err(BackupError::ManifestJson(e.to_string())),
    }
}

struct ProbeSeed<'a> {
    max: usize,
    overflow: &'a Cell<Option<usize>>,
}

impl<'de> DeserializeSeed<'de> for ProbeSeed<'_> {
    type Value = Option<String>;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        d.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for ProbeSeed<'_> {
    type Value = Option<String>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a manifest object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut schema: Option<String> = None;
        while let Some(key) = map.next_key::<Cow<'de, str>>()? {
            match key.as_ref() {
                "schema" => {
                    if schema.is_some() {
                        return Err(de::Error::duplicate_field("schema"));
                    }
                    schema = Some(map.next_value()?);
                }
                "files" | "dirs" => {
                    map.next_value_seed(CountSeq {
                        max: self.max,
                        overflow: self.overflow,
                    })?;
                }
                _ => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        Ok(schema)
    }
}

struct CountSeq<'a> {
    max: usize,
    overflow: &'a Cell<Option<usize>>,
}

impl<'de> DeserializeSeed<'de> for CountSeq<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for CountSeq<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an array of entries")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        let mut count = 0usize;
        while seq.next_element::<IgnoredAny>()?.is_some() {
            count = count
                .checked_add(1)
                .ok_or_else(|| de::Error::custom("entry count overflow"))?;
            if count > self.max {
                self.overflow.set(Some(count));
                return Err(de::Error::custom("too many entries"));
            }
        }
        Ok(())
    }

    // Any other JSON type is left for the typed parse to reject.
    fn visit_bool<E: de::Error>(self, _: bool) -> Result<(), E> {
        Ok(())
    }
    fn visit_i64<E: de::Error>(self, _: i64) -> Result<(), E> {
        Ok(())
    }
    fn visit_u64<E: de::Error>(self, _: u64) -> Result<(), E> {
        Ok(())
    }
    fn visit_f64<E: de::Error>(self, _: f64) -> Result<(), E> {
        Ok(())
    }
    fn visit_str<E: de::Error>(self, _: &str) -> Result<(), E> {
        Ok(())
    }
    fn visit_unit<E: de::Error>(self) -> Result<(), E> {
        Ok(())
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(())
    }
}

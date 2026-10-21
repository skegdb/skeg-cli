//! The client's connection profiles: a file of the CLI's own, apart from the
//! server's configuration, holding no secret. What each connection field
//! resolves to, and from which source. See the UX02 contract.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{CliError, ErrorCode};

const CONNECT_TIMEOUT_MS: u64 = 5000;
const TIMEOUT_MS: u64 = 30000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub addr: String,
    pub protocol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_timeout_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

/// The profiles file, schema v1.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profiles {
    pub schema_version: u32,
    pub default: Option<String>,
    #[serde(deserialize_with = "names_once")]
    pub profiles: BTreeMap<String, Profile>,
}

/// The profiles map, refusing a name given twice: JSON would keep the last.
fn names_once<'de, D: serde::Deserializer<'de>>(d: D) -> Result<BTreeMap<String, Profile>, D::Error> {
    struct Once;
    impl<'de> serde::de::Visitor<'de> for Once {
        type Value = BTreeMap<String, Profile>;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("a map of profiles")
        }
        fn visit_map<M: serde::de::MapAccess<'de>>(self, mut m: M) -> Result<Self::Value, M::Error> {
            let mut out = BTreeMap::new();
            while let Some((name, p)) = m.next_entry::<String, Profile>()? {
                if out.insert(name.clone(), p).is_some() {
                    return Err(serde::de::Error::custom(format!("profile {name:?} is given twice")));
                }
            }
            Ok(out)
        }
    }
    d.deserialize_map(Once)
}

fn usage(msg: impl Into<String>) -> CliError {
    CliError { code: ErrorCode::Usage, message: msg.into(), write_outcome: None }
}

fn io_err(path: &Path, e: &io::Error) -> CliError {
    CliError { code: ErrorCode::Operational, message: format!("{}: {e}", path.display()), write_outcome: None }
}

/// Where the profiles file is when no flag or variable names it.
#[must_use]
pub fn default_path(env: &dyn Fn(&str) -> Option<OsString>) -> Option<PathBuf> {
    if let Some(p) = env("SKEG_CLIENT__CONFIG") {
        return Some(PathBuf::from(p));
    }
    let home = env("HOME").map(PathBuf::from);
    if cfg!(target_os = "macos") {
        return home.map(|h| h.join("Library/Application Support/skeg/client.json"));
    }
    env("XDG_CONFIG_HOME").map(PathBuf::from).or_else(|| home.map(|h| h.join(".config"))).map(|d| d.join("skeg/client.json"))
}

pub(crate) fn check_addr(addr: &str) -> Result<(), CliError> {
    addr.parse::<SocketAddr>().map(drop).map_err(|_| usage(format!("address {addr:?} is not IP:PORT")))
}

fn check_name(name: &str) -> Result<(), CliError> {
    if name.is_empty() || name.len() > 64 || name.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(usage("a profile name is 1-64 bytes with no spaces or control characters"));
    }
    Ok(())
}

impl Profiles {
    fn validate(&self) -> Result<(), CliError> {
        if self.schema_version != 1 {
            return Err(usage(format!("profiles schema {} is not 1", self.schema_version)));
        }
        for (name, p) in &self.profiles {
            check_name(name)?;
            check_addr(&p.addr).map_err(|e| usage(format!("profile {name:?}: {}", e.message)))?;
            if p.protocol != "resp3" {
                return Err(usage(format!("profile {name:?}: protocol {:?}: only resp3 carries a tenant login", p.protocol)));
            }
            if p.connect_timeout_ms == Some(0) || p.timeout_ms == Some(0) {
                return Err(usage(format!("profile {name:?}: a timeout of 0 ms is no timeout")));
            }
        }
        match &self.default {
            Some(d) if !self.profiles.contains_key(d) => Err(usage(format!("the default profile {d:?} is not in the file"))),
            _ => Ok(()),
        }
    }
}

/// The file must be the file itself, and nobody else may change where it
/// points a password file.
fn check_file(path: &Path, m: &std::fs::Metadata) -> Result<(), CliError> {
    use std::os::unix::fs::PermissionsExt;
    if m.file_type().is_symlink() {
        return Err(usage(format!("{} is a symlink; name the profiles file itself", path.display())));
    }
    if !m.is_file() {
        return Err(usage(format!("{} is not a regular file", path.display())));
    }
    if m.permissions().mode() & 0o022 != 0 {
        return Err(usage(format!("{} is writable by others than its owner", path.display())));
    }
    Ok(())
}

/// Read the profiles at `path`; none when there is no file.
///
/// # Errors
///
/// A file that is a link, writable by others, malformed or invalid (usage),
/// or that cannot be read (operational).
pub fn load(path: &Path) -> Result<Profiles, CliError> {
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Profiles { schema_version: 1, ..Profiles::default() }),
        Err(e) => return Err(io_err(path, &e)),
        Ok(m) => check_file(path, &m)?,
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut opts, libc::O_NOFOLLOW);
    let mut file = opts.open(path).map_err(|e| io_err(path, &e))?;
    check_file(path, &file.metadata().map_err(|e| io_err(path, &e))?)?;
    let mut text = String::new();
    file.read_to_string(&mut text).map_err(|e| io_err(path, &e))?;
    let p: Profiles = serde_json::from_str(&text).map_err(|e| usage(format!("{}: {e}", path.display())))?;
    p.validate()?;
    Ok(p)
}

/// Change the profiles at `path` under their lease: read again under it,
/// `change` applied, the result committed as the auth store commits.
///
/// # Errors
///
/// The lease held, the file refused by [`load`], `change`'s error, or the
/// write failing.
pub fn update(path: &Path, change: impl FnOnce(&mut Profiles) -> Result<(), CliError>) -> Result<(), CliError> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir).map_err(|e| io_err(dir, &e))?;
    }
    let _lease = lease(path)?;
    let mut p = load(path)?;
    change(&mut p)?;
    p.validate()?;
    let mut bytes = serde_json::to_vec_pretty(&p).map_err(|e| usage(e.to_string()))?;
    bytes.push(b'\n');
    commit(path, &bytes).map_err(|e| io_err(path, &e))
}

fn lease(path: &Path) -> Result<File, CliError> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut name = path.file_name().ok_or_else(|| usage("the profiles path has no file name"))?.to_owned();
    name.push(".lock");
    let lock = path.with_file_name(name);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&lock)
        .map_err(|e| io_err(&lock, &e))?;
    crate::lock::try_lock(&file, crate::lock::Mode::Exclusive).map_err(|e| io_err(&lock, &e))?;
    Ok(file)
}

/// A new private temporary, synced, renamed over `path`, the directory
/// synced: the auth store's commit (`auth/store.rs`), for a file with no
/// secret in it.
// ponytail: a second copy of that commit; one shared module once a third file needs it.
fn commit(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut name = path.file_name().unwrap_or_default().to_owned();
    name.push(".tmp");
    let tmp = path.with_file_name(name);
    match std::fs::remove_file(&tmp) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let publish = || -> io::Result<()> {
        let mut f = OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)
    };
    if let Err(e) = publish() {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
    File::open(dir)?.sync_all()
}

/// Where a resolved field's value came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    Flag,
    Env,
    Profile,
    Default,
    Unset,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field<T> {
    pub value: Option<T>,
    pub source: Source,
}

/// The connection fields the flags give, unparsed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Flags {
    pub profile: Option<String>,
    pub addr: Option<String>,
    pub user: Option<String>,
    pub password_file: Option<PathBuf>,
    pub connect_timeout_ms: Option<String>,
    pub timeout_ms: Option<String>,
}

/// The connection a command would use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Effective {
    pub profile: Option<String>,
    pub addr: Field<String>,
    pub user: Field<String>,
    pub password_file: Field<PathBuf>,
    pub connect_timeout_ms: Field<u64>,
    pub timeout_ms: Field<u64>,
}

fn pick<T>(flag: Option<T>, env: Option<T>, profile: Option<T>, default: Option<T>) -> Field<T> {
    [(flag, Source::Flag), (env, Source::Env), (profile, Source::Profile), (default, Source::Default)]
        .into_iter()
        .find_map(|(v, s)| v.map(|v| Field { value: Some(v), source: s }))
        .unwrap_or(Field { value: None, source: Source::Unset })
}

fn millis(what: &str, v: Option<String>) -> Result<Option<u64>, CliError> {
    v.map(|s| match s.parse::<u64>() {
        Ok(0) | Err(_) => Err(usage(format!("{what} {s:?} is not a positive number of milliseconds"))),
        Ok(n) => Ok(n),
    })
    .transpose()
}

/// Each connection field from its first source: `flags`, the client
/// environment (`SKEG_CLIENT__*`), the selected profile, the default.
///
/// # Errors
///
/// A profile named and absent, an address that is not `IP:PORT`, or a
/// timeout that is not a positive number (usage).
pub fn resolve(flags: &Flags, env: &dyn Fn(&str) -> Option<OsString>, file: &Profiles) -> Result<Effective, CliError> {
    let var = |k: &str| env(k).map(|v| v.to_string_lossy().into_owned());
    let name = flags.profile.clone().or_else(|| var("SKEG_CLIENT__PROFILE")).or_else(|| file.default.clone());
    let p = match &name {
        Some(n) => Some(file.profiles.get(n).ok_or_else(|| usage(format!("no profile {n:?} in the profiles file")))?),
        None => None,
    };
    let addr = pick(flags.addr.clone(), var("SKEG_CLIENT__ADDR"), p.map(|p| p.addr.clone()), None);
    if let Some(a) = &addr.value {
        check_addr(a)?;
    }
    Ok(Effective {
        profile: name,
        user: pick(flags.user.clone(), var("SKEG_CLIENT__USER"), p.and_then(|p| p.user.clone()), None),
        password_file: pick(flags.password_file.clone(), var("SKEG_CLIENT__PASSWORD_FILE").map(PathBuf::from), p.and_then(|p| p.password_file.clone()), None),
        connect_timeout_ms: pick(
            millis("--connect-timeout", flags.connect_timeout_ms.clone())?,
            millis("SKEG_CLIENT__CONNECT_TIMEOUT_MS", var("SKEG_CLIENT__CONNECT_TIMEOUT_MS"))?,
            p.and_then(|p| p.connect_timeout_ms),
            Some(CONNECT_TIMEOUT_MS),
        ),
        timeout_ms: pick(
            millis("--timeout", flags.timeout_ms.clone())?,
            millis("SKEG_CLIENT__TIMEOUT_MS", var("SKEG_CLIENT__TIMEOUT_MS"))?,
            p.and_then(|p| p.timeout_ms),
            Some(TIMEOUT_MS),
        ),
        addr,
    })
}

/// The profile `add` makes from `flags`.
///
/// # Errors
///
/// No address, or one that is not `IP:PORT`; a timeout that is not positive.
pub fn from_flags(flags: &Flags) -> Result<Profile, CliError> {
    let addr = flags.addr.clone().ok_or_else(|| usage("'profile add' requires --addr"))?;
    check_addr(&addr)?;
    Ok(Profile {
        addr,
        protocol: "resp3".to_owned(),
        user: flags.user.clone(),
        password_file: flags.password_file.clone(),
        connect_timeout_ms: millis("--connect-timeout", flags.connect_timeout_ms.clone())?,
        timeout_ms: millis("--timeout", flags.timeout_ms.clone())?,
    })
}

pub(crate) fn validate_name(name: &str) -> Result<(), CliError> {
    check_name(name)
}

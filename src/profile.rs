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
fn names_once<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<BTreeMap<String, Profile>, D::Error> {
    struct Once;
    impl<'de> serde::de::Visitor<'de> for Once {
        type Value = BTreeMap<String, Profile>;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("a map of profiles")
        }
        fn visit_map<M: serde::de::MapAccess<'de>>(
            self,
            mut m: M,
        ) -> Result<Self::Value, M::Error> {
            let mut out = BTreeMap::new();
            while let Some((name, p)) = m.next_entry::<String, Profile>()? {
                if out.insert(name.clone(), p).is_some() {
                    return Err(serde::de::Error::custom(format!(
                        "profile {name:?} is given twice"
                    )));
                }
            }
            Ok(out)
        }
    }
    d.deserialize_map(Once)
}

fn usage(msg: impl Into<String>) -> CliError {
    CliError {
        code: ErrorCode::Usage,
        message: msg.into(),
        write_outcome: None,
    }
}

fn io_err(path: &Path, e: &io::Error) -> CliError {
    CliError {
        code: ErrorCode::Operational,
        message: format!("{}: {e}", path.display()),
        write_outcome: None,
    }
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
    env("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| home.map(|h| h.join(".config")))
        .map(|d| d.join("skeg/client.json"))
}

pub(crate) fn check_addr(addr: &str) -> Result<(), CliError> {
    addr.parse::<SocketAddr>()
        .map(drop)
        .map_err(|_| usage(format!("address {addr:?} is not IP:PORT")))
}

fn check_name(name: &str) -> Result<(), CliError> {
    if name.is_empty()
        || name.len() > 64
        || name.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(usage(
            "a profile name is 1-64 bytes with no spaces or control characters",
        ));
    }
    Ok(())
}

impl Profiles {
    fn validate(&self) -> Result<(), CliError> {
        if self.schema_version != 1 {
            return Err(usage(format!(
                "profiles schema {} is not 1",
                self.schema_version
            )));
        }
        if self.profiles.len() > MAX_PROFILES {
            return Err(usage(format!(
                "{} profiles: at most {MAX_PROFILES}",
                self.profiles.len()
            )));
        }
        for (name, p) in &self.profiles {
            check_name(name)?;
            check_addr(&p.addr).map_err(|e| usage(format!("profile {name:?}: {}", e.message)))?;
            if p.protocol != "resp3" {
                return Err(usage(format!(
                    "profile {name:?}: protocol {:?}: only resp3 carries a tenant login",
                    p.protocol
                )));
            }
            for t in [p.connect_timeout_ms, p.timeout_ms].into_iter().flatten() {
                check_millis(t).map_err(|m| usage(format!("profile {name:?}: {m}")))?;
            }
        }
        match &self.default {
            Some(d) if !self.profiles.contains_key(d) => Err(usage(format!(
                "the default profile {d:?} is not in the file"
            ))),
            _ => Ok(()),
        }
    }
}

/// What the profiles file may hold: a document of at most this many bytes,
/// with at most [`MAX_PROFILES`] profiles.
pub const MAX_BYTES: usize = 1 << 20;
pub const MAX_PROFILES: usize = 256;

/// Who may have written the profiles file, judged on the descriptor that is
/// read. The file chooses where credentials are sent, so it must be the
/// process user's own, writable by nobody else, with no extended ACL; an ACL
/// that cannot be read is an error, never taken for none. The contract of the
/// engine's configuration loader (`skeg-config`'s `files.rs`, the auto file's
/// owner rule), kept here as a minimal copy: that crate is not one the CLI
/// may depend on.
pub mod trust {
    use std::os::unix::fs::MetadataExt;

    /// A file's permissions and owner, as `fstat` reports them.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Owner {
        pub mode: u32,
        pub uid: u32,
    }

    impl Owner {
        #[must_use]
        pub fn of(meta: &std::fs::Metadata) -> Self {
            Self {
                mode: meta.mode(),
                uid: meta.uid(),
            }
        }
    }

    /// The process the file is read for.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Process {
        pub euid: u32,
    }

    impl Process {
        #[must_use]
        #[allow(unsafe_code)]
        pub fn current() -> Self {
            // SAFETY: geteuid takes no arguments, cannot fail and touches no memory.
            Self {
                euid: unsafe { libc::geteuid() },
            }
        }
    }

    /// Owned by the process user (root by root), writable by nobody else.
    ///
    /// # Errors
    ///
    /// Why the file is refused.
    pub fn profile_file_policy(f: Owner, p: &Process) -> Result<(), String> {
        if f.uid != p.euid {
            return Err(format!(
                "owned by uid {}, not the process user {}",
                f.uid, p.euid
            ));
        }
        if f.mode & 0o022 != 0 {
            return Err(format!(
                "mode {:o}: writable by others than its owner",
                f.mode & 0o7777
            ));
        }
        Ok(())
    }

    /// Whether the opened file carries an extended ACL.
    #[cfg(target_os = "macos")]
    #[allow(unsafe_code)]
    pub fn extended_acl(fd: std::os::fd::RawFd) -> std::io::Result<bool> {
        unsafe extern "C" {
            fn acl_get_fd_np(fd: libc::c_int, ty: libc::c_int) -> *mut libc::c_void;
            fn acl_free(obj: *mut libc::c_void) -> libc::c_int;
        }
        const ACL_TYPE_EXTENDED: libc::c_int = 0x0000_0100;
        // SAFETY: acl_get_fd_np reads the descriptor's ACL into memory it
        // allocates, or returns null and sets errno; a non-null result is
        // freed once with acl_free.
        let acl = unsafe { acl_get_fd_np(fd, ACL_TYPE_EXTENDED) };
        if acl.is_null() {
            let e = std::io::Error::last_os_error();
            return if e.raw_os_error() == Some(libc::ENOENT) {
                Ok(false)
            } else {
                Err(e)
            };
        }
        unsafe { acl_free(acl) };
        Ok(true)
    }

    /// Whether the opened file carries an access ACL beyond its mode. Only
    /// ENODATA is an ACL known to be absent.
    #[cfg(target_os = "linux")]
    #[allow(unsafe_code)]
    pub fn extended_acl(fd: std::os::fd::RawFd) -> std::io::Result<bool> {
        // SAFETY: a size query: a null buffer of length 0, nothing is written.
        let n = unsafe {
            libc::fgetxattr(
                fd,
                c"system.posix_acl_access".as_ptr(),
                std::ptr::null_mut(),
                0,
            )
        };
        if n >= 0 {
            return Ok(true);
        }
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::ENODATA) {
            Ok(false)
        } else {
            Err(e)
        }
    }

    /// Elsewhere an ACL cannot be inspected, so none is assumed absent.
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    pub fn extended_acl(_fd: std::os::fd::RawFd) -> std::io::Result<bool> {
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "ACL inspection is not implemented on this platform",
        ))
    }

    /// What an ACL inspection allows: only a file known to carry none.
    ///
    /// # Errors
    ///
    /// An ACL present, or one that cannot be read.
    pub fn acl_verdict(acl: std::io::Result<bool>) -> Result<(), String> {
        match acl {
            Ok(false) => Ok(()),
            Ok(true) => Err(
                "it carries an extended ACL, which may grant writing beyond its mode: refused"
                    .into(),
            ),
            Err(e) => Err(format!("cannot read its ACL: {e}")),
        }
    }
}

/// Read the profiles at `path`, none when there is no file: one open that
/// neither follows a link nor waits on a FIFO, then every check on that
/// descriptor - a regular file, no extended ACL, the process user's, at most
/// [`MAX_BYTES`] - and the read through it.
///
/// # Errors
///
/// A file refused or invalid (usage), or one that cannot be opened or read
/// (operational).
pub fn load(path: &Path) -> Result<Profiles, CliError> {
    use std::os::fd::AsRawFd;
    let refused = |why: String| usage(format!("{}: {why}", path.display()));
    let mut opts = OpenOptions::new();
    opts.read(true);
    std::os::unix::fs::OpenOptionsExt::custom_flags(
        &mut opts,
        libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY,
    );
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok(Profiles {
                schema_version: 1,
                ..Profiles::default()
            });
        }
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return Err(refused("a symlink; name the profiles file itself".into()));
        }
        Err(e) => return Err(io_err(path, &e)),
    };
    let meta = file.metadata().map_err(|e| io_err(path, &e))?;
    if !meta.is_file() {
        return Err(refused("not a regular file".into()));
    }
    trust::acl_verdict(trust::extended_acl(file.as_raw_fd())).map_err(refused)?;
    trust::profile_file_policy(trust::Owner::of(&meta), &trust::Process::current())
        .map_err(refused)?;
    let mut bytes = Vec::new();
    file.take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| io_err(path, &e))?;
    if bytes.len() > MAX_BYTES {
        return Err(refused(format!("larger than {MAX_BYTES} bytes")));
    }
    let p: Profiles = serde_json::from_slice(&bytes).map_err(|e| refused(e.to_string()))?;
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
pub fn update(
    path: &Path,
    change: impl FnOnce(&mut Profiles) -> Result<(), CliError>,
) -> Result<(), CliError> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir).map_err(|e| io_err(dir, &e))?;
    }
    let _lease = lease(path)?;
    let mut p = load(path)?;
    change(&mut p)?;
    p.validate()?;
    let mut bytes = serde_json::to_vec_pretty(&p).map_err(|e| usage(e.to_string()))?;
    bytes.push(b'\n');
    // The reader's bound, on the bytes that would be written: a file the
    // loader would refuse is never written, and the previous one stays.
    if bytes.len() > MAX_BYTES {
        return Err(usage(format!(
            "{}: the profiles would take {} bytes, more than {MAX_BYTES}",
            path.display(),
            bytes.len()
        )));
    }
    commit(path, &bytes).map_err(|e| io_err(path, &e))
}

fn lease(path: &Path) -> Result<File, CliError> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut name = path
        .file_name()
        .ok_or_else(|| usage("the profiles path has no file name"))?
        .to_owned();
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
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)
    };
    if let Err(e) = publish() {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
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

/// A timeout's bound: positive, at most a day, so a deadline built from it
/// cannot overflow.
pub const MAX_TIMEOUT_MS: u64 = 86_400_000;

fn check_millis(n: u64) -> Result<u64, String> {
    if n == 0 || n > MAX_TIMEOUT_MS {
        return Err(format!("a timeout is 1-{MAX_TIMEOUT_MS} ms, not {n}"));
    }
    Ok(n)
}

/// A field's value as its source gave it, not yet interpreted.
enum Raw<T> {
    Text(String, Source, &'static str),
    Os(OsString, Source, &'static str),
    Typed(T, Source),
}

/// The first source that gives the field, before anything is interpreted:
/// a source that loses is never parsed, so it cannot refuse the winner.
fn first<T>(
    flag: Option<String>,
    flag_name: &'static str,
    env: Option<OsString>,
    var: &'static str,
    profile: Option<T>,
    default: Option<T>,
) -> Option<Raw<T>> {
    flag.map(|v| Raw::Text(v, Source::Flag, flag_name))
        .or_else(|| env.map(|v| Raw::Os(v, Source::Env, var)))
        .or_else(|| profile.map(|v| Raw::Typed(v, Source::Profile)))
        .or_else(|| default.map(|v| Raw::Typed(v, Source::Default)))
}

/// The winning raw value as `T`: text read as UTF-8, named by its source
/// when it is not, then `parse`d.
fn interpret<T>(
    raw: Option<Raw<T>>,
    parse: impl Fn(&str) -> Result<T, String>,
) -> Result<Field<T>, CliError> {
    let text = |v: &str, s, name: &str| {
        parse(v)
            .map(|v| Field {
                value: Some(v),
                source: s,
            })
            .map_err(|m| usage(format!("{name}: {m}")))
    };
    match raw {
        None => Ok(Field {
            value: None,
            source: Source::Unset,
        }),
        Some(Raw::Typed(v, s)) => Ok(Field {
            value: Some(v),
            source: s,
        }),
        Some(Raw::Text(v, s, name)) => text(&v, s, name),
        Some(Raw::Os(v, s, name)) => text(
            v.to_str()
                .ok_or_else(|| usage(format!("{name} is not UTF-8")))?,
            s,
            name,
        ),
    }
}

fn millis_text(v: &str) -> Result<u64, String> {
    check_millis(
        v.parse::<u64>()
            .map_err(|_| format!("{v:?} is not a number of milliseconds"))?,
    )
}

/// Each connection field from its first source: `flags`, the client
/// environment (`SKEG_CLIENT__*`), the selected profile, the default. Only
/// the winning source is interpreted; a path keeps its bytes.
///
/// # Errors
///
/// A profile named and absent; a winning value that is not UTF-8 where text
/// is wanted, an address that is not `IP:PORT`, or a timeout out of range
/// (usage).
pub fn resolve(
    flags: &Flags,
    env: &dyn Fn(&str) -> Option<OsString>,
    file: &Profiles,
) -> Result<Effective, CliError> {
    let name = match (&flags.profile, env("SKEG_CLIENT__PROFILE")) {
        (Some(n), _) => Some(n.clone()),
        (None, Some(v)) => Some(
            v.into_string()
                .map_err(|_| usage("SKEG_CLIENT__PROFILE is not UTF-8"))?,
        ),
        (None, None) => file.default.clone(),
    };
    let p = match &name {
        Some(n) => Some(
            file.profiles
                .get(n)
                .ok_or_else(|| usage(format!("no profile {n:?} in the profiles file")))?,
        ),
        None => None,
    };
    let addr_text = |v: &str| check_addr(v).map(|()| v.to_owned()).map_err(|e| e.message);
    let password_file = match (
        &flags.password_file,
        env("SKEG_CLIENT__PASSWORD_FILE"),
        p.and_then(|p| p.password_file.clone()),
    ) {
        (Some(f), _, _) => Field {
            value: Some(f.clone()),
            source: Source::Flag,
        },
        (None, Some(v), _) => Field {
            value: Some(PathBuf::from(v)),
            source: Source::Env,
        },
        (None, None, Some(f)) => Field {
            value: Some(f),
            source: Source::Profile,
        },
        (None, None, None) => Field {
            value: None,
            source: Source::Unset,
        },
    };
    Ok(Effective {
        addr: interpret(
            first(
                flags.addr.clone(),
                "--addr",
                env("SKEG_CLIENT__ADDR"),
                "SKEG_CLIENT__ADDR",
                p.map(|p| p.addr.clone()),
                None,
            ),
            addr_text,
        )?,
        user: interpret(
            first(
                flags.user.clone(),
                "--user",
                env("SKEG_CLIENT__USER"),
                "SKEG_CLIENT__USER",
                p.and_then(|p| p.user.clone()),
                None,
            ),
            |v| Ok(v.to_owned()),
        )?,
        password_file,
        connect_timeout_ms: interpret(
            first(
                flags.connect_timeout_ms.clone(),
                "--connect-timeout",
                env("SKEG_CLIENT__CONNECT_TIMEOUT_MS"),
                "SKEG_CLIENT__CONNECT_TIMEOUT_MS",
                p.and_then(|p| p.connect_timeout_ms),
                Some(CONNECT_TIMEOUT_MS),
            ),
            millis_text,
        )?,
        timeout_ms: interpret(
            first(
                flags.timeout_ms.clone(),
                "--timeout",
                env("SKEG_CLIENT__TIMEOUT_MS"),
                "SKEG_CLIENT__TIMEOUT_MS",
                p.and_then(|p| p.timeout_ms),
                Some(TIMEOUT_MS),
            ),
            millis_text,
        )?,
        profile: name,
    })
}

fn millis(what: &str, v: Option<String>) -> Result<Option<u64>, CliError> {
    v.map(|s| millis_text(&s).map_err(|m| usage(format!("{what}: {m}"))))
        .transpose()
}

/// The profile `add` makes from `flags`.
///
/// # Errors
///
/// No address, or one that is not `IP:PORT`; a timeout that is not positive.
pub fn from_flags(flags: &Flags) -> Result<Profile, CliError> {
    let addr = flags
        .addr
        .clone()
        .ok_or_else(|| usage("'profile add' requires --addr"))?;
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

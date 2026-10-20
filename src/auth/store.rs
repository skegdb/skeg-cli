//! The auth store operations, offline: the server must be stopped, and reads
//! the new store at its next start.
//!
//! Hashing, the record codec and the save are `skeg-tenant`'s. The CLI adds
//! what an operator needs around them: an exclusive lock between CLI
//! writers, a strict read that refuses what the library's lenient open would
//! silently collapse (a user recorded twice, bytes after the last record), a
//! file-mode check, and a sync of the directory after the save.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use skeg_tenant::TenantId;
use skeg_tenant::auth::{Argon2Params, AuthStore, PasswordHash, hash_password_with};

use crate::args::Argon2Args;

const MAGIC: &[u8; 8] = b"SKEGAUTH";
const VERSION: u32 = 1;
const MAX_NAME: usize = 255;

/// One login: never its hash.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Login {
    pub user: String,
    /// The tenant id, hex: names are hashed into ids and cannot be recovered.
    pub tenant: String,
}

fn err(kind: io::ErrorKind, msg: impl Into<String>) -> io::Error {
    io::Error::new(kind, msg.into())
}

/// Create the store with its first login: `admin_user` in `admin_tenant`.
/// The admin role is the server's `--admin-tenant` flag, not the store's.
///
/// # Errors
///
/// The store exists, a name or the cost is invalid, or the save fails.
pub fn init(store: &Path, admin_user: &str, admin_tenant: &str, password: &[u8], cost: &Argon2Args) -> io::Result<()> {
    check_name("user", admin_user)?;
    let tenant = tenant_id(admin_tenant)?;
    let params = params(cost)?;
    let _lock = lock(store)?;
    if inspect_file(store)?.is_some() {
        return Err(err(io::ErrorKind::AlreadyExists, format!("{} exists: init never overwrites a store", store.display())));
    }
    let mut s = AuthStore::open(store).map_err(lib)?;
    s.insert(admin_user, tenant, hash(password, params)?).map_err(lib)?;
    commit(&s)
}

/// Add `user` in `tenant`.
///
/// # Errors
///
/// No store, a damaged store, the user exists, or the save fails.
pub fn create(store: &Path, user: &str, tenant: &str, password: &[u8], cost: &Argon2Args) -> io::Result<()> {
    check_name("user", user)?;
    let tenant = tenant_id(tenant)?;
    let params = params(cost)?;
    require(store)?;
    let _lock = lock(store)?;
    let (mut s, _) = load(store)?;
    if s.get(user).is_some() {
        return Err(err(io::ErrorKind::AlreadyExists, format!("user {user:?} exists: use 'auth user passwd'")));
    }
    s.insert(user, tenant, hash(password, params)?).map_err(lib)?;
    commit(&s)
}

/// Replace `user`'s password, keeping its tenant.
///
/// # Errors
///
/// No store, a damaged store, no such user, or the save fails.
pub fn passwd(store: &Path, user: &str, password: &[u8], cost: &Argon2Args) -> io::Result<()> {
    let params = params(cost)?;
    require(store)?;
    let _lock = lock(store)?;
    let (mut s, _) = load(store)?;
    let tenant = s.get(user).map(|r| r.tenant).ok_or_else(|| no_user(user))?;
    s.upsert(user, tenant, hash(password, params)?).map_err(lib)?;
    commit(&s)
}

/// Remove `user`.
///
/// # Errors
///
/// No store, a damaged store, no such user, or the save fails.
pub fn delete(store: &Path, user: &str) -> io::Result<()> {
    require(store)?;
    let _lock = lock(store)?;
    let (mut s, _) = load(store)?;
    s.remove(user).ok_or_else(|| no_user(user))?;
    commit(&s)
}

/// The logins, sorted by user; only `tenant`'s when given.
///
/// # Errors
///
/// No store or a damaged one. Nothing is created.
pub fn list(store: &Path, tenant: Option<&str>) -> io::Result<Vec<Login>> {
    let want = tenant.map(tenant_id).transpose()?;
    let (_, mut logins) = load(store)?;
    if let Some(t) = want {
        let t = t.to_string();
        logins.retain(|l| l.tenant == t);
    }
    Ok(logins)
}

/// Check the store without changing it: file type and mode, every record's
/// checksum and shape, no user twice, no tenant zero, nothing after the
/// last record, and agreement with the library's own read. Returns
/// `(users, tenants)`.
///
/// # Errors
///
/// The first problem found. Nothing is created.
pub fn verify(store: &Path) -> io::Result<(usize, usize)> {
    let (_, logins) = load(store)?;
    let mut tenants: Vec<&str> = logins.iter().map(|l| l.tenant.as_str()).collect();
    tenants.sort_unstable();
    tenants.dedup();
    Ok((logins.len(), tenants.len()))
}

/// A missing store is refused before the lock file is created beside it.
fn require(store: &Path) -> io::Result<()> {
    match inspect_file(store)? {
        Some(_) => Ok(()),
        None => Err(no_store(store)),
    }
}

fn no_store(path: &Path) -> io::Error {
    err(io::ErrorKind::NotFound, format!("no auth store at {}; create it with 'auth init'", path.display()))
}

fn no_user(user: &str) -> io::Error {
    err(io::ErrorKind::NotFound, format!("no user {user:?} in the store"))
}

fn lib(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

fn check_name(what: &str, name: &str) -> io::Result<()> {
    let ok = !name.is_empty() && name.len() <= MAX_NAME && !name.chars().any(|c| c.is_control() || c.is_whitespace());
    if ok {
        Ok(())
    } else {
        Err(err(io::ErrorKind::InvalidInput, format!("a {what} name is 1-{MAX_NAME} bytes with no spaces or control characters")))
    }
}

fn tenant_id(name: &str) -> io::Result<TenantId> {
    check_name("tenant", name)?;
    let id = TenantId::from_name(name);
    if id.is_zero() {
        return Err(err(io::ErrorKind::InvalidInput, "that tenant name hashes to id zero, which no tenant may have"));
    }
    Ok(id)
}

/// The Argon2id cost: each value given, else the library's default.
fn params(cost: &Argon2Args) -> io::Result<Argon2Params> {
    let d = PasswordHash::default_cost();
    Argon2Params::new(
        cost.memory_kib.unwrap_or(d.m_cost()),
        cost.iterations.unwrap_or(d.t_cost()),
        cost.parallelism.unwrap_or(d.p_cost()),
        None,
    )
    .map_err(|e| err(io::ErrorKind::InvalidInput, format!("invalid Argon2 cost: {e}")))
}

fn hash(password: &[u8], params: Argon2Params) -> io::Result<PasswordHash> {
    hash_password_with(password, params).map_err(lib)
}

/// `Ok(None)` when nothing is at `path`; an error for a link, a non-file or
/// a file others can read or write.
fn inspect_file(path: &Path) -> io::Result<Option<std::fs::Metadata>> {
    let m = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    if m.file_type().is_symlink() {
        return Err(err(io::ErrorKind::InvalidInput, format!("{} is a symlink; name the store itself", path.display())));
    }
    if !m.is_file() {
        return Err(err(io::ErrorKind::InvalidInput, format!("{} is not a regular file", path.display())));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = m.permissions().mode() & 0o7777;
        if mode & 0o077 != 0 {
            return Err(err(
                io::ErrorKind::PermissionDenied,
                format!("{} has mode {mode:04o}: an auth store must be private to its owner (0600)", path.display()),
            ));
        }
    }
    Ok(Some(m))
}

/// Read the store strictly, and the library's view of the same bytes.
fn load(path: &Path) -> io::Result<(AuthStore, Vec<Login>)> {
    if inspect_file(path)?.is_none() {
        return Err(no_store(path));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts.open(path)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    let records = decode(&bytes).map_err(|why| err(io::ErrorKind::InvalidData, format!("{}: {why}", path.display())))?;
    file.seek(SeekFrom::Start(0))?;
    let store = AuthStore::read_open(path, &mut file).map_err(|e| err(io::ErrorKind::InvalidData, format!("{}: {e}", path.display())))?;
    let agrees = store.len() == records.len()
        && records.iter().all(|(user, tenant, hash)| {
            store.get(user).is_some_and(|r| r.tenant == *tenant && r.hash.0 == *hash)
        });
    if !agrees {
        return Err(err(io::ErrorKind::InvalidData, format!("{}: the library reads these bytes differently", path.display())));
    }
    let mut logins: Vec<Login> =
        records.into_iter().map(|(user, tenant, _)| Login { user, tenant: tenant.to_string() }).collect();
    logins.sort_by(|a, b| a.user.cmp(&b.user));
    Ok((store, logins))
}

/// The v1 records, `(user, tenant, hash)`: `[SKEGAUTH][u32 version][u32 n]`
/// then per record `[crc32c][tenant 16][u32 user_len][u32 hash_len][user][hash]`,
/// the checksum over everything after it.
pub(crate) fn decode(bytes: &[u8]) -> Result<Vec<(String, TenantId, String)>, String> {
    let u32_at = |off: usize| -> Option<u32> { Some(u32::from_le_bytes(bytes.get(off..off.checked_add(4)?)?.try_into().ok()?)) };
    if bytes.get(..8) != Some(MAGIC.as_slice()) {
        return Err("not an auth store (bad magic)".to_owned());
    }
    let version = u32_at(8).ok_or("truncated header")?;
    if version != VERSION {
        return Err(format!("unsupported store version {version}"));
    }
    let n = u32_at(12).ok_or("truncated header")? as usize;
    // The smallest record is 28 bytes: a count past that cannot be real.
    if n > (bytes.len() - 16) / 28 {
        return Err(format!("{n} records cannot fit in {} bytes", bytes.len()));
    }
    let mut out: Vec<(String, TenantId, String)> = Vec::with_capacity(n);
    let mut off = 16usize;
    for i in 0..n {
        let crc = u32_at(off).ok_or(format!("record {i} truncated"))?;
        let body = off + 4;
        let tenant: [u8; 16] = bytes.get(body..body + 16).ok_or(format!("record {i} truncated"))?.try_into().unwrap_or([0; 16]);
        let user_len = u32_at(body + 16).ok_or(format!("record {i} truncated"))? as usize;
        let hash_len = u32_at(body + 20).ok_or(format!("record {i} truncated"))? as usize;
        let user_at = body + 24;
        let end = user_at.checked_add(user_len).and_then(|e| e.checked_add(hash_len)).filter(|&e| e <= bytes.len());
        let end = end.ok_or(format!("record {i} truncated"))?;
        if crc32c::crc32c(&bytes[body..end]) != crc {
            return Err(format!("record {i}: checksum mismatch"));
        }
        let user = std::str::from_utf8(&bytes[user_at..user_at + user_len]).map_err(|_| format!("record {i}: user is not UTF-8"))?;
        let hash = std::str::from_utf8(&bytes[user_at + user_len..end]).map_err(|_| format!("record {i}: hash is not UTF-8"))?;
        let tenant = TenantId::from_bytes(tenant);
        if tenant.is_zero() {
            return Err(format!("record {i}: user {user:?} has tenant id zero"));
        }
        if out.iter().any(|(u, _, _)| u == user) {
            return Err(format!("user {user:?} is recorded twice; the server keeps only one of them"));
        }
        out.push((user.to_owned(), tenant, hash.to_owned()));
        off = end;
    }
    if off != bytes.len() {
        return Err(format!("{} bytes after the last record", bytes.len() - off));
    }
    Ok(out)
}

/// Exclusive, non-blocking: one CLI writer at a time. The lock is on a
/// sibling file, since the save replaces the store's inode.
fn lock(store: &Path) -> io::Result<File> {
    let mut name = store.file_name().ok_or_else(|| err(io::ErrorKind::InvalidInput, "the store path has no file name"))?.to_owned();
    name.push(".lock");
    let path: PathBuf = store.with_file_name(name);
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(&path)?;
    flock_exclusive(&file).map_err(|e| {
        if e.kind() == io::ErrorKind::WouldBlock {
            err(io::ErrorKind::WouldBlock, format!("{} is held by another skeg-cli auth command", path.display()))
        } else {
            e
        }
    })?;
    Ok(file)
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn flock_exclusive(file: &File) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    // SAFETY: flock(2) takes no pointers; the descriptor is open for the call.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(unix))]
fn flock_exclusive(_: &File) -> io::Result<()> {
    Ok(())
}

/// Save, then make the rename durable.
fn commit(s: &AuthStore) -> io::Result<()> {
    s.save().map_err(|e| io::Error::other(format!("not saved: {e}; the previous store is still in place")))?;
    let dir = match s.path().parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    File::open(&dir).and_then(|d| d.sync_all()).map_err(|e| {
        io::Error::other(format!(
            "saved, but {} could not be synced ({e}): a crash now may bring the previous store back",
            dir.display()
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(user: &str, tenant: [u8; 16], hash: &str) -> Vec<u8> {
        let mut body = tenant.to_vec();
        body.extend_from_slice(&u32::try_from(user.len()).unwrap().to_le_bytes());
        body.extend_from_slice(&u32::try_from(hash.len()).unwrap().to_le_bytes());
        body.extend_from_slice(user.as_bytes());
        body.extend_from_slice(hash.as_bytes());
        let mut out = crc32c::crc32c(&body).to_le_bytes().to_vec();
        out.extend(body);
        out
    }

    fn file(records: &[Vec<u8>]) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        out.extend_from_slice(&VERSION.to_le_bytes());
        out.extend_from_slice(&u32::try_from(records.len()).unwrap().to_le_bytes());
        for r in records {
            out.extend_from_slice(r);
        }
        out
    }

    #[test]
    fn decode_reads_records_and_refuses_what_open_would_collapse() {
        let a = record("alice", [1; 16], "h1");
        let b = record("bob", [2; 16], "h2");
        let ok = decode(&file(&[a.clone(), b.clone()])).unwrap();
        assert_eq!(ok.len(), 2);
        assert_eq!(ok[1].0, "bob");

        let dup = decode(&file(&[a.clone(), record("alice", [3; 16], "h3")])).unwrap_err();
        assert!(dup.contains("recorded twice"), "{dup}");
        let mut trailing = file(std::slice::from_ref(&a));
        trailing.push(0);
        assert!(decode(&trailing).unwrap_err().contains("after the last record"));
        assert!(decode(&file(&[record("z", [0; 16], "h")])).unwrap_err().contains("tenant id zero"));
        let mut flipped = file(&[b]);
        let last = flipped.len() - 1;
        flipped[last] ^= 1;
        assert!(decode(&flipped).unwrap_err().contains("checksum"));
    }

    #[test]
    fn decode_never_panics_on_short_or_huge_headers() {
        let full = file(&[record("alice", [1; 16], "hash")]);
        for cut in 0..full.len() {
            assert!(decode(&full[..cut]).is_err(), "cut {cut}");
        }
        let mut huge = file(&[]);
        huge[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(decode(&huge).unwrap_err().contains("cannot fit"));
        let mut long_user = file(&[record("a", [1; 16], "h")]);
        long_user[16 + 4 + 16..16 + 4 + 16 + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(decode(&long_user).is_err());
    }
}

//! `backup create` and `backup restore`: a stopped store to a bundle and
//! back, through [`write_bundle`] and [`extract`].
//!
//! Create holds the shared lock skeg takes on every shard, so no writer can
//! run meanwhile, and refuses a store whose lock file is missing rather than
//! creating one. Every file is hashed, then copied and hashed again by the
//! writer: a file that changed in between fails the bundle. The bundle is
//! written to a private temporary file, verified, and published without
//! overwriting.
//!
//! Restore verifies the bundle and the server binary before writing, extracts
//! into a private staging directory beside the target, checks every byte
//! again, opens the staged store with a read-only server, and only then
//! publishes it under the new name.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

use super::manifest::{AUTH_QUOTAS, AUTH_STORE};
use super::{
    BackupError, DirEntry, FileEntry, Limits, Manifest, Platform, SCHEMA, Scope, ServerIdentity,
    Sink, extract, verify, write_bundle,
};
use crate::lock::{Mode, try_lock};
use crate::server::{Server, ServerSpec};

/// What `create` copies besides the data.
#[derive(Debug, Clone)]
pub enum AuthChoice {
    /// This auth store, and its `.quotas` sidecar when present.
    Store(PathBuf),
    /// A data-only bundle.
    Without,
}

#[derive(Debug, Clone)]
pub struct CreateOptions {
    pub data_dir: PathBuf,
    pub output: PathBuf,
    pub auth: AuthChoice,
    pub server: ServerSpec,
}

#[derive(Debug, Clone)]
pub struct RestoreOptions {
    pub bundle: PathBuf,
    pub data_dir: PathBuf,
    /// Where the bundle's auth store goes; required for a full bundle,
    /// refused for a data-only one.
    pub auth_store: Option<PathBuf>,
    pub server: ServerSpec,
}

/// What was written or restored.
#[derive(Debug, Clone)]
pub struct Report {
    pub shards: u32,
    pub files: u64,
    pub data_bytes: u64,
    pub bundle_sha256: String,
    pub scope: Scope,
}

fn err(kind: io::ErrorKind, msg: impl Into<String>) -> io::Error {
    io::Error::new(kind, msg.into())
}

fn bundle_err(e: BackupError) -> io::Error {
    match e {
        BackupError::Io(e) => e,
        other => err(io::ErrorKind::InvalidData, other.to_string()),
    }
}

fn absent(path: &Path, what: &str) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
        Ok(_) => Err(err(
            io::ErrorKind::AlreadyExists,
            format!("{what} {} exists: it is never overwritten", path.display()),
        )),
    }
}

/// `dir`'s parent, `.` for a bare name.
fn parent(path: &Path) -> PathBuf {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

/// A hidden sibling of `path` that only this process uses.
fn sibling(path: &Path, tag: &str) -> io::Result<PathBuf> {
    let name = path.file_name().ok_or_else(|| {
        err(
            io::ErrorKind::InvalidInput,
            format!("{} has no file name", path.display()),
        )
    })?;
    Ok(parent(path).join(format!(
        ".{}.{tag}-{}",
        name.to_string_lossy(),
        std::process::id()
    )))
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

/// `rename(2)` that fails with `AlreadyExists` instead of replacing `to`,
/// even an empty directory created after the last check.
#[cfg(any(target_os = "linux", target_os = "macos"))]
#[allow(unsafe_code)]
fn rename_noreplace(from: &Path, to: &Path) -> io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c = |p: &Path| {
        CString::new(p.as_os_str().as_bytes())
            .map_err(|_| err(io::ErrorKind::InvalidInput, "path holds a NUL byte"))
    };
    let (f, t) = (c(from)?, c(to)?);
    // SAFETY: both pointers are NUL-terminated strings alive for the call.
    #[cfg(target_os = "linux")]
    let r = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            f.as_ptr(),
            libc::AT_FDCWD,
            t.as_ptr(),
            libc::RENAME_NOREPLACE,
        )
    };
    // SAFETY: as above.
    #[cfg(target_os = "macos")]
    let r = unsafe { libc::renamex_np(f.as_ptr(), t.as_ptr(), libc::RENAME_EXCL) };
    if r == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Elsewhere: refused if `to` exists now; a directory created in the last
/// instant can still be replaced.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn rename_noreplace(from: &Path, to: &Path) -> io::Result<()> {
    absent(to, "target")?;
    fs::rename(from, to)
}

#[cfg(unix)]
fn mode_of(m: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    m.permissions().mode() & 0o777
}

#[cfg(not(unix))]
fn mode_of(_: &fs::Metadata) -> u32 {
    0o600
}

fn open_nofollow(path: &Path) -> io::Result<File> {
    let mut o = OpenOptions::new();
    o.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.custom_flags(libc::O_NOFOLLOW);
    }
    o.open(path)
}

fn sha256_file(path: &Path) -> io::Result<(String, u64)> {
    let mut f = BufReader::new(open_nofollow(path)?);
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut n = 0u64;
    loop {
        let k = f.read(&mut buf)?;
        if k == 0 {
            break;
        }
        h.update(&buf[..k]);
        n += k as u64;
    }
    Ok((h.finalize().iter().map(|b| format!("{b:02x}")).collect(), n))
}

/// The server binary's identity: its `--version` and the SHA-256 of its bytes.
fn server_identity(spec: &ServerSpec) -> io::Result<ServerIdentity> {
    let bin = crate::server::resolve(&spec.bin)?;
    let out = std::process::Command::new(&bin)
        .arg("--version")
        .stdin(std::process::Stdio::null())
        .output()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let version = text
        .trim()
        .strip_prefix("skeg ")
        .unwrap_or_default()
        .to_owned();
    if !out.status.success() || !crate::server::supported(&version) {
        return Err(err(
            io::ErrorKind::InvalidInput,
            format!(
                "{} is not a skeg {}x binary ({:?})",
                bin.display(),
                crate::server::SERVER_SERIES,
                text.trim()
            ),
        ));
    }
    Ok(ServerIdentity {
        version,
        sha256: sha256_file(&bin)?.0,
    })
}

/// Shared locks on every `shard-N/.skeg.lock`, held by the returned files.
fn lock_shards(data_dir: &Path) -> io::Result<(u32, Vec<File>)> {
    let mut shards: Vec<(u32, PathBuf)> = Vec::new();
    for e in fs::read_dir(data_dir)? {
        let e = e?;
        let name = e.file_name().to_string_lossy().into_owned();
        if let Some(n) = name
            .strip_prefix("shard-")
            .and_then(|n| n.parse::<u32>().ok())
            && e.file_type()?.is_dir()
        {
            shards.push((n, e.path()));
        }
    }
    if shards.is_empty() {
        return Err(err(
            io::ErrorKind::InvalidInput,
            format!(
                "{} has no shard-N directory: not a skeg store",
                data_dir.display()
            ),
        ));
    }
    shards.sort();
    let mut held = Vec::with_capacity(shards.len());
    for (_, dir) in &shards {
        let path = dir.join(".skeg.lock");
        let f = open_nofollow(&path).map_err(|e| {
            err(
                e.kind(),
                format!(
                    "{}: {e}; a store skeg opened always has one, so this is not one to copy",
                    path.display()
                ),
            )
        })?;
        try_lock(&f, Mode::Shared).map_err(|e| {
            if e.kind() == io::ErrorKind::WouldBlock {
                err(
                    io::ErrorKind::WouldBlock,
                    format!(
                        "{} is open for writing: stop its server first",
                        dir.display()
                    ),
                )
            } else {
                e
            }
        })?;
        held.push(f);
    }
    Ok((
        u32::try_from(shards.len())
            .map_err(|_| err(io::ErrorKind::InvalidData, "too many shards"))?,
        held,
    ))
}

/// Every directory and regular file under `root`, as bundle paths under
/// `prefix`, with the source path of each file. Links and special files are
/// refused.
fn inventory(
    root: &Path,
    prefix: &str,
    dirs: &mut Vec<DirEntry>,
    files: &mut Vec<(FileEntry, PathBuf)>,
) -> io::Result<()> {
    dirs.push(DirEntry {
        path: prefix.to_owned(),
        mode: mode_of(&fs::symlink_metadata(root)?),
    });
    let mut stack = vec![(root.to_path_buf(), prefix.to_owned())];
    while let Some((dir, rel)) = stack.pop() {
        for e in fs::read_dir(&dir)? {
            let e = e?;
            let name = e
                .file_name()
                .into_string()
                .map_err(|n| err(io::ErrorKind::InvalidData, format!("{n:?} is not UTF-8")))?;
            let path = e.path();
            let m = fs::symlink_metadata(&path)?;
            let bundle_path = format!("{rel}/{name}");
            if m.is_dir() {
                dirs.push(DirEntry {
                    path: bundle_path.clone(),
                    mode: mode_of(&m),
                });
                stack.push((path, bundle_path));
            } else if m.is_file() {
                let (sha256, size) = sha256_file(&path)?;
                files.push((
                    FileEntry {
                        path: bundle_path,
                        size,
                        mode: mode_of(&m),
                        sha256,
                    },
                    path,
                ));
            } else {
                return Err(err(
                    io::ErrorKind::InvalidData,
                    format!("{} is a link or a special file: not copied", path.display()),
                ));
            }
        }
    }
    Ok(())
}

/// Write a bundle of the stopped store at `o.data_dir` to `o.output`.
///
/// # Errors
///
/// The output exists, a shard is open for writing or has no lock file, the
/// auth store fails `auth verify`, a file changes during the copy, or any I/O
/// error. No output is left behind except a temporary file whose removal
/// failed, which the error names.
pub fn create(o: &CreateOptions) -> io::Result<Report> {
    absent(&o.output, "output")?;
    let server = server_identity(&o.server)?;
    let (shards, _held) = lock_shards(&o.data_dir)?;
    let _auth_lock = match &o.auth {
        AuthChoice::Store(p) => {
            crate::auth::store::verify(p)?;
            Some(crate::auth::store::lock(p)?)
        }
        AuthChoice::Without => None,
    };

    let mut dirs = Vec::new();
    let mut files = Vec::new();
    inventory(&o.data_dir, "data", &mut dirs, &mut files)?;
    let scope = match &o.auth {
        AuthChoice::Store(p) => {
            dirs.push(DirEntry {
                path: "auth".to_owned(),
                mode: 0o700,
            });
            let mut quotas = p.as_os_str().to_owned();
            quotas.push(".quotas");
            for (src, path) in [
                (p.clone(), AUTH_STORE),
                (PathBuf::from(quotas), AUTH_QUOTAS),
            ] {
                let m = match fs::symlink_metadata(&src) {
                    Err(e) if e.kind() == io::ErrorKind::NotFound && path == AUTH_QUOTAS => {
                        continue;
                    }
                    other => other?,
                };
                if !m.is_file() || mode_of(&m) & 0o077 != 0 {
                    return Err(err(
                        io::ErrorKind::PermissionDenied,
                        format!(
                            "{} must be a regular file private to its owner",
                            src.display()
                        ),
                    ));
                }
                let (sha256, size) = sha256_file(&src)?;
                files.push((
                    FileEntry {
                        path: path.to_owned(),
                        size,
                        mode: mode_of(&m),
                        sha256,
                    },
                    src,
                ));
            }
            Scope::Full
        }
        AuthChoice::Without => Scope::DataOnly,
    };
    dirs.sort_by(|a, b| a.path.cmp(&b.path));
    files.sort_by(|a, b| a.0.path.cmp(&b.0.path));
    let manifest = Manifest {
        schema: SCHEMA.to_owned(),
        created_unix_secs: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs()),
        platform: Platform {
            os: std::env::consts::OS.to_owned(),
            arch: std::env::consts::ARCH.to_owned(),
        },
        server,
        source_sha: None,
        shards,
        scope,
        dirs,
        files: files.iter().map(|(f, _)| f.clone()).collect(),
    };
    let sources: std::collections::HashMap<&str, &Path> = files
        .iter()
        .map(|(f, p)| (f.path.as_str(), p.as_path()))
        .collect();

    let tmp = sibling(&o.output, "tmp")?;
    let result = (|| -> io::Result<super::VerifiedManifest> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(&tmp)?;
        let out = write_bundle(BufWriter::new(file), &manifest, &Limits::default(), |f| {
            let src = sources
                .get(f.path.as_str())
                .ok_or_else(|| err(io::ErrorKind::NotFound, f.path.clone()))?;
            open_nofollow(src).map(BufReader::new)
        })
        .map_err(bundle_err)?;
        let file = out.into_inner().map_err(io::IntoInnerError::into_error)?;
        file.sync_all()?;
        let checked =
            verify(BufReader::new(File::open(&tmp)?), &Limits::default()).map_err(bundle_err)?;
        fs::hard_link(&tmp, &o.output)?;
        Ok(checked)
    })();
    let cleanup = fs::remove_file(&tmp);
    let checked = result?;
    sync_dir(&parent(&o.output))?;
    cleanup.map_err(|e| {
        err(
            e.kind(),
            format!(
                "bundle published, but {} could not be removed: {e}",
                tmp.display()
            ),
        )
    })?;
    Ok(Report {
        shards,
        files: checked.files_verified,
        data_bytes: checked.data_bytes_verified,
        bundle_sha256: checked.bundle_sha256,
        scope,
    })
}

/// Writes each entry under a staging root: `data/...` below `data`, the auth
/// files to their own staging names. Files are created new, never followed.
struct Staging {
    data: PathBuf,
    auth: Option<(PathBuf, PathBuf)>,
}

impl Staging {
    fn target(&self, bundle_path: &str) -> io::Result<PathBuf> {
        if let Some(rest) = bundle_path.strip_prefix("data") {
            return Ok(self.data.join(rest.trim_start_matches('/')));
        }
        match (&self.auth, bundle_path) {
            (Some((store, _)), AUTH_STORE) => Ok(store.clone()),
            (Some((_, quotas)), AUTH_QUOTAS) => Ok(quotas.clone()),
            _ => Err(err(
                io::ErrorKind::InvalidData,
                format!("nowhere to restore {bundle_path}"),
            )),
        }
    }
}

impl Sink for Staging {
    fn manifest(&mut self, _: &Manifest) -> io::Result<()> {
        Ok(())
    }

    fn dir(&mut self, d: &DirEntry) -> io::Result<()> {
        if d.path == "data" || d.path == "auth" {
            return Ok(());
        }
        let mut b = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            b.mode(0o700);
        }
        b.create(self.target(&d.path)?)
    }

    fn file(&mut self, f: &FileEntry) -> io::Result<Box<dyn Write + '_>> {
        let mut o = OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        Ok(Box::new(Sparse {
            file: o.open(self.target(&f.path)?)?,
            len: 0,
        }))
    }
}

/// Writes a file leaving zero blocks as holes, as the server's preallocated
/// segments were: a restored store takes the room the original did.
struct Sparse {
    file: File,
    len: u64,
}

impl Write for Sparse {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        use std::io::{Seek, SeekFrom};
        if buf.iter().any(|&b| b != 0) {
            self.file.seek(SeekFrom::Start(self.len))?;
            self.file.write_all(buf)?;
        }
        self.len += buf.len() as u64;
        Ok(buf.len())
    }

    /// The length is set here, so a file ending in zeros is whole.
    fn flush(&mut self) -> io::Result<()> {
        self.file.set_len(self.len)
    }
}

/// Restore the bundle at `o.bundle` into the new `o.data_dir` (and auth
/// store).
///
/// # Errors
///
/// A target exists, the bundle fails verification, the server binary is not
/// the one the bundle was made with, the staged store does not open, or any
/// I/O error. Nothing is published unless every check passed; the staging
/// directory is removed on failure.
pub fn restore(o: &RestoreOptions) -> io::Result<Report> {
    absent(&o.data_dir, "data directory")?;
    if let Some(a) = &o.auth_store {
        absent(a, "auth store")?;
    }
    let checked =
        verify(BufReader::new(File::open(&o.bundle)?), &Limits::default()).map_err(bundle_err)?;
    let m = &checked.manifest;
    match (m.scope, &o.auth_store) {
        (Scope::Full, None) => {
            return Err(err(
                io::ErrorKind::InvalidInput,
                "a full bundle needs --auth-store for its logins",
            ));
        }
        (Scope::DataOnly, Some(_)) => {
            return Err(err(
                io::ErrorKind::InvalidInput,
                "a data-only bundle has no auth store to restore",
            ));
        }
        _ => {}
    }
    let here = server_identity(&o.server)?;
    if here != m.server {
        return Err(err(
            io::ErrorKind::InvalidInput,
            format!(
                "the bundle was made with skeg {} (sha256 {}); {} is skeg {} (sha256 {}): restore with the same binary",
                m.server.version,
                m.server.sha256,
                o.server.bin.display(),
                here.version,
                here.sha256
            ),
        ));
    }

    let stage = sibling(&o.data_dir, "restore")?;
    let mut b = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(&stage)?;
    let auth = o.auth_store.as_ref().map(|a| -> io::Result<_> {
        let mut q = a.as_os_str().to_owned();
        q.push(".quotas");
        Ok((
            sibling(a, "restore")?,
            sibling(&PathBuf::from(q), "restore")?,
        ))
    });
    let auth = auth.transpose()?;
    let staging = Staging {
        data: stage.join("data"),
        auth: auth.clone(),
    };
    let cleanup = || {
        let _ = fs::remove_dir_all(&stage);
        if let Some((s, q)) = &auth {
            let _ = fs::remove_file(s);
            let _ = fs::remove_file(q);
        }
    };
    let result = (|| -> io::Result<Report> {
        let mut staging = staging;
        let mut b = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            b.mode(0o700);
        }
        b.create(&staging.data)?;
        let again = extract(
            BufReader::new(File::open(&o.bundle)?),
            &Limits::default(),
            &mut staging,
        )
        .map_err(bundle_err)?;
        if again.bundle_sha256 != checked.bundle_sha256 {
            return Err(err(
                io::ErrorKind::InvalidData,
                "the bundle changed between its two reads",
            ));
        }
        finish_modes(&staging, &again.manifest)?;
        // The staged store must open, read-only, with the bundle's own binary.
        let srv = Server::start(&o.server, &staging.data, true)?;
        srv.stop()?;
        if let Some((store, _)) = &staging.auth {
            crate::auth::store::verify(store)?;
        }
        absent(&o.data_dir, "data directory")?;
        rename_noreplace(&staging.data, &o.data_dir)?;
        if let (Some((store, quotas)), Some(target)) = (&staging.auth, &o.auth_store) {
            fs::hard_link(store, target)?;
            if fs::symlink_metadata(quotas).is_ok() {
                let mut q = target.as_os_str().to_owned();
                q.push(".quotas");
                fs::hard_link(quotas, PathBuf::from(q))?;
            }
            sync_dir(&parent(target))?;
        }
        sync_dir(&parent(&o.data_dir))?;
        Ok(Report {
            shards: again.manifest.shards,
            files: again.files_verified,
            data_bytes: again.data_bytes_verified,
            bundle_sha256: again.bundle_sha256,
            scope: again.manifest.scope,
        })
    })();
    cleanup();
    result
}

/// Every restored file synced and given its declared mode, then every
/// directory, deepest first.
fn finish_modes(staging: &Staging, m: &Manifest) -> io::Result<()> {
    for f in &m.files {
        let p = staging.target(&f.path)?;
        File::open(&p)?.sync_all()?;
        set_mode(&p, f.mode)?;
    }
    let mut dirs: Vec<&DirEntry> = m.dirs.iter().filter(|d| d.path != "auth").collect();
    dirs.sort_by_key(|d| std::cmp::Reverse(d.path.matches('/').count()));
    for d in dirs {
        let p = staging.target(&d.path)?;
        sync_dir(&p)?;
        set_mode(&p, d.mode)?;
    }
    Ok(())
}

#[cfg(unix)]
fn set_mode(p: &Path, mode: u32) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(p, fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
fn set_mode(_: &Path, _: u32) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publish_never_replaces_an_empty_directory() {
        let t = tempfile::tempdir().unwrap();
        let (from, to) = (t.path().join("staged"), t.path().join("target"));
        fs::create_dir(&from).unwrap();
        fs::write(from.join("f"), b"x").unwrap();
        fs::create_dir(&to).unwrap();
        let e = rename_noreplace(&from, &to).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::AlreadyExists, "{e}");
        assert!(from.join("f").exists());
        fs::remove_dir(&to).unwrap();
        rename_noreplace(&from, &to).unwrap();
        assert_eq!(fs::read(to.join("f")).unwrap(), b"x");
    }
}

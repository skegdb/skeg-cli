//! `inspect`: what a stopped data directory holds.
//!
//! The store's files are read by a private `skeg --mode serve` (read-only)
//! on the directory, never by the CLI: its formats are the server's. A store
//! that server version cannot open is reported as its refusal, not as an
//! empty store.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use crate::resp::{self, Conn};
use crate::server::{Server, ServerSpec};

/// One index, as the server lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexReport {
    pub name: String,
    pub dim: u64,
    pub kind: String,
    pub backend: String,
    pub vectors: u64,
    pub bytes_disk: u64,
}

#[derive(Debug, Clone)]
pub struct InspectReport {
    pub data_dir: PathBuf,
    pub server_version: String,
    /// Bytes allocated on disk under the directory (sparse files count what
    /// they occupy, not their length).
    pub allocated_bytes: u64,
    pub indexes: Vec<IndexReport>,
}

/// Inspect `data_dir` through a read-only server started from `server`.
///
/// # Errors
///
/// The directory is missing, the server refuses to open it (its message is
/// in the error), or a reply is malformed.
pub fn inspect(data_dir: &Path, server: &ServerSpec) -> io::Result<InspectReport> {
    if !std::fs::metadata(data_dir)?.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is not a directory", data_dir.display()),
        ));
    }
    let srv = Server::start(server, data_dir, true)?;
    let mut conn = srv.connect()?;
    let server_version = srv.version().to_owned();
    let indexes = list_indexes(&mut conn)?;
    drop(conn);
    srv.stop()?;
    Ok(InspectReport {
        data_dir: data_dir.to_path_buf(),
        server_version,
        allocated_bytes: allocated(data_dir)?,
        indexes,
    })
}

fn list_indexes(conn: &mut Conn) -> io::Result<Vec<IndexReport>> {
    let listing = resp::text(&conn.ok("SKEG.VINDEX.LIST", &["SKEG.VINDEX.LIST"])?);
    let mut out = Vec::new();
    for line in listing.lines().filter(|l| !l.trim().is_empty()) {
        let get = |key: &str| {
            line.split_whitespace()
                .find_map(|t| {
                    t.split_once('=')
                        .filter(|(k, _)| *k == key)
                        .map(|(_, v)| v.to_owned())
                })
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("SKEG.VINDEX.LIST: no {key} in {line:?}"),
                    )
                })
        };
        let num = |key: &str| {
            get(key)?.parse::<u64>().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("SKEG.VINDEX.LIST: bad {key} in {line:?}"),
                )
            })
        };
        let name = get("name")?;
        let info = conn.ok("SKEG.VINDEX.INFO", &["SKEG.VINDEX.INFO", name.as_str()])?;
        let bytes_disk = resp::field(&info, "bytes_disk")
            .map(resp::text)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        out.push(IndexReport {
            dim: num("dim")?,
            kind: get("kind")?,
            backend: get("backend")?,
            vectors: num("n_vectors")?,
            bytes_disk,
            name,
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

/// Allocated bytes of every regular file under `dir`, links not followed.
fn allocated(dir: &Path) -> io::Result<u64> {
    let mut total = 0u64;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d)? {
            let e = e?;
            let m = e.metadata()?;
            if m.is_dir() {
                stack.push(e.path());
            } else if m.is_file() {
                total = total.saturating_add(on_disk(&m));
            }
        }
    }
    Ok(total)
}

#[cfg(unix)]
fn on_disk(m: &std::fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    m.blocks().saturating_mul(512)
}

#[cfg(not(unix))]
fn on_disk(m: &std::fs::Metadata) -> u64 {
    m.len()
}

impl fmt::Display for InspectReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "data_dir: {}", self.data_dir.display())?;
        writeln!(f, "server:   skeg {} (read-only)", self.server_version)?;
        writeln!(f, "on disk:  {}", human_bytes(self.allocated_bytes))?;
        writeln!(f, "indexes:  {}", self.indexes.len())?;
        for i in &self.indexes {
            writeln!(
                f,
                "  {} dim={} kind={} backend={} vectors={} disk={}",
                i.name,
                i.dim,
                i.kind,
                i.backend,
                i.vectors,
                human_bytes(i.bytes_disk)
            )?;
        }
        Ok(())
    }
}

#[allow(clippy::cast_precision_loss)] // display only
fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{n} B")
    } else {
        format!("{v:.2} {}", UNITS[u])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn human_bytes_units() {
        assert_eq!(human_bytes(0), "0 B");
        assert_eq!(human_bytes(1023), "1023 B");
        assert_eq!(human_bytes(1024), "1.00 KiB");
        assert_eq!(human_bytes(3 * 1024 * 1024 / 2), "1.50 MiB");
    }

    #[test]
    fn a_missing_directory_is_an_error_before_any_server() {
        let dir = tempfile::tempdir().unwrap();
        let spec = ServerSpec {
            bin: dir.path().join("never-started"),
        };
        let err = inspect(&dir.path().join("absent"), &spec).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound, "{err}");
    }
}

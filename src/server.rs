//! A private `skeg` server the CLI starts on a data directory, drives over
//! loopback and stops. Everything that writes or reads the store's files goes
//! through it, so the store is always in the format of the binary that serves
//! it.

use std::collections::VecDeque;
use std::io::{self, BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use crate::resp::{self, Conn};

/// The server line protocol the CLI speaks.
pub const SERVER_SERIES: &str = "0.8.";

const START_DEADLINE: Duration = Duration::from_secs(120);
const STOP_DEADLINE: Duration = Duration::from_secs(120);
const STDERR_TAIL: usize = 40;

/// How to start the server: its binary, and whether it may write.
#[derive(Debug, Clone)]
pub struct ServerSpec {
    /// The `skeg` binary; a bare name is looked up on `PATH`.
    pub bin: PathBuf,
}

impl Default for ServerSpec {
    fn default() -> Self {
        Self { bin: PathBuf::from("skeg") }
    }
}

pub struct Server {
    child: Option<Child>,
    addr: String,
    version: String,
    stderr: Arc<Mutex<VecDeque<String>>>,
}

impl Server {
    /// Start `spec.bin` on `data_dir`, listening on a free loopback port,
    /// read-only when `read_only`. Returns once it accepts connections and
    /// has answered `HELLO 3` with a supported version.
    ///
    /// The operator's `SKEG_*` environment is not passed on: it could point
    /// the server at another store, mode or auth file.
    ///
    /// # Errors
    ///
    /// The binary cannot be started, exits, does not announce its address in
    /// time, or is not a 0.8 server. The error carries the end of its stderr.
    pub fn start(spec: &ServerSpec, data_dir: &Path, read_only: bool) -> io::Result<Self> {
        let mut cmd = Command::new(&spec.bin);
        cmd.arg("--data-dir")
            .arg(data_dir)
            .args(["--addr", "127.0.0.1:0", "--mode", if read_only { "serve" } else { "rw" }])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (k, _) in std::env::vars_os() {
            if k.to_string_lossy().starts_with("SKEG_") {
                cmd.env_remove(k);
            }
        }
        let mut child = cmd.spawn().map_err(|e| {
            io::Error::new(e.kind(), format!("cannot start the server {}: {e}", spec.bin.display()))
        })?;

        let stderr = Arc::new(Mutex::new(VecDeque::new()));
        if let Some(err) = child.stderr.take() {
            let tail = Arc::clone(&stderr);
            std::thread::spawn(move || {
                for line in BufReader::new(err).lines().map_while(Result::ok) {
                    let mut t = tail.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                    if t.len() == STDERR_TAIL {
                        t.pop_front();
                    }
                    t.push_back(line);
                }
            });
        }
        let (tx, rx) = mpsc::channel();
        if let Some(out) = child.stdout.take() {
            // Keeps draining after the address line so the pipe never fills.
            std::thread::spawn(move || {
                for line in BufReader::new(out).lines().map_while(Result::ok) {
                    if let Some(addr) = listening_addr(&line) {
                        let _ = tx.send(addr);
                    }
                }
            });
        }

        let mut server = Self { child: Some(child), addr: String::new(), version: String::new(), stderr };
        let deadline = Instant::now() + START_DEADLINE;
        loop {
            match rx.recv_timeout(Duration::from_millis(100)) {
                Ok(addr) => {
                    server.addr = addr;
                    break;
                }
                Err(mpsc::RecvTimeoutError::Timeout) if Instant::now() < deadline => {
                    if let Some(status) = server.child_mut().try_wait()? {
                        return Err(server.failure(&format!("the server exited at startup ({status})")));
                    }
                }
                Err(_) => return Err(server.failure("the server did not announce its address")),
            }
        }
        let mut conn = Conn::open(&server.addr, Duration::from_secs(60))?;
        let hello = conn.ok("HELLO 3", &["HELLO", "3"])?;
        let version = resp::field(&hello, "version").map(resp::text).unwrap_or_default();
        if !supported(&version) {
            return Err(server.failure(&format!(
                "{} is skeg {version:?}; this CLI drives a {SERVER_SERIES}x server",
                spec.bin.display()
            )));
        }
        server.version = version;
        Ok(server)
    }

    /// The version the server announced.
    #[must_use]
    pub fn version(&self) -> &str {
        &self.version
    }

    /// A new RESP3 connection, with a long timeout: a consolidate can take
    /// minutes.
    ///
    /// # Errors
    ///
    /// The connection or its `HELLO 3` fails.
    pub fn connect(&self) -> io::Result<Conn> {
        let mut conn = Conn::open(&self.addr, Duration::from_secs(3600))?;
        conn.ok("HELLO 3", &["HELLO", "3"])?;
        Ok(conn)
    }

    /// Ask the server to shut down (SIGTERM) and wait for it.
    ///
    /// # Errors
    ///
    /// It does not exit in time (it is then killed) or exits with failure.
    pub fn stop(mut self) -> io::Result<()> {
        let mut child = self.child.take().expect("a running server");
        terminate(&mut child)?;
        let deadline = Instant::now() + STOP_DEADLINE;
        loop {
            if let Some(status) = child.try_wait()? {
                if status.success() {
                    return Ok(());
                }
                return Err(self.failure(&format!("the server exited with {status} on shutdown")));
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                return Err(self.failure("the server did not shut down in time and was killed"));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn child_mut(&mut self) -> &mut Child {
        self.child.as_mut().expect("a running server")
    }

    fn failure(&self, what: &str) -> io::Error {
        let tail = self.stderr.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let tail: Vec<&str> = tail.iter().map(String::as_str).filter(|l| !l.contains("<jemalloc>")).collect();
        if tail.is_empty() {
            io::Error::other(what.to_owned())
        } else {
            io::Error::other(format!("{what}; server stderr:\n  {}", tail.join("\n  ")))
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// Whether the CLI speaks to a server announcing `version`.
pub(crate) fn supported(version: &str) -> bool {
    version.strip_prefix(SERVER_SERIES).is_some_and(|patch| !patch.is_empty() && patch.bytes().all(|b| b.is_ascii_digit()))
}

/// `bin` as a path: a bare name is looked up on `PATH`, as a spawn would.
///
/// # Errors
///
/// A bare name found nowhere on `PATH`.
pub(crate) fn resolve(bin: &Path) -> io::Result<PathBuf> {
    if bin.components().count() > 1 {
        return Ok(bin.to_path_buf());
    }
    std::env::var_os("PATH")
        .iter()
        .flat_map(std::env::split_paths)
        .map(|d| d.join(bin))
        .find(|p| p.is_file())
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("{} is not on PATH", bin.display())))
}

/// The address in the server's `skeg <version> listening on <addr> (...)`
/// startup line.
fn listening_addr(line: &str) -> Option<String> {
    let rest = line.strip_prefix("skeg ")?.split_once(" listening on ")?.1;
    rest.split_whitespace().next().map(str::to_owned)
}

#[cfg(unix)]
#[allow(unsafe_code)]
fn terminate(child: &mut Child) -> io::Result<()> {
    let pid = libc::pid_t::try_from(child.id()).map_err(|_| io::Error::other("pid out of range"))?;
    // SAFETY: kill(2) takes no pointers. The child is not reaped yet, so its
    // pid cannot have been reused by another process.
    if unsafe { libc::kill(pid, libc::SIGTERM) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(unix))]
fn terminate(child: &mut Child) -> io::Result<()> {
    child.kill()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_listening_line_gives_the_bound_address() {
        assert_eq!(
            listening_addr("skeg 0.8.0 listening on 127.0.0.1:50123 (resp3)").as_deref(),
            Some("127.0.0.1:50123")
        );
        assert_eq!(listening_addr("data-dir /x: 1 index"), None);
        assert_eq!(listening_addr("other 0.8.0 listening on 1.2.3.4:5"), None);
    }

    #[test]
    fn only_a_0_8_server_is_driven() {
        for v in ["0.8.0", "0.8.12"] {
            assert!(supported(v), "{v}");
        }
        for v in ["", "0.8", "0.8.", "0.7.9", "0.9.0", "0.80.1", "0.8.0-rc1", "1.0.0"] {
            assert!(!supported(v), "{v}");
        }
    }

    #[test]
    fn a_missing_binary_is_a_start_error() {
        let dir = tempfile::tempdir().unwrap();
        let spec = ServerSpec { bin: dir.path().join("no-such-skeg") };
        let err = Server::start(&spec, dir.path(), false).err().expect("no binary");
        assert!(err.to_string().contains("cannot start the server"), "{err}");
    }
}

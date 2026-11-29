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
/// How long a killed process group has to be gone.
const GROUP_DRAIN: Duration = Duration::from_secs(5);
const STDERR_TAIL: usize = 40;

/// How to start the server: its binary, and whether it may write.
#[derive(Debug, Clone)]
pub struct ServerSpec {
    /// The `skeg` binary; a bare name is looked up on `PATH`.
    pub bin: PathBuf,
}

impl Default for ServerSpec {
    fn default() -> Self {
        Self {
            bin: PathBuf::from("skeg"),
        }
    }
}

/// The server process and everything it starts, in a process group of its
/// own: killed, reaped and confirmed gone however the CLI's use of it ends.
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
        Self::start_within(spec, data_dir, read_only, START_DEADLINE)
    }

    /// [`Server::start`], everything from the spawn to the `HELLO 3` answer
    /// within `limit`.
    fn start_within(
        spec: &ServerSpec,
        data_dir: &Path,
        read_only: bool,
        limit: Duration,
    ) -> io::Result<Self> {
        let deadline = Instant::now() + limit;
        let mut cmd = Command::new(&spec.bin);
        cmd.arg("--data-dir")
            .arg(data_dir)
            .args([
                "--addr",
                "127.0.0.1:0",
                "--mode",
                if read_only { "serve" } else { "rw" },
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }
        for (k, _) in std::env::vars_os() {
            if k.to_string_lossy().starts_with("SKEG_") {
                cmd.env_remove(k);
            }
        }
        let mut child = cmd.spawn().map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("cannot start the server {}: {e}", spec.bin.display()),
            )
        })?;

        let stderr = Arc::new(Mutex::new(VecDeque::new()));
        if let Some(err) = child.stderr.take() {
            let tail = Arc::clone(&stderr);
            std::thread::spawn(move || {
                for line in BufReader::new(err).lines().map_while(Result::ok) {
                    let mut t = tail
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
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

        let mut server = Self {
            child: Some(child),
            addr: String::new(),
            version: String::new(),
            stderr,
        };
        loop {
            match rx.recv_timeout(Duration::from_millis(100)) {
                Ok(addr) => {
                    server.addr = addr;
                    break;
                }
                // Its output closed is no answer yet: the exit, if it is
                // one, is what the error names.
                Err(e) if Instant::now() < deadline => {
                    if let Some(status) = server.child_mut().try_wait()? {
                        return Err(
                            server.failure(&format!("the server exited at startup ({status})"))
                        );
                    }
                    if e == mpsc::RecvTimeoutError::Disconnected {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                }
                Err(_) => return Err(server.failure("the server did not announce its address")),
            }
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(server.failure("the server did not answer in time"));
        }
        let mut conn = Conn::open(&server.addr, left)?;
        let hello = conn.ok("HELLO 3", &["HELLO", "3"])?;
        let version = resp::field(&hello, "version")
            .map(resp::text)
            .unwrap_or_default();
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
    pub fn stop(self) -> io::Result<()> {
        self.stop_within(STOP_DEADLINE)
    }

    /// [`Server::stop`], the exit awaited for `limit`. The child stays in
    /// `self` until reaped; then what it left of its group is killed with it.
    fn stop_within(mut self, limit: Duration) -> io::Result<()> {
        terminate(self.child_mut())?;
        let deadline = Instant::now() + limit;
        let exited = loop {
            if let Some(status) = self.child_mut().try_wait()? {
                break Ok(status);
            }
            if Instant::now() >= deadline {
                break Err(self.failure("the server did not shut down in time and was killed"));
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let gone = self.end_group();
        let status = exited?;
        if !gone {
            return Err(self.failure("the server exited but a process it started is still alive"));
        }
        if status.success() {
            Ok(())
        } else {
            Err(self.failure(&format!("the server exited with {status} on shutdown")))
        }
    }

    /// Kill the server's process group, reap the server and wait for the
    /// group to be gone: true if it is within [`GROUP_DRAIN`].
    fn end_group(&mut self) -> bool {
        let Some(mut child) = self.child.take() else {
            return true;
        };
        let pid = child.id();
        kill_group(pid);
        let _ = child.kill();
        let _ = child.wait();
        group_gone_within(pid, GROUP_DRAIN)
    }

    fn child_mut(&mut self) -> &mut Child {
        self.child.as_mut().expect("a running server")
    }

    fn failure(&self, what: &str) -> io::Error {
        let tail = self
            .stderr
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tail: Vec<&str> = tail
            .iter()
            .map(String::as_str)
            .filter(|l| !l.contains("<jemalloc>"))
            .collect();
        if tail.is_empty() {
            io::Error::other(what.to_owned())
        } else {
            io::Error::other(format!("{what}; server stderr:\n  {}", tail.join("\n  ")))
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.end_group();
    }
}

/// Whether the CLI speaks to a server announcing `version`.
pub(crate) fn supported(version: &str) -> bool {
    version
        .strip_prefix(SERVER_SERIES)
        .is_some_and(|patch| !patch.is_empty() && patch.bytes().all(|b| b.is_ascii_digit()))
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
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("{} is not on PATH", bin.display()),
            )
        })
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
    let pid =
        libc::pid_t::try_from(child.id()).map_err(|_| io::Error::other("pid out of range"))?;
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

/// SIGKILL to the process group `pid` leads.
#[cfg(unix)]
#[allow(unsafe_code)]
fn kill_group(pid: u32) {
    if let Ok(pid) = libc::pid_t::try_from(pid) {
        // SAFETY: killpg takes no pointers.
        unsafe { libc::killpg(pid, libc::SIGKILL) };
    }
}

#[cfg(not(unix))]
fn kill_group(_: u32) {}

/// Whether a process of the group `pid` led is still alive. Only ESRCH
/// counts as gone: a member signal 0 may not reach (EPERM) is still one.
#[cfg(unix)]
#[allow(unsafe_code)]
fn group_alive(pid: u32) -> bool {
    let Ok(pid) = libc::pid_t::try_from(pid) else {
        return false;
    };
    // SAFETY: signal 0 only checks that the group exists.
    let r = unsafe { libc::killpg(pid, 0) };
    r == 0 || io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
}

#[cfg(not(unix))]
fn group_alive(_: u32) -> bool {
    false
}

fn group_gone_within(pid: u32, limit: Duration) -> bool {
    let deadline = Instant::now() + limit;
    while group_alive(pid) {
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    true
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
        for v in [
            "",
            "0.8",
            "0.8.",
            "0.7.9",
            "0.9.0",
            "0.80.1",
            "0.8.0-rc1",
            "1.0.0",
        ] {
            assert!(!supported(v), "{v}");
        }
    }

    /// A fake server: a shell script that ignores the CLI's arguments.
    fn fake(dir: &Path, name: &str, body: &str) -> ServerSpec {
        use std::os::unix::fs::PermissionsExt;
        let bin = dir.join(name);
        std::fs::write(&bin, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        ServerSpec { bin }
    }

    /// `spec` running in a group of its own, once its script wrote `ready`
    /// beside itself: its traps are set by then.
    fn running(spec: &ServerSpec) -> Server {
        let ready = spec.bin.with_extension("ready");
        let mut cmd = Command::new(&spec.bin);
        cmd.env("READY", &ready)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
        let server = Server {
            child: Some(cmd.spawn().unwrap()),
            addr: String::new(),
            version: String::new(),
            stderr: Arc::default(),
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        while !ready.exists() {
            assert!(
                Instant::now() < deadline,
                "{} never got ready",
                spec.bin.display()
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        server
    }

    /// Every way a server can fail to start ends within the start's one
    /// deadline, its whole group gone: silent, dead at once, a descendant
    /// left holding its output while it exits.
    #[test]
    fn a_failed_start_ends_within_its_deadline_and_leaves_no_process() {
        let dir = tempfile::tempdir().unwrap();
        let limit = Duration::from_secs(2);
        for (name, body, says, left) in [
            (
                "holder",
                "sleep 6012 & exit 0",
                "exited at startup",
                "sleep 6012",
            ),
            (
                "silent",
                "exec sleep 6011",
                "did not announce its address",
                "sleep 6011",
            ),
            ("dead", "exit 3", "exited at startup", ""),
        ] {
            let spec = fake(dir.path(), name, body);
            let t = Instant::now();
            let err = Server::start_within(&spec, dir.path(), false, limit)
                .err()
                .expect("a fake server started");
            assert!(err.to_string().contains(says), "{name}: {err}");
            assert!(
                t.elapsed() < limit + GROUP_DRAIN,
                "{name}: {:?}",
                t.elapsed()
            );
            let left = if left.is_empty() {
                spec.bin.display().to_string()
            } else {
                left.to_owned()
            };
            assert!(!pgrep(&left), "{name}: a process of it is alive");
        }
    }

    /// The stop's deadline holds against a server deaf to SIGTERM, and a
    /// clean stop does not leave a descendant behind.
    #[test]
    fn a_stop_ends_within_its_deadline_and_takes_the_group() {
        let dir = tempfile::tempdir().unwrap();
        let limit = Duration::from_secs(1);
        let deaf = running(&fake(
            dir.path(),
            "deaf",
            "trap '' TERM\ntouch \"$READY\"\nexec sleep 6013",
        ));
        let pid = deaf.child.as_ref().unwrap().id();
        let t = Instant::now();
        let err = deaf.stop_within(limit).unwrap_err();
        assert!(
            err.to_string().contains("did not shut down in time"),
            "{err}"
        );
        assert!(t.elapsed() < limit + GROUP_DRAIN, "{:?}", t.elapsed());
        assert!(
            !group_alive(pid),
            "the deaf server's group outlived its stop"
        );

        let parent = running(&fake(
            dir.path(),
            "parent",
            "trap 'exit 0' TERM\nsleep 6014 &\ntouch \"$READY\"\nwait",
        ));
        let pid = parent.child.as_ref().unwrap().id();
        parent.stop_within(limit).unwrap();
        assert!(!group_alive(pid), "a descendant outlived a clean stop");

        let dropped = running(&fake(
            dir.path(),
            "dropped",
            "sleep 6015 &\ntouch \"$READY\"\nexec sleep 6016",
        ));
        let pid = dropped.child.as_ref().unwrap().id();
        drop(dropped);
        assert!(!group_alive(pid), "a dropped server's group is alive");
    }

    /// Whether a process whose command line contains `pattern` is alive.
    fn pgrep(pattern: &str) -> bool {
        Command::new("pgrep")
            .args(["-f", pattern])
            .output()
            .is_ok_and(|o| o.status.success())
    }

    #[test]
    fn a_missing_binary_is_a_start_error() {
        let dir = tempfile::tempdir().unwrap();
        let spec = ServerSpec {
            bin: dir.path().join("no-such-skeg"),
        };
        let err = Server::start(&spec, dir.path(), false)
            .err()
            .expect("no binary");
        assert!(err.to_string().contains("cannot start the server"), "{err}");
    }
}

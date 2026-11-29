//! The CLI against a server that answers wrongly: what a real server never
//! does must still be refused.
//!
//! No libtest harness: this binary is also the fake server. Relaunched with
//! `FAKE_SKEG=1` it ignores its arguments, announces itself like skeg, then
//! answers each connection:
//!
//! - `HELLO 3` with version `FAKE_SKEG_VERSION` (default `0.8.0`);
//!   `HELLO 3 AUTH ...` with an error;
//! - `SKEG.VINDEX.INFO` with a count of `FAKE_SKEG_COUNT` (default 0);
//! - `SKEG.VMSET` with one `OK` per item; anything else with `OK`.
//!
//! It exits on SIGTERM like the real one (the default action).

use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};

use skeg_cli::server::{Server, ServerSpec};
use skeg_cli::{BuildOptions, build_index_from};

fn main() {
    if std::env::var_os("FAKE_SKEG").is_some() {
        return fake_main();
    }
    let tests: [(&str, fn()); 3] = [
        (
            "a_server_of_another_series_is_not_driven",
            a_server_of_another_series_is_not_driven,
        ),
        (
            "a_count_that_disagrees_with_the_rows_sent_fails_the_build",
            a_count_that_disagrees_with_the_rows_sent_fails_the_build,
        ),
        (
            "a_refused_login_is_an_error_not_an_anonymous_session",
            a_refused_login_is_an_error_not_an_anonymous_session,
        ),
    ];
    let mut failed = 0;
    for (name, f) in tests {
        let ok = std::panic::catch_unwind(f).is_ok();
        println!("test {name} ... {}", if ok { "ok" } else { "FAILED" });
        failed += usize::from(!ok);
    }
    println!(
        "test result: {}. {} passed; {failed} failed",
        if failed == 0 { "ok" } else { "FAILED" },
        tests.len() - failed
    );
    std::process::exit(i32::from(failed > 0));
}

/// This binary, relaunched as the fake server through a wrapper script: the
/// CLI starts its server by path with no way to add an environment variable
/// of its own.
fn fake() -> PathBuf {
    static SCRIPT: std::sync::OnceLock<(tempfile::TempDir, PathBuf)> = std::sync::OnceLock::new();
    let (_, path) = SCRIPT.get_or_init(|| {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("skeg");
        let me = std::env::current_exe().unwrap();
        std::fs::write(
            &path,
            format!("#!/bin/sh\nFAKE_SKEG=1 exec '{}' \"$@\"\n", me.display()),
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        (dir, path)
    });
    path.clone()
}

/// Run `f` with the fake configured through `vars`. The fake reads them from
/// its environment, which the CLI passes on (they are not `SKEG_*`).
fn with_env<T>(vars: &[(&str, &str)], f: impl FnOnce() -> T) -> T {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _held = LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for (k, v) in vars {
        // SAFETY: serialised by LOCK; no other thread of this test binary
        // reads the environment meanwhile.
        unsafe { std::env::set_var(k, v) };
    }
    let out = f();
    for (k, _) in vars {
        unsafe { std::env::remove_var(k) };
    }
    out
}

fn a_server_of_another_series_is_not_driven() {
    let dir = tempfile::tempdir().unwrap();
    for v in ["0.7.3", "0.9.0"] {
        let err = with_env(&[("FAKE_SKEG_VERSION", v)], || {
            Server::start(&ServerSpec { bin: fake() }, dir.path(), true)
        })
        .err()
        .expect("another series");
        assert!(
            err.to_string().contains("this CLI drives a 0.8.x server"),
            "{v}: {err}"
        );
    }
}

fn a_count_that_disagrees_with_the_rows_sent_fails_the_build() {
    let root = tempfile::tempdir().unwrap();
    let out = root.path().join("s");
    let opts = BuildOptions {
        server: ServerSpec { bin: fake() },
        ..BuildOptions::default()
    };
    let err = with_env(&[("FAKE_SKEG_COUNT", "7")], || {
        build_index_from(&[0.5; 32], 8, 4, &out, "x", &opts)
    })
    .unwrap_err();
    assert!(
        err.to_string().contains("the server reports count=7"),
        "{err}"
    );
    assert_eq!(std::fs::read_dir(&out).unwrap().count(), 0);
}

struct Running(Child, String);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn running() -> Running {
    let mut child = Command::new(fake()).stdout(Stdio::piped()).spawn().unwrap();
    let mut line = String::new();
    std::io::BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let addr = line
        .split_once(" listening on ")
        .unwrap()
        .1
        .split_whitespace()
        .next()
        .unwrap()
        .to_owned();
    Running(child, addr)
}

fn a_refused_login_is_an_error_not_an_anonymous_session() {
    let srv = running();
    let login = skeg_cli::stats::Login {
        user: "alice",
        password: b"wrong",
    };
    let err = skeg_cli::stats::fetch(&srv.1, Some(&login)).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err}");
    assert!(err.to_string().contains("login refused"), "{err}");
}

fn fake_main() {
    let version = std::env::var("FAKE_SKEG_VERSION").unwrap_or_else(|_| "0.8.0".to_owned());
    let count = std::env::var("FAKE_SKEG_COUNT").unwrap_or_else(|_| "0".to_owned());
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    println!(
        "skeg {version} listening on {} (resp3)",
        listener.local_addr().unwrap()
    );
    for stream in listener.incoming().flatten() {
        let (v, c) = (version.clone(), count.clone());
        std::thread::spawn(move || serve(stream, &v, &c));
    }
}

fn serve(stream: TcpStream, version: &str, count: &str) {
    let mut r = BufReader::new(stream.try_clone().unwrap());
    let mut w = BufWriter::new(stream);
    while let Some(args) = read_command(&mut r) {
        let cmd = String::from_utf8_lossy(&args[0]).to_ascii_uppercase();
        let reply = match cmd.as_str() {
            "HELLO" if args.len() > 2 => "-WRONGPASS invalid username-password pair\r\n".to_owned(),
            "HELLO" => format!("%2\r\n+version\r\n+{version}\r\n+mode\r\n+standalone\r\n"),
            "SKEG.VINDEX.INFO" => {
                format!("%3\r\n+dim\r\n:4\r\n+count\r\n:{count}\r\n+kind\r\n+tq2\r\n")
            }
            "SKEG.VMSET" => format!(
                "*{}\r\n{}",
                (args.len() - 2) / 3,
                "+OK\r\n".repeat((args.len() - 2) / 3)
            ),
            _ => "+OK\r\n".to_owned(),
        };
        if w.write_all(reply.as_bytes())
            .and_then(|()| w.flush())
            .is_err()
        {
            return;
        }
    }
}

/// One `*N` array of bulk strings, or `None` at end of stream.
fn read_command(r: &mut impl Read) -> Option<Vec<Vec<u8>>> {
    let n: usize = read_line(r)?.strip_prefix('*')?.parse().ok()?;
    let mut args = Vec::with_capacity(n);
    for _ in 0..n {
        let len: usize = read_line(r)?.strip_prefix('$')?.parse().ok()?;
        let mut b = vec![0u8; len + 2];
        r.read_exact(&mut b).ok()?;
        b.truncate(len);
        args.push(b);
    }
    Some(args)
}

fn read_line(r: &mut impl Read) -> Option<String> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        r.read_exact(&mut byte).ok()?;
        if byte[0] == b'\n' {
            line.pop();
            return String::from_utf8(line).ok();
        }
        line.push(byte[0]);
    }
}

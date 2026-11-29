//! The invocation contract of `skeg-cli`, through the binary: what each
//! session writes to stdout, to stderr, and the exit code, each against its
//! own golden file in `tests/golden/`. The goldens were taken from the binary
//! before the dispatch moved into the library; `SKEG_CLI_GOLDEN_WRITE=1`
//! rewrites them. No fixture holds a secret: the one store is made at test
//! time with a password generated there.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

/// Every session by name: its arguments and what it reads on stdin.
fn sessions() -> Vec<(&'static str, Vec<&'static str>, &'static [u8])> {
    vec![
        ("help-bare", vec![], b""),
        ("help-long", vec!["--help"], b""),
        ("version", vec!["-V"], b""),
        ("help-build", vec!["build", "--help"], b""),
        ("help-inspect", vec!["inspect", "--help"], b""),
        ("help-stats", vec!["stats", "--help"], b""),
        ("help-auth", vec!["auth", "--help"], b""),
        ("help-backup", vec!["backup", "--help"], b""),
        ("typo", vec!["biuld"], b""),
        ("unknown-flag", vec!["build", "--frob", "x"], b""),
        ("missing-value", vec!["build", "--input"], b""),
        (
            "stdin-empty-password",
            vec!["stats", "127.0.0.1:1", "--user", "u", "--password-stdin"],
            b"",
        ),
        (
            "backup-verify-missing",
            vec!["backup", "verify", "/nonexistent/skeg-golden/x.skegbak"],
            b"",
        ),
    ]
}

fn golden_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden")
}

fn run(args: &[&str], stdin: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_skeg-cli"))
        .args(args)
        .env_remove("SKEG_PASSWORD")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(stdin).unwrap();
    child.wait_with_output().unwrap()
}

/// `got` against the golden `name.part`, or written there under
/// `SKEG_CLI_GOLDEN_WRITE=1`. Each part is its own assertion.
fn golden(name: &str, part: &str, got: &[u8]) {
    let path = golden_dir().join(format!("{name}.{part}"));
    if std::env::var_os("SKEG_CLI_GOLDEN_WRITE").is_some() {
        std::fs::create_dir_all(golden_dir()).unwrap();
        std::fs::write(&path, got).unwrap();
        return;
    }
    let want = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    assert_eq!(
        String::from_utf8_lossy(got),
        String::from_utf8_lossy(&want),
        "{name}: {part} differs from {}",
        path.display()
    );
}

fn check(name: &str, o: &Output) {
    golden(name, "stdout", &o.stdout);
    golden(name, "stderr", &o.stderr);
    golden(
        name,
        "code",
        format!(
            "{}\n",
            o.status
                .code()
                .map_or("signal".to_owned(), |c| c.to_string())
        )
        .as_bytes(),
    );
}

#[test]
fn every_session_writes_its_golden_stdout_stderr_and_exit_code() {
    for (name, args, stdin) in sessions() {
        check(name, &run(&args, stdin));
    }
}

/// The one session over a store: a login listed as JSON. The store and its
/// password are made here and thrown away.
#[test]
fn a_store_s_logins_list_as_their_golden_json() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("auth.kdb");
    let pw = dir.path().join("pw");
    std::fs::write(
        &pw,
        format!("{:x}", std::process::id() as u64 * 0x9e37_79b9),
    )
    .unwrap();
    std::fs::set_permissions(&pw, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    let (s, p) = (store.to_str().unwrap(), pw.to_str().unwrap());
    let cheap = [
        "--argon2-memory-kib",
        "8",
        "--argon2-iterations",
        "1",
        "--argon2-parallelism",
        "1",
    ];
    let mut init = vec![
        "auth",
        "init",
        "--store",
        s,
        "--admin-user",
        "root",
        "--admin-tenant",
        "ops",
        "--password-file",
        p,
    ];
    init.extend(cheap);
    assert!(run(&init, b"").status.success());
    check(
        "auth-list-json",
        &run(&["auth", "user", "list", "--store", s, "--json"], b""),
    );
}

/// The parser keeps the last of a repeated flag on the legacy commands: a
/// contract of theirs, kept, not a usage error.
#[test]
fn a_repeated_legacy_flag_keeps_its_last_value() {
    let args: Vec<String> = [
        "build", "--input", "a", "--output", "b", "--name", "x", "--name", "y",
    ]
    .map(str::to_owned)
    .to_vec();
    match skeg_cli::args::parse(&args, &|_| None) {
        Ok(skeg_cli::args::Command::Build(b)) => assert_eq!(b.name, "y"),
        other => panic!("{:?}", other.err()),
    }
}

/// A reader that closed before the CLI writes: help is a read, so the CLI
/// ends quietly with its own exit code, no panic, nothing on stderr. The
/// closed reader is made before the spawn, so this does not depend on timing.
#[test]
fn a_closed_reader_ends_a_read_quietly() {
    let mut fds = [0; 2];
    // SAFETY: pipe(2) fills the two descriptors it is given.
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    // SAFETY: fds[0] is ours and closed once; fds[1] is handed to the child as owned.
    unsafe { libc::close(fds[0]) };
    let write_end = unsafe { <std::fs::File as std::os::fd::FromRawFd>::from_raw_fd(fds[1]) };
    let o = Command::new(env!("CARGO_BIN_EXE_skeg-cli"))
        .arg("--help")
        .stdin(Stdio::null())
        .stdout(Stdio::from(write_end))
        .stderr(Stdio::piped())
        .output()
        .unwrap();
    assert_eq!(
        o.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(
        o.stderr.is_empty(),
        "stderr: {}",
        String::from_utf8_lossy(&o.stderr)
    );
}

/// The same through a real pipeline, whose reader may or may not have gone
/// when the CLI writes: either way, no panic.
#[test]
fn a_pipeline_that_stops_reading_ends_quietly() {
    let bin = env!("CARGO_BIN_EXE_skeg-cli");
    let o = Command::new("/bin/sh")
        .args(["-c", &format!("'{bin}' --help | head -c1 >/dev/null")])
        .output()
        .unwrap();
    let all = String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
    assert!(!all.contains("panicked"), "{all}");
}

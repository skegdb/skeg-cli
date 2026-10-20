//! `read_secret` on a password file: a regular file, not followed through a
//! symlink, private to its owner, of at most 64 KiB, with at most one
//! trailing newline dropped and never empty.

#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::Duration;

use skeg_cli::auth::secret::{MAX_SECRET_BYTES, SecretError, SecretSource, read_secret};

/// A secret no output may ever contain.
const SENTINEL: &[u8] = b"sentinel-7f3a9c-do-not-print";

fn private_file(dir: &Path, name: &str, bytes: &[u8], mode: u32) -> PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, bytes).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
    p
}

fn read_file(p: &Path) -> Result<Vec<u8>, SecretError> {
    read_secret(&SecretSource::File(p.to_path_buf()))
}

fn with(bytes: &[u8]) -> Result<Vec<u8>, SecretError> {
    let d = tempfile::TempDir::new().unwrap();
    read_file(&private_file(d.path(), "pw", bytes, 0o600))
}

#[test]
fn a_private_file_is_read() {
    assert_eq!(with(SENTINEL).unwrap(), SENTINEL);
}

#[test]
fn an_empty_file_is_refused() {
    assert!(matches!(with(b""), Err(SecretError::Empty)));
}

#[test]
fn exactly_the_limit_is_accepted() {
    let bytes = vec![b'a'; MAX_SECRET_BYTES];
    assert_eq!(MAX_SECRET_BYTES, 64 * 1024);
    assert_eq!(with(&bytes).unwrap().len(), MAX_SECRET_BYTES);
}

#[test]
fn one_byte_over_the_limit_is_refused() {
    let bytes = vec![b'a'; MAX_SECRET_BYTES + 1];
    assert!(matches!(with(&bytes), Err(SecretError::TooLarge)));
}

#[test]
fn the_limit_counts_the_newline() {
    // 64 KiB with a final newline: within the limit, newline dropped.
    let mut bytes = vec![b'a'; MAX_SECRET_BYTES - 1];
    bytes.push(b'\n');
    assert_eq!(with(&bytes).unwrap().len(), MAX_SECRET_BYTES - 1);
    // 64 KiB of password and a newline: one byte over before stripping.
    let mut bytes = vec![b'a'; MAX_SECRET_BYTES];
    bytes.push(b'\n');
    assert!(matches!(with(&bytes), Err(SecretError::TooLarge)));
}

#[test]
fn a_much_larger_file_is_refused() {
    let bytes = vec![b'a'; 4 * MAX_SECRET_BYTES];
    assert!(matches!(with(&bytes), Err(SecretError::TooLarge)));
}

#[test]
fn one_trailing_newline_is_dropped() {
    assert_eq!(with(b"pw\n").unwrap(), b"pw");
}

#[test]
fn only_one_of_two_trailing_newlines_is_dropped() {
    assert_eq!(with(b"pw\n\n").unwrap(), b"pw\n");
}

#[test]
fn a_lone_newline_is_an_empty_password() {
    assert!(matches!(with(b"\n"), Err(SecretError::Empty)));
}

#[test]
fn a_carriage_return_is_part_of_the_password() {
    assert_eq!(with(b"pw\r\n").unwrap(), b"pw\r");
}

#[test]
fn inner_newlines_and_binary_bytes_are_kept() {
    assert_eq!(with(b"a\nb\0\xff\n").unwrap(), b"a\nb\0\xff");
}

#[test]
fn a_symlink_is_not_followed() {
    let d = tempfile::TempDir::new().unwrap();
    let target = private_file(d.path(), "real", SENTINEL, 0o600);
    let link = d.path().join("link");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    assert!(matches!(read_file(&link), Err(SecretError::Symlink)));
}

#[test]
fn a_dangling_symlink_is_refused_as_a_symlink() {
    let d = tempfile::TempDir::new().unwrap();
    let link = d.path().join("link");
    std::os::unix::fs::symlink(d.path().join("absent"), &link).unwrap();
    assert!(matches!(read_file(&link), Err(SecretError::Symlink)));
}

#[test]
fn a_fifo_is_refused_without_blocking() {
    let d = tempfile::TempDir::new().unwrap();
    let fifo = d.path().join("fifo");
    let ok = std::process::Command::new("mkfifo")
        .arg("-m")
        .arg("600")
        .arg(&fifo)
        .status()
        .unwrap();
    assert!(ok.success());
    let (tx, rx) = mpsc::channel();
    let p = fifo.clone();
    std::thread::spawn(move || {
        let _ = tx.send(read_file(&p));
    });
    // No writer ever opens the FIFO: a blocking open would hang here.
    let got = rx
        .recv_timeout(Duration::from_secs(10))
        .expect("reading a FIFO blocked");
    assert!(matches!(got, Err(SecretError::NotRegular)), "{got:?}");
}

#[test]
fn a_directory_is_refused() {
    let d = tempfile::TempDir::new().unwrap();
    let dir = d.path().join("dir");
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(matches!(read_file(&dir), Err(SecretError::NotRegular)));
}

#[test]
fn a_device_is_refused() {
    assert!(matches!(
        read_file(Path::new("/dev/null")),
        Err(SecretError::NotRegular)
    ));
}

#[test]
fn a_file_readable_by_others_is_refused() {
    for mode in [0o644, 0o640, 0o604, 0o660, 0o606, 0o610, 0o601, 0o777] {
        let d = tempfile::TempDir::new().unwrap();
        let p = private_file(d.path(), "pw", SENTINEL, mode);
        match read_file(&p) {
            Err(SecretError::Permissions(m)) => assert_eq!(m & 0o777, mode),
            other => panic!("mode {mode:o}: {other:?}"),
        }
    }
}

#[test]
fn an_owner_only_file_is_accepted() {
    for mode in [0o600, 0o400] {
        let d = tempfile::TempDir::new().unwrap();
        let p = private_file(d.path(), "pw", SENTINEL, mode);
        assert_eq!(read_file(&p).unwrap(), SENTINEL, "mode {mode:o}");
    }
}

#[test]
fn a_missing_file_is_an_io_error() {
    let d = tempfile::TempDir::new().unwrap();
    let got = read_file(&d.path().join("absent"));
    assert!(
        matches!(&got, Err(SecretError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound),
        "{got:?}"
    );
}

#[test]
fn errors_never_carry_the_secret() {
    let d = tempfile::TempDir::new().unwrap();
    let mut big = SENTINEL.repeat(MAX_SECRET_BYTES / SENTINEL.len() + 2);
    big.extend_from_slice(SENTINEL);
    let cases = [
        private_file(d.path(), "big", &big, 0o600),
        private_file(d.path(), "open", SENTINEL, 0o644),
    ];
    let sentinel = std::str::from_utf8(SENTINEL).unwrap();
    for p in cases {
        let e = read_file(&p).unwrap_err();
        let shown = format!("{e} {e:?}");
        assert!(!shown.contains(sentinel), "{shown}");
        assert!(!shown.is_empty());
    }
}

#[test]
fn error_messages_name_the_refusal() {
    let d = tempfile::TempDir::new().unwrap();
    let open = private_file(d.path(), "open", SENTINEL, 0o644);
    let msg = read_file(&open).unwrap_err().to_string();
    assert!(msg.contains("0644") && msg.contains("0600"), "{msg}");
    let big = private_file(d.path(), "big", &vec![b'a'; MAX_SECRET_BYTES + 1], 0o600);
    let msg = read_file(&big).unwrap_err().to_string();
    assert!(msg.contains("64 KiB"), "{msg}");
    assert!(with(b"").unwrap_err().to_string().contains("empty"));
}

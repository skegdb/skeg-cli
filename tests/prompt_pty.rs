//! The password prompt on a pseudo-terminal: what the user types is not
//! shown, Ctrl-C cancels at once, the terminal's mode comes back however the
//! prompt ends, and a mode that cannot be set stops it before it reads.

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use skeg_cli::error::ErrorCode;
use skeg_cli::session::prompt_on;

struct Pty {
    master: File,
    slave: File,
    shown: Arc<Mutex<Vec<u8>>>,
}

#[allow(unsafe_code)]
fn pty() -> Pty {
    let (mut m, mut s) = (0, 0);
    // SAFETY: openpty writes two descriptors into the integers given; the
    // name, termios and window arguments may be null.
    let r = unsafe {
        libc::openpty(
            &raw mut m,
            &raw mut s,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(r, 0, "openpty: {}", std::io::Error::last_os_error());
    // SAFETY: both descriptors are new and owned here.
    let (master, slave) = unsafe { (File::from_raw_fd(m), File::from_raw_fd(s)) };
    let shown = Arc::new(Mutex::new(Vec::new()));
    let (mut reader, sink) = (master.try_clone().unwrap(), Arc::clone(&shown));
    std::thread::spawn(move || {
        let mut b = [0u8; 256];
        while let Ok(n) = reader.read(&mut b) {
            if n == 0 {
                break;
            }
            sink.lock().unwrap().extend_from_slice(&b[..n]);
        }
    });
    Pty {
        master,
        slave,
        shown,
    }
}

#[allow(unsafe_code)]
fn lflag(f: &File) -> libc::tcflag_t {
    // SAFETY: termios is plain data, filled by tcgetattr for an open descriptor.
    let mut t: libc::termios = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::tcgetattr(f.as_raw_fd(), &raw mut t) }, 0);
    // The bits the prompt changes: the kernel may add others of its own
    // (macOS sets PENDIN when line editing comes back with input pending).
    t.c_lflag & (libc::ECHO | libc::ICANON | libc::ISIG | libc::IEXTEN)
}

#[allow(unsafe_code)]
fn real_set(fd: i32, t: &libc::termios) -> std::io::Result<()> {
    // SAFETY: an open descriptor and a mode read from it, then changed.
    if unsafe { libc::tcsetattr(fd, libc::TCSANOW, t) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// The prompt on `p`'s terminal for `user`, with `keys` typed after it.
fn prompt(
    p: &Pty,
    user: &'static str,
    keys: &[u8],
) -> (Result<Vec<u8>, skeg_cli::error::CliError>, Duration) {
    let slave = p.slave.try_clone().unwrap();
    let start = Instant::now();
    let job = std::thread::spawn(move || prompt_on(&slave, user, &real_set));
    std::thread::sleep(Duration::from_millis(100));
    (&p.master).write_all(keys).unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    while !job.is_finished() {
        assert!(
            Instant::now() < deadline,
            "the prompt still waits after {:?}",
            start.elapsed()
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    (job.join().unwrap(), start.elapsed())
}

fn shown(p: &Pty) -> String {
    std::thread::sleep(Duration::from_millis(50));
    String::from_utf8_lossy(&p.shown.lock().unwrap()).into_owned()
}

#[test]
fn a_typed_password_is_read_and_not_shown_and_the_mode_comes_back() {
    let p = pty();
    let before = lflag(&p.slave);
    let (r, _) = prompt(&p, "ops", b"s3cr\x7fret\r");
    assert_eq!(r.unwrap(), b"s3cret", "backspace edits the line");
    let out = shown(&p);
    assert!(out.contains("password for ops"), "{out:?}");
    assert!(!out.contains("s3c"), "the password was echoed: {out:?}");
    assert_eq!(
        lflag(&p.slave),
        before,
        "the terminal's mode did not come back"
    );
}

#[test]
fn ctrl_c_cancels_without_enter() {
    let p = pty();
    let before = lflag(&p.slave);
    let (r, took) = prompt(&p, "ops", b"abc\x03");
    assert_eq!(
        r.expect_err("a cancelled prompt gave a password").code,
        ErrorCode::Interrupted
    );
    assert!(took < Duration::from_secs(1), "Ctrl-C took {took:?}");
    assert_eq!(lflag(&p.slave), before);
}

#[test]
fn ctrl_d_on_an_empty_line_is_the_end_of_input() {
    let p = pty();
    let before = lflag(&p.slave);
    let (r, _) = prompt(&p, "ops", b"\x04");
    assert_eq!(
        r.expect_err("an empty prompt gave a password").code,
        ErrorCode::Usage
    );
    assert_eq!(lflag(&p.slave), before);
}

/// A mode that cannot be set: the prompt fails before it asks or reads, so
/// nothing typed is read with echo on.
#[test]
fn a_mode_that_cannot_be_set_stops_the_prompt_before_it_reads() {
    let p = pty();
    let before = lflag(&p.slave);
    let refuse = |_: i32, _: &libc::termios| Err(std::io::Error::other("refused by the test"));
    // Typed already: a prompt that went on regardless would read it and return.
    (&p.master).write_all(b"pw\r").unwrap();
    std::thread::sleep(Duration::from_millis(50));
    let r = prompt_on(&p.slave, "ops", &refuse);
    assert_eq!(
        r.expect_err("a prompt without its mode read a password")
            .code,
        ErrorCode::Operational
    );
    assert!(
        !shown(&p).contains("password for"),
        "the prompt asked with echo on"
    );
    assert_eq!(lflag(&p.slave), before);
}

#[test]
fn a_user_name_cannot_drive_the_terminal() {
    let p = pty();
    let (r, _) = prompt(&p, "o\u{1b}]0;x\u{7}ps", b"pw\r");
    assert_eq!(r.unwrap(), b"pw");
    let out = shown(&p);
    assert!(!out.contains('\u{1b}') && !out.contains('\u{7}'), "{out:?}");
}

//! `index drop`'s confirmation on a real terminal: the CLI run with a
//! pseudo-terminal as its controlling terminal. A no, an end of input or a
//! Ctrl-C sends nothing; --no-input asks nothing and connects nowhere; and the
//! target the question names is the target the drop is sent to, even when the
//! profiles file changes while the question waits.

use std::fs::File;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::PermissionsExt;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const HELLO: &[u8] = b"%2\r\n$6\r\nserver\r\n$4\r\nskeg\r\n$7\r\nversion\r\n$5\r\n0.8.0\r\n";

/// A server that answers HELLO and DROP with OK, and records the commands.
fn peer() -> (String, Arc<Mutex<Vec<String>>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let sent = Arc::new(Mutex::new(Vec::new()));
    let s2 = Arc::clone(&sent);
    std::thread::spawn(move || {
        for conn in l.incoming() {
            let Ok(mut s) = conn else { return };
            let mut buf = Vec::new();
            'conn: loop {
                let frame = loop {
                    if let Ok(Some((f, used))) = skeg_resp3::parse_frame(&buf) {
                        buf.drain(..used);
                        break f;
                    }
                    let mut b = [0u8; 4096];
                    match s.read(&mut b) {
                        Ok(0) | Err(_) => break 'conn,
                        Ok(n) => buf.extend_from_slice(&b[..n]),
                    }
                };
                let skeg_resp3::Frame::Array(a) = frame else {
                    break;
                };
                let name = skeg_cli::resp::text(&a[0]);
                s2.lock().unwrap().push(name.clone());
                let reply: &[u8] = if name == "HELLO" { HELLO } else { b"+OK\r\n" };
                if s.write_all(reply).is_err() {
                    break;
                }
            }
        }
    });
    (addr, sent)
}

/// `skeg-cli index drop ...` with a pseudo-terminal as its controlling
/// terminal and stdin; the master end, and what the CLI wrote to it.
#[allow(unsafe_code)]
fn on_pty(args: &[&str]) -> (Child, File, Arc<Mutex<Vec<u8>>>) {
    let (mut m, mut s) = (0, 0);
    // SAFETY: openpty writes two new descriptors; the other arguments may be null.
    assert_eq!(
        unsafe {
            libc::openpty(
                &raw mut m,
                &raw mut s,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        },
        0
    );
    // SAFETY: both descriptors are new and owned here.
    let (master, slave) = unsafe { (File::from_raw_fd(m), File::from_raw_fd(s)) };
    let mut c = Command::new(env!("CARGO_BIN_EXE_skeg-cli"));
    c.arg("index").arg("drop").args(args);
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().starts_with("SKEG_") {
            c.env_remove(k);
        }
    }
    c.stdin(Stdio::from(slave.try_clone().unwrap()))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: setsid and the TIOCSCTTY ioctl on fd 0 are async-signal-safe and
    // touch no memory of the parent.
    unsafe {
        std::os::unix::process::CommandExt::pre_exec(&mut c, || {
            if libc::setsid() < 0 || libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = c.spawn().unwrap();
    drop(slave);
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
    (child, master, shown)
}

fn wait_for(shown: &Mutex<Vec<u8>>, text: &str) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !String::from_utf8_lossy(&shown.lock().unwrap()).contains(text) {
        assert!(
            Instant::now() < deadline,
            "never shown: {text:?}; shown {:?}",
            String::from_utf8_lossy(&shown.lock().unwrap())
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn ended(mut child: Child) -> std::process::ExitStatus {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(s) = child.try_wait().unwrap() {
            return s;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("the drop still waits");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn client_config(dir: &std::path::Path, addr: &str) -> String {
    let p = dir.join("client.json");
    std::fs::write(&p, format!(r#"{{"schema_version":1,"default":"prod","profiles":{{"prod":{{"addr":"{addr}","protocol":"resp3"}}}}}}"#)).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    p.display().to_string()
}

#[test]
fn a_no_an_end_of_input_or_ctrl_c_sends_nothing() {
    for (what, keys) in [
        ("no", &b"n\n"[..]),
        ("end of input", b"\x04"),
        ("ctrl-c", b"\x03"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let (addr, sent) = peer();
        let cfg = client_config(dir.path(), &addr);
        let (child, master, shown) = on_pty(&["idx", "--client-config", &cfg]);
        wait_for(&shown, "[y/N]");
        (&master).write_all(keys).unwrap();
        let status = ended(child);
        assert!(!status.success(), "{what}: the drop went on");
        std::thread::sleep(Duration::from_millis(200));
        assert!(
            !sent
                .lock()
                .unwrap()
                .contains(&"SKEG.VINDEX.DROP".to_owned()),
            "{what}: a DROP was sent: {:?}",
            sent.lock().unwrap()
        );
    }
}

#[test]
fn no_input_asks_nothing_and_connects_nowhere() {
    let dir = tempfile::tempdir().unwrap();
    let (addr, sent) = peer();
    let cfg = client_config(dir.path(), &addr);
    let (child, _master, shown) = on_pty(&["idx", "--no-input", "--client-config", &cfg]);
    let status = ended(child);
    assert_eq!(status.code(), Some(2));
    assert!(
        !String::from_utf8_lossy(&shown.lock().unwrap()).contains("[y/N]"),
        "--no-input asked"
    );
    assert!(
        sent.lock().unwrap().is_empty(),
        "--no-input connected: {:?}",
        sent.lock().unwrap()
    );
}

/// The question names the profile's target; the profiles file then points it
/// elsewhere; the drop still goes to the target the question named.
#[test]
fn the_drop_goes_to_the_target_the_question_named() {
    let dir = tempfile::tempdir().unwrap();
    let ((asked, at_asked), (other, at_other)) = (peer(), peer());
    let cfg = client_config(dir.path(), &asked);
    let (child, master, shown) = on_pty(&["idx", "--client-config", &cfg]);
    wait_for(&shown, "[y/N]");
    assert!(String::from_utf8_lossy(&shown.lock().unwrap()).contains(&asked));
    client_config(dir.path(), &other);
    (&master).write_all(b"y\n").unwrap();
    let status = ended(child);
    assert!(status.success(), "the confirmed drop failed");
    std::thread::sleep(Duration::from_millis(200));
    assert!(
        at_asked
            .lock()
            .unwrap()
            .contains(&"SKEG.VINDEX.DROP".to_owned()),
        "the drop missed the target the question named"
    );
    assert!(
        at_other.lock().unwrap().is_empty(),
        "the drop reached a target the question did not name: {:?}",
        at_other.lock().unwrap()
    );
    let _ = master.as_raw_fd();
}

//! `skeg-cli tenant erase|delete`, through the binary: what each counts (the
//! wire's figures, named for what they are), what is left when a delete stops
//! after the revocation (applied in part, never "nothing applied"), a lost or
//! unreadable answer unknown and not resent; confirmed on the terminal before
//! anything is sent, to the target the question named.

use std::fs::File;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::fd::FromRawFd;
use std::os::unix::fs::PermissionsExt;
use std::process::{Child, Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const HELLO: &[u8] = b"%2\r\n$6\r\nserver\r\n$4\r\nskeg\r\n$7\r\nversion\r\n$5\r\n0.8.0\r\n";

/// A server that answers HELLO with a map, TENANT.* with `reply`, and records the commands.
fn peer(reply: &'static [u8]) -> (String, Arc<Mutex<Vec<String>>>) {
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
                let reply: &[u8] = if name == "HELLO" { HELLO } else { reply };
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
    c.args(args);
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

fn tenant(addr: &str, args: &[&str]) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_skeg-cli"));
    c.arg("tenant").args(args).args([
        "--addr",
        addr,
        "--client-config",
        "/nonexistent/skeg-tenant/client.json",
        "--json",
    ]);
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().starts_with("SKEG_") {
            c.env_remove(k);
        }
    }
    c.stdin(Stdio::null()).output().unwrap()
}

fn count(sent: &Mutex<Vec<String>>, name: &str) -> usize {
    sent.lock().unwrap().iter().filter(|n| *n == name).count()
}

#[test]
fn erase_and_delete_name_their_figures_for_what_they_count() {
    let (addr, _) = peer(b"*2\r\n:16\r\n:0\r\n");
    let o = tenant(&addr, &["erase", "acme", "--yes"]);
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let d: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(
        (
            d["data"]["vindex_shard_drops"].as_u64(),
            d["data"]["keys_erased"].as_u64()
        ),
        (Some(16), Some(0)),
        "{d}"
    );
    assert!(
        d["data"].get("indexes").is_none(),
        "the shard drops were called indexes: {d}"
    );
    let (addr, _) = peer(b"*3\r\n:0\r\n:0\r\n:1\r\n");
    let o = tenant(&addr, &["delete", "acme", "--yes"]);
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let d: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(d["data"]["logins_removed"].as_u64(), Some(1), "{d}");
}

/// After the revocation a delete can stop part way: applied in part (exit 3,
/// run it again), never "nothing applied". Before it, a refusal is a refusal.
#[test]
fn a_delete_that_stops_after_the_revocation_is_applied_in_part() {
    for (what, reply, code, outcome) in [
        ("still running", &b"-ERR tenant revoked, 2 of its commands still running after 30s: data not erased, retry\r\n"[..], 3, None),
        ("not durable", b"-NOTDURABLE logins removed but not yet durable, quota row left, retry to finish: x\r\n", 3, None),
        ("quota row left", b"-ERR logins removed, quota row left, retry to remove it: x\r\n", 3, None),
        ("a storage error", b"-ERR storage error: disk full\r\n", 3, None),
        // Sent without a code: not read, so not a refusal; repeatable.
        ("its own tenant", b"-ERR an admin cannot delete its own tenant\r\n", 3, None),
        ("nothing changed", b"-ERR identity removal failed, nothing changed: io\r\n", 3, None),
        ("not the admin", b"-ERR [DENIED] admin privileges required\r\n", 5, Some("rejected")),
    ] {
        let (addr, _) = peer(reply);
        let o = tenant(&addr, &["delete", "acme", "--yes"]);
        assert_eq!(o.status.code(), Some(code), "{what}: {}", String::from_utf8_lossy(&o.stderr));
        let e: serde_json::Value = serde_json::from_slice(&o.stderr).unwrap();
        assert_eq!(e["error"]["write_outcome"].as_str(), outcome, "{what}: {e}");
        if code == 3 {
            assert!(e["error"]["message"].as_str().is_some_and(|m| m.contains("run it again")), "{what}: {e}");
        }
    }
}

#[test]
fn a_lost_or_unreadable_answer_is_unknown_and_not_resent() {
    for (what, reply) in [("lost", &b""[..]), ("unreadable", b"*1\r\n:16\r\n")] {
        let (addr, sent) = if reply.is_empty() {
            peer_closing()
        } else {
            peer(reply)
        };
        let o = tenant(&addr, &["erase", "acme", "--yes"]);
        assert_eq!(
            o.status.code(),
            Some(6),
            "{what}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(count(&sent, "SKEG.TENANT.ERASE"), 1, "{what}: sent again");
    }
}

/// A server that answers HELLO, then closes on the next command.
fn peer_closing() -> (String, Arc<Mutex<Vec<String>>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let sent = Arc::new(Mutex::new(Vec::new()));
    let s2 = Arc::clone(&sent);
    std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let mut buf = Vec::new();
        for i in 0..2 {
            let frame = loop {
                if let Ok(Some((f, used))) = skeg_resp3::parse_frame(&buf) {
                    buf.drain(..used);
                    break f;
                }
                let mut b = [0u8; 4096];
                match s.read(&mut b) {
                    Ok(0) | Err(_) => return,
                    Ok(n) => buf.extend_from_slice(&b[..n]),
                }
            };
            if let skeg_resp3::Frame::Array(a) = frame {
                s2.lock().unwrap().push(skeg_cli::resp::text(&a[0]));
            }
            if i == 0 {
                s.write_all(HELLO).unwrap();
            }
        }
    });
    (addr, sent)
}

#[test]
fn nothing_is_sent_without_a_confirmation() {
    let (addr, sent) = peer(b"*2\r\n:0\r\n:0\r\n");
    for args in [
        vec!["erase", "acme"],
        vec!["delete", "acme"],
        vec!["delete", "acme", "--no-input"],
    ] {
        let o = tenant(&addr, &args);
        assert_eq!(
            o.status.code(),
            Some(2),
            "{args:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
    }
    assert!(
        sent.lock().unwrap().is_empty(),
        "sent without a confirmation: {:?}",
        sent.lock().unwrap()
    );
}

/// On a terminal: the question says which command it is (erase leaves the
/// logins, delete revokes them); a no sends nothing; a yes goes to the target
/// the question named even when the profiles file changes meanwhile.
#[test]
fn the_terminal_confirmation_names_the_command_and_its_target() {
    let dir = tempfile::tempdir().unwrap();
    let (asked, at_asked) = peer(b"*3\r\n:0\r\n:0\r\n:1\r\n");
    let cfg = client_config(dir.path(), &asked);
    let (child, master, shown) = on_pty(&["tenant", "erase", "acme", "--client-config", &cfg]);
    wait_for(&shown, "[y/N]");
    assert!(
        String::from_utf8_lossy(&shown.lock().unwrap()).contains("not revoked"),
        "erase did not say it keeps the logins"
    );
    (&master).write_all(b"n\n").unwrap();
    assert!(!ended(child).success());
    let (child, master, shown) = on_pty(&["tenant", "delete", "acme", "--client-config", &cfg]);
    wait_for(&shown, "[y/N]");
    assert!(
        String::from_utf8_lossy(&shown.lock().unwrap()).contains("revoked"),
        "delete did not say it revokes"
    );
    let (other, at_other) = peer(b"*3\r\n:0\r\n:0\r\n:1\r\n");
    client_config(dir.path(), &other);
    (&master).write_all(b"y\n").unwrap();
    assert!(ended(child).success());
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(
        count(&at_asked, "SKEG.TENANT.ERASE"),
        0,
        "a no sent the erase"
    );
    assert_eq!(
        count(&at_asked, "SKEG.TENANT.DELETE"),
        1,
        "the delete missed the target the question named"
    );
    assert!(
        at_other.lock().unwrap().is_empty(),
        "the delete reached another target"
    );
}

/// An erase refusal is read by its code: an authority refusal applied
/// nothing; a line without a code, serve mode included, is reported in part.
#[test]
fn an_erase_refusal_is_read_by_its_code() {
    // Serve mode reaches the wire without a code: not read, so the erase is
    // reported in part and repeatable, never as nothing applied.
    let (addr, _) = peer(b"-ERR storage error: server is in serve mode (read-only)\r\n");
    assert_eq!(
        tenant(&addr, &["erase", "acme", "--yes"]).status.code(),
        Some(3)
    );
    let (addr, _) = peer(b"-ERR [DENIED] admin privileges required\r\n");
    let o = tenant(&addr, &["erase", "acme", "--yes"]);
    let e: serde_json::Value = serde_json::from_slice(&o.stderr).unwrap();
    assert_eq!(e["error"]["write_outcome"], "rejected", "{e}");
    let (addr, _) = peer(b"-ERR storage error: disk full\r\n");
    assert_eq!(
        tenant(&addr, &["erase", "acme", "--yes"]).status.code(),
        Some(3)
    );
}

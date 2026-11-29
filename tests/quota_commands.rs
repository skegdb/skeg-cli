//! `skeg-cli quota show|set`, through the binary, against a peer that records
//! what it is sent: limits as exact u64 decimals or "unlimited" (0 is not
//! unlimited), requested and observed kept apart, a read-back that fails or a
//! NOTDURABLE answer said as such, a lost answer unknown and not resent.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};

const HELLO: &[u8] = b"%2\r\n$6\r\nserver\r\n$4\r\nskeg\r\n$7\r\nversion\r\n$5\r\n0.8.0\r\n";

#[derive(Clone)]
enum On {
    Reply(Vec<u8>),
    Close,
}

fn peer(script: Vec<(&'static str, On)>) -> (String, Arc<Mutex<Vec<Vec<String>>>>) {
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
                let args: Vec<String> = a.iter().map(skeg_cli::resp::text).collect();
                let name = args[0].clone();
                s2.lock().unwrap().push(args);
                let on = if name == "HELLO" {
                    On::Reply(HELLO.to_vec())
                } else {
                    script.iter().find(|(n, _)| *n == name).map_or(
                        On::Reply(b"-ERR [UNKNOWN_COMMAND] unknown command\r\n".to_vec()),
                        |(_, o)| o.clone(),
                    )
                };
                match on {
                    On::Reply(r) => {
                        if s.write_all(&r).is_err() {
                            break;
                        }
                    }
                    On::Close => break,
                }
            }
        }
    });
    (addr, sent)
}

fn quota(addr: &str, args: &[&str]) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_skeg-cli"));
    c.arg("quota").args(args).args([
        "--addr",
        addr,
        "--client-config",
        "/nonexistent/skeg-quota/client.json",
        "--json",
    ]);
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().starts_with("SKEG_") {
            c.env_remove(k);
        }
    }
    c.stdin(Stdio::null()).output().unwrap()
}

fn out(o: &Output) -> serde_json::Value {
    serde_json::from_slice(&o.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout is not JSON ({e}): {} / {}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        )
    })
}

fn sent_named(sent: &Mutex<Vec<Vec<String>>>, name: &str) -> Vec<Vec<String>> {
    sent.lock()
        .unwrap()
        .iter()
        .filter(|a| a[0] == name)
        .cloned()
        .collect()
}

const GET_0_MAX: &[u8] = b"*2\r\n$1\r\n0\r\n$20\r\n18446744073709551615\r\n";

#[test]
fn show_keeps_zero_unlimited_and_the_whole_u64_apart() {
    let (addr, _) = peer(vec![("SKEG.QUOTA.GET", On::Reply(GET_0_MAX.to_vec()))]);
    let o = quota(&addr, &["show", "acme"]);
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let d = out(&o)["data"].clone();
    assert_eq!(
        (
            d["tenant"].as_str(),
            d["observed"]["max_vectors"].as_str(),
            d["observed"]["max_disk_bytes"].as_str()
        ),
        (Some("acme"), Some("0"), Some("18446744073709551615")),
        "{d}"
    );
    let (addr, _) = peer(vec![(
        "SKEG.QUOTA.GET",
        On::Reply(b"*2\r\n$1\r\n*\r\n$1\r\n*\r\n".to_vec()),
    )]);
    let d = out(&quota(&addr, &["show", "acme"]))["data"].clone();
    assert_eq!(d["observed"]["max_vectors"], "unlimited", "{d}");
}

#[test]
fn show_refuses_what_is_not_two_limits() {
    for (what, reply, code) in [
        (
            "three values",
            b"*3\r\n$1\r\n1\r\n$1\r\n2\r\n$1\r\n3\r\n".to_vec(),
            1,
        ),
        (
            "not a number",
            b"*2\r\n$3\r\nabc\r\n$1\r\n*\r\n".to_vec(),
            1,
        ),
        ("negative", b"*2\r\n$2\r\n-1\r\n$1\r\n*\r\n".to_vec(), 1),
        (
            "past u64",
            b"*2\r\n$20\r\n18446744073709551616\r\n$1\r\n*\r\n".to_vec(),
            1,
        ),
        ("integers, not text", b"*2\r\n:1\r\n:2\r\n".to_vec(), 1),
        ("unknown tenant", b"-ERR unknown tenant\r\n".to_vec(), 1),
        (
            "not the admin",
            b"-ERR [DENIED] admin privileges required\r\n".to_vec(),
            5,
        ),
    ] {
        let (addr, _) = peer(vec![("SKEG.QUOTA.GET", On::Reply(reply))]);
        let o = quota(&addr, &["show", "acme"]);
        assert_eq!(
            o.status.code(),
            Some(code),
            "{what}: {}",
            String::from_utf8_lossy(&o.stdout)
        );
        assert!(o.stdout.is_empty(), "{what}");
    }
}

/// A set confirmed and read back: the limits asked for and the limits seen,
/// side by side; nothing invented about the limits before.
#[test]
fn set_shows_requested_and_observed() {
    let (addr, sent) = peer(vec![
        ("SKEG.QUOTA.SET", On::Reply(b"+OK\r\n".to_vec())),
        (
            "SKEG.QUOTA.GET",
            On::Reply(b"*2\r\n$3\r\n100\r\n$1\r\n*\r\n".to_vec()),
        ),
    ]);
    let o = quota(
        &addr,
        &[
            "set",
            "acme",
            "--max-vectors",
            "100",
            "--max-disk-bytes",
            "unlimited",
        ],
    );
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let d = out(&o)["data"].clone();
    assert_eq!(
        (
            d["requested"]["max_vectors"].as_str(),
            d["requested"]["max_disk_bytes"].as_str()
        ),
        (Some("100"), Some("unlimited")),
        "{d}"
    );
    assert_eq!(
        (
            d["observed"]["max_vectors"].as_str(),
            d["durable"].as_bool(),
            d["verified"].as_bool()
        ),
        (Some("100"), Some(true), Some(true)),
        "{d}"
    );
    assert!(
        d.get("previous").is_none(),
        "a previous limit was invented: {d}"
    );
    assert_eq!(
        sent_named(&sent, "SKEG.QUOTA.SET")[0][1..],
        ["acme", "100", "*"]
    );
}

#[test]
fn a_failed_read_back_or_notdurable_is_not_a_plain_success() {
    let (addr, _) = peer(vec![
        ("SKEG.QUOTA.SET", On::Reply(b"+OK\r\n".to_vec())),
        ("SKEG.QUOTA.GET", On::Reply(b"-ERR busy\r\n".to_vec())),
    ]);
    let o = quota(
        &addr,
        &["set", "acme", "--max-vectors", "1", "--max-disk-bytes", "1"],
    );
    assert_eq!(
        o.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let j = out(&o);
    assert_eq!(
        (j["outcome"].as_str(), j["data"]["verified"].as_bool()),
        (Some("applied_unverified"), Some(false)),
        "{j}"
    );
    let (addr, _) = peer(vec![
        (
            "SKEG.QUOTA.SET",
            On::Reply(b"-NOTDURABLE setting quotas applied but not yet durable\r\n".to_vec()),
        ),
        (
            "SKEG.QUOTA.GET",
            On::Reply(b"*2\r\n$1\r\n1\r\n$1\r\n1\r\n".to_vec()),
        ),
    ]);
    let o = quota(
        &addr,
        &["set", "acme", "--max-vectors", "1", "--max-disk-bytes", "1"],
    );
    assert_eq!(
        o.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let d = out(&o)["data"].clone();
    assert_eq!(
        (d["durable"].as_bool(), d["verified"].as_bool()),
        (Some(false), Some(true)),
        "a NOTDURABLE answer became durable: {d}"
    );
}

#[test]
fn a_lost_answer_is_unknown_and_not_resent() {
    let (addr, sent) = peer(vec![("SKEG.QUOTA.SET", On::Close)]);
    let o = quota(
        &addr,
        &["set", "acme", "--max-vectors", "1", "--max-disk-bytes", "1"],
    );
    assert_eq!(
        o.status.code(),
        Some(6),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert_eq!(sent_named(&sent, "SKEG.QUOTA.SET").len(), 1);
}

#[test]
fn set_needs_both_limits_as_numbers_or_unlimited() {
    let (addr, sent) = peer(vec![("SKEG.QUOTA.SET", On::Reply(b"+OK\r\n".to_vec()))]);
    for args in [
        vec!["set", "acme", "--max-vectors", "1"],
        vec![
            "set",
            "acme",
            "--max-vectors",
            "-1",
            "--max-disk-bytes",
            "1",
        ],
        vec![
            "set",
            "acme",
            "--max-vectors",
            "1.5",
            "--max-disk-bytes",
            "1",
        ],
        vec![
            "set",
            "acme",
            "--max-vectors",
            "18446744073709551616",
            "--max-disk-bytes",
            "1",
        ],
    ] {
        let o = quota(&addr, &args);
        assert_eq!(
            o.status.code(),
            Some(2),
            "{args:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
    }
    assert!(
        sent.lock().unwrap().is_empty(),
        "an invalid set reached the server"
    );
}

#[test]
fn a_set_refused_in_serve_mode_is_refused() {
    let (addr, _) = peer(vec![(
        "SKEG.QUOTA.SET",
        On::Reply(
            b"-ERR server is in serve mode (read-only): credentials and quotas are not changed\r\n"
                .to_vec(),
        ),
    )]);
    let o = quota(
        &addr,
        &["set", "acme", "--max-vectors", "1", "--max-disk-bytes", "1"],
    );
    assert_eq!(
        o.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let e: serde_json::Value = serde_json::from_slice(&o.stderr).unwrap();
    assert_eq!(e["error"]["write_outcome"], "rejected", "{e}");
}

/// A read-back that succeeds with other limits than asked for: read, but not
/// matching - the difference named, exit 3, the set not sent again; with
/// NOTDURABLE too, both outcomes kept.
#[test]
fn a_read_back_with_other_limits_is_named_as_such() {
    let (addr, sent) = peer(vec![
        ("SKEG.QUOTA.SET", On::Reply(b"+OK\r\n".to_vec())),
        (
            "SKEG.QUOTA.GET",
            On::Reply(b"*2\r\n$2\r\n50\r\n$1\r\n*\r\n".to_vec()),
        ),
    ]);
    let o = quota(
        &addr,
        &[
            "set",
            "acme",
            "--max-vectors",
            "100",
            "--max-disk-bytes",
            "unlimited",
        ],
    );
    assert_eq!(
        o.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let j = out(&o);
    let d = &j["data"];
    assert_eq!(
        (
            d["verified"].as_bool(),
            d["matches_requested"].as_bool(),
            j["outcome"].as_str()
        ),
        (Some(true), Some(false), Some("applied_differs")),
        "{j}"
    );
    assert_eq!(
        (
            d["differs"]["max_vectors"]["requested"].as_str(),
            d["differs"]["max_vectors"]["observed"].as_str()
        ),
        (Some("100"), Some("50")),
        "{j}"
    );
    assert!(d["differs"].get("max_disk_bytes").is_none(), "{j}");
    assert_eq!(
        sent_named(&sent, "SKEG.QUOTA.SET").len(),
        1,
        "the set was sent again"
    );
    let (addr, _) = peer(vec![
        (
            "SKEG.QUOTA.SET",
            On::Reply(b"-NOTDURABLE setting quotas applied but not yet durable\r\n".to_vec()),
        ),
        (
            "SKEG.QUOTA.GET",
            On::Reply(b"*2\r\n$2\r\n50\r\n$1\r\n*\r\n".to_vec()),
        ),
    ]);
    let o = quota(
        &addr,
        &[
            "set",
            "acme",
            "--max-vectors",
            "100",
            "--max-disk-bytes",
            "unlimited",
        ],
    );
    assert_eq!(o.status.code(), Some(3));
    let d = out(&o)["data"].clone();
    assert_eq!(
        (d["durable"].as_bool(), d["matches_requested"].as_bool()),
        (Some(false), Some(false)),
        "{d}"
    );
}

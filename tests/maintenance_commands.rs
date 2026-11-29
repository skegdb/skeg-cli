//! `skeg-cli maintenance status|run`, through the binary, against a peer that
//! records what it is sent: HEALTH's state and CHECK's problems as the server
//! words them (only OK is health; PARTIAL and UNASSESSED are not), each job's
//! answer by its own shape, RECLAIM confirmed for the whole store, and a lost
//! answer unknown - not resent, no cancel promised.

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

fn bulk(s: &str) -> Vec<u8> {
    format!("${}\r\n{s}\r\n", s.len()).into_bytes()
}

fn maintenance(addr: &str, args: &[&str]) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_skeg-cli"));
    c.arg("maintenance").args(args).args([
        "--addr",
        addr,
        "--client-config",
        "/nonexistent/skeg-maint/client.json",
        "--json",
    ]);
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().starts_with("SKEG_") {
            c.env_remove(k);
        }
    }
    c.stdin(Stdio::null()).output().unwrap()
}

fn data(o: &Output) -> serde_json::Value {
    serde_json::from_slice::<serde_json::Value>(&o.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout is not JSON ({e}): {} / {}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        )
    })["data"]
        .clone()
}

fn named(sent: &Mutex<Vec<Vec<String>>>, name: &str) -> usize {
    sent.lock().unwrap().iter().filter(|a| a[0] == name).count()
}

/// Only OK is health: DEGRADED, CRITICAL, PARTIAL and UNASSESSED exit 3 with
/// their state; a state not in the list, or no state line, is unreadable.
#[test]
fn only_an_ok_state_is_health() {
    for (state, code) in [
        ("OK", 0),
        ("DEGRADED", 3),
        ("CRITICAL", 3),
        ("PARTIAL", 3),
        ("UNASSESSED", 3),
    ] {
        let (addr, _) = peer(vec![(
            "SKEG.HEALTH",
            On::Reply(bulk(&format!(
                "state {state}\nruns_total 3\nworst_runs 2 shard 1\n"
            ))),
        )]);
        let o = maintenance(&addr, &["status", "idx"]);
        assert_eq!(
            o.status.code(),
            Some(code),
            "{state}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        let d = data(&o);
        assert_eq!(
            (d["state"].as_str(), d["healthy"].as_bool()),
            (Some(state), Some(state == "OK")),
            "{state}: {d}"
        );
        assert_eq!(
            d["details"][0],
            serde_json::json!(["runs_total", "3"]),
            "{d}"
        );
    }
    for (what, text) in [
        ("an unknown state", "state FINE\n"),
        ("no state line", "runs_total 3\n"),
    ] {
        let (addr, _) = peer(vec![("SKEG.HEALTH", On::Reply(bulk(text)))]);
        let o = maintenance(&addr, &["status", "idx"]);
        assert_eq!(
            o.status.code(),
            Some(1),
            "{what}: {}",
            String::from_utf8_lossy(&o.stdout)
        );
    }
}

#[test]
fn check_lists_its_problems_or_says_ok() {
    let ok = bulk("state OK\n");
    let (addr, _) = peer(vec![
        ("SKEG.HEALTH", On::Reply(ok.clone())),
        ("SKEG.CHECK", On::Reply(bulk("OK\n"))),
    ]);
    let o = maintenance(&addr, &["status", "idx", "--check"]);
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(data(&o)["problems"], serde_json::json!([]));
    let (addr, _) = peer(vec![
        ("SKEG.HEALTH", On::Reply(ok.clone())),
        (
            "SKEG.CHECK",
            On::Reply(bulk(
                "shard 2: graph unreachable rows 3\nshard 5: payload missing\n",
            )),
        ),
    ]);
    let o = maintenance(&addr, &["status", "idx", "--check"]);
    assert_eq!(
        o.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let d = data(&o);
    assert_eq!(
        (
            d["problems"][0]["shard"].as_u64(),
            d["problems"][1]["problem"].as_str()
        ),
        (Some(2), Some("payload missing")),
        "{d}"
    );
    let (addr, _) = peer(vec![
        ("SKEG.HEALTH", On::Reply(ok)),
        ("SKEG.CHECK", On::Reply(bulk("everything is fine\n"))),
    ]);
    assert_eq!(
        maintenance(&addr, &["status", "idx", "--check"])
            .status
            .code(),
        Some(1),
        "an unreadable CHECK was accepted"
    );
}

/// Each job is confirmed by its own answer; a lost one is unknown, not resent.
#[test]
fn each_job_answers_in_its_own_shape() {
    let (addr, _) = peer(vec![
        ("SKEG.VINDEX.CONSOLIDATE", On::Reply(b"+OK\r\n".to_vec())),
        ("SKEG.VINDEX.RESHARD", On::Reply(b":56\r\n".to_vec())),
        ("SKEG.VINDEX.OVERLAP", On::Reply(b":22\r\n".to_vec())),
    ]);
    assert_eq!(
        maintenance(&addr, &["run", "consolidate", "idx"])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        data(&maintenance(&addr, &["run", "reshard", "idx"]))["rows_moved"].as_u64(),
        Some(56)
    );
    assert_eq!(
        data(&maintenance(&addr, &["run", "overlap", "idx"]))["replicas_written"].as_u64(),
        Some(22)
    );
    for (what, cmd, reply) in [
        (
            "consolidate as an integer",
            "consolidate",
            b":1\r\n".to_vec(),
        ),
        ("reshard as OK", "reshard", b"+OK\r\n".to_vec()),
        ("reshard negative", "reshard", b":-1\r\n".to_vec()),
    ] {
        let name = if cmd == "consolidate" {
            "SKEG.VINDEX.CONSOLIDATE"
        } else {
            "SKEG.VINDEX.RESHARD"
        };
        let (addr, _) = peer(vec![(name, On::Reply(reply))]);
        assert_eq!(
            maintenance(&addr, &["run", cmd, "idx"]).status.code(),
            Some(6),
            "{what}"
        );
    }
    let (addr, sent) = peer(vec![("SKEG.VINDEX.CONSOLIDATE", On::Close)]);
    let o = maintenance(&addr, &["run", "consolidate", "idx"]);
    assert_eq!(
        o.status.code(),
        Some(6),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert_eq!(
        named(&sent, "SKEG.VINDEX.CONSOLIDATE"),
        1,
        "a job with a lost answer was sent again"
    );
    let e: serde_json::Value = serde_json::from_slice(&o.stderr).unwrap();
    assert!(
        !e["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("cancel"),
        "a cancel was promised: {e}"
    );
}

/// RECLAIM works on the whole store: confirmed first, then its bytes freed.
#[test]
fn reclaim_is_confirmed_for_the_whole_store() {
    let (addr, sent) = peer(vec![("SKEG.RECLAIM", On::Reply(b":4096\r\n".to_vec()))]);
    assert_eq!(
        maintenance(&addr, &["run", "reclaim"]).status.code(),
        Some(2)
    );
    assert_eq!(
        named(&sent, "SKEG.RECLAIM"),
        0,
        "reclaim sent without a confirmation"
    );
    let o = maintenance(&addr, &["run", "reclaim", "--yes"]);
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let d = data(&o);
    assert_eq!(
        (d["scope"].as_str(), d["bytes_freed"].as_u64()),
        (Some("store"), Some(4096)),
        "{d}"
    );
    let (addr, _) = peer(vec![(
        "SKEG.RECLAIM",
        On::Reply(b"-ERR [DENIED] admin privileges required\r\n".to_vec()),
    )]);
    assert_eq!(
        maintenance(&addr, &["run", "reclaim", "--yes"])
            .status
            .code(),
        Some(5)
    );
}

#[test]
fn a_busy_server_is_not_retried() {
    let (addr, sent) = peer(vec![(
        "SKEG.VINDEX.RESHARD",
        On::Reply(b"-BACKPRESSURE another placement job is running on this store\r\n".to_vec()),
    )]);
    let o = maintenance(&addr, &["run", "reshard", "idx"]);
    assert_eq!(
        o.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(
        named(&sent, "SKEG.VINDEX.RESHARD"),
        1,
        "a busy answer was retried"
    );
    let (addr, sent) = peer(vec![]);
    assert_eq!(
        maintenance(&addr, &["run", "overlap", "idx", "--tau", "-1"])
            .status
            .code(),
        Some(2)
    );
    assert!(sent.lock().unwrap().is_empty());
}

/// CHECK confirms health only by its OK marker: an empty answer, or one of
/// blank lines, is unreadable, never "no problems".
#[test]
fn an_empty_check_is_not_a_clean_one() {
    for (what, text) in [("empty", ""), ("blank lines", "\n\n")] {
        let (addr, _) = peer(vec![
            ("SKEG.HEALTH", On::Reply(bulk("state OK\n"))),
            ("SKEG.CHECK", On::Reply(bulk(text))),
        ]);
        let o = maintenance(&addr, &["status", "idx", "--check"]);
        assert_eq!(
            o.status.code(),
            Some(1),
            "{what}: {}",
            String::from_utf8_lossy(&o.stdout)
        );
    }
}

/// A job's error after it started does not prove nothing changed: unknown
/// (exit 6), sent once; NOTDURABLE keeps what it says; a refusal sure to come
/// before any effect stays a refusal.
#[test]
fn a_job_error_is_not_taken_for_nothing_applied() {
    for (what, name, args, reply, code, outcome) in [
        ("reshard failing in its moves", "SKEG.VINDEX.RESHARD", vec!["run", "reshard", "idx"], &b"-ERR storage error: shard 3: io error\r\n"[..], 6, Some("unknown")),
        ("reclaim failing part way", "SKEG.RECLAIM", vec!["run", "reclaim", "--yes"], b"-ERR storage error: shard 2: compaction failed\r\n", 6, Some("unknown")),
        ("reshard not durable", "SKEG.VINDEX.RESHARD", vec!["run", "reshard", "idx"], b"-NOTDURABLE moved but not yet durable\r\n", 3, Some("confirmed")),
        // Decided before any effect, but sent without a code: the CLI cannot
        // tell them from a fault, so it says unknown rather than read them.
        ("too few vectors", "SKEG.VINDEX.RESHARD", vec!["run", "reshard", "idx"], b"-ERR storage error: not enough live vectors to train a router: 0\r\n", 6, Some("unknown")),
        ("no router yet", "SKEG.VINDEX.OVERLAP", vec!["run", "overlap", "idx"], b"-ERR storage error: vindex 'x::idx' has no semantic router; reshard first\r\n", 6, Some("unknown")),
        ("absent index", "SKEG.VINDEX.OVERLAP", vec!["run", "overlap", "idx"], b"-ERR [NOT_FOUND] vindex 'idx' not found; SKEG.VINDEX.LIST lists the indexes you can see\r\n", 1, Some("rejected")),
    ] {
        let (addr, sent) = peer(vec![(name, On::Reply(reply.to_vec()))]);
        let o = maintenance(&addr, &args);
        assert_eq!(o.status.code(), Some(code), "{what}: {}", String::from_utf8_lossy(&o.stderr));
        let e: serde_json::Value = serde_json::from_slice(&o.stderr).unwrap();
        assert_eq!(e["error"]["write_outcome"].as_str(), outcome, "{what}: {e}");
        assert_eq!(named(&sent, name), 1, "{what}: sent again");
    }
}

//! `skeg-cli index create|drop`, through the binary, against a peer that
//! records what it is sent: a create confirmed by `+OK` whose parameters are
//! read back from INFO (a failed read-back is a creation unverified, never
//! one undone), IFNOTEXISTS never claimed as a new index, flat only with its
//! data declared ephemeral, the kind sent as given; a drop confirmed before
//! anything is sent, an absent index said as such, a lost answer unknown
//! and not sent again. And what INFO and LIST must be on the wire.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};

const HELLO: &[u8] = b"%2\r\n$6\r\nserver\r\n$4\r\nskeg\r\n$7\r\nversion\r\n$5\r\n0.8.0\r\n";
const INFO_OK: &[u8] = b"%5\r\n+dim\r\n:8\r\n+kind\r\n+tq2\r\n+backend\r\n+disk\r\n+persistence\r\n+durable\r\n+count\r\n:0\r\n";

/// What the peer does when sent a command named so: answer with bytes, or
/// close the connection.
#[derive(Clone)]
enum On {
    Reply(Vec<u8>),
    Close,
}

/// A server that answers each command by name per `script`, and records every
/// command it is sent (all its arguments).
fn peer(script: Vec<(&'static str, On)>) -> (String, Arc<Mutex<Vec<Vec<String>>>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let sent = Arc::new(Mutex::new(Vec::new()));
    let s2 = Arc::clone(&sent);
    std::thread::spawn(move || {
        for conn in l.incoming() {
            let Ok(mut s) = conn else { return };
            let mut buf = Vec::new();
            loop {
                let frame = loop {
                    if let Ok(Some((f, used))) = skeg_resp3::parse_frame(&buf) {
                        buf.drain(..used);
                        break f;
                    }
                    let mut b = [0u8; 4096];
                    match s.read(&mut b) {
                        Ok(0) | Err(_) => break skeg_resp3::Frame::Null,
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

fn index(addr: &str, args: &[&str]) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_skeg-cli"));
    c.arg("index").args(args).args([
        "--addr",
        addr,
        "--client-config",
        "/nonexistent/skeg-index/client.json",
    ]);
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().starts_with("SKEG_") {
            c.env_remove(k);
        }
    }
    c.stdin(Stdio::null()).output().unwrap()
}

fn stdout_json(o: &Output) -> serde_json::Value {
    serde_json::from_slice(&o.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout is not JSON ({e}): {} / {}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        )
    })
}

fn commands(sent: &Mutex<Vec<Vec<String>>>, name: &str) -> Vec<Vec<String>> {
    sent.lock()
        .unwrap()
        .iter()
        .filter(|a| a[0] == name)
        .cloned()
        .collect()
}

#[test]
fn a_create_shows_the_parameters_the_server_kept() {
    let (addr, sent) = peer(vec![
        ("SKEG.VINDEX.CREATE", On::Reply(b"+OK\r\n".to_vec())),
        ("SKEG.VINDEX.INFO", On::Reply(INFO_OK.to_vec())),
    ]);
    let o = index(
        &addr,
        &[
            "create",
            "idx",
            "--dim",
            "8",
            "--kind",
            "tq4",
            "--backend",
            "disk",
            "--json",
        ],
    );
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let d = stdout_json(&o)["data"].clone();
    assert_eq!(
        (
            d["created"].as_bool(),
            d["verified"].as_bool(),
            d["effective"]["kind"].as_str()
        ),
        (Some(true), Some(true), Some("tq2")),
        "{d}"
    );
    let create = commands(&sent, "SKEG.VINDEX.CREATE");
    assert_eq!(create.len(), 1);
    assert_eq!(
        create[0][1..],
        [
            "idx",
            "8",
            "KIND",
            "tq4",
            "BACKEND",
            "disk",
            "PERSISTENCE",
            "durable"
        ],
        "the kind was not sent as given"
    );
}

/// `+OK` and then an INFO that fails: the index was created, its parameters
/// are not verified - exit 3, never "not created".
#[test]
fn a_failed_read_back_is_a_creation_unverified() {
    let (addr, _) = peer(vec![
        ("SKEG.VINDEX.CREATE", On::Reply(b"+OK\r\n".to_vec())),
        ("SKEG.VINDEX.INFO", On::Reply(b"-ERR busy\r\n".to_vec())),
    ]);
    let o = index(
        &addr,
        &["create", "idx", "--dim", "8", "--backend", "disk", "--json"],
    );
    assert_eq!(
        o.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let j = stdout_json(&o);
    assert_eq!(
        (
            j["outcome"].as_str(),
            j["data"]["created"].as_bool(),
            j["data"]["verified"].as_bool()
        ),
        (Some("created_unverified"), Some(true), Some(false)),
        "{j}"
    );
}

#[test]
fn if_not_exists_never_claims_a_new_index() {
    let (addr, sent) = peer(vec![
        ("SKEG.VINDEX.CREATE", On::Reply(b"+OK\r\n".to_vec())),
        ("SKEG.VINDEX.INFO", On::Reply(INFO_OK.to_vec())),
    ]);
    let o = index(
        &addr,
        &[
            "create",
            "idx",
            "--dim",
            "8",
            "--backend",
            "disk",
            "--if-not-exists",
            "--json",
        ],
    );
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let d = stdout_json(&o)["data"].clone();
    assert!(
        d["created"].is_null(),
        "IFNOTEXISTS claimed a new index: {d}"
    );
    assert_eq!(
        commands(&sent, "SKEG.VINDEX.CREATE")[0]
            .last()
            .map(String::as_str),
        Some("IFNOTEXISTS")
    );
}

#[test]
fn a_refused_create_is_refused() {
    let (addr, _) = peer(vec![(
        "SKEG.VINDEX.CREATE",
        On::Reply(b"-ERR [EXISTS] vindex 'idx' already exists\r\n".to_vec()),
    )]);
    let o = index(
        &addr,
        &["create", "idx", "--dim", "8", "--backend", "disk", "--json"],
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

/// flat holds its data in memory only: it is created only when that is said,
/// and the output says it again.
#[test]
fn flat_is_created_only_with_its_data_declared_ephemeral() {
    let (addr, sent) = peer(vec![
        ("SKEG.VINDEX.CREATE", On::Reply(b"+OK\r\n".to_vec())),
        ("SKEG.VINDEX.INFO", On::Reply(INFO_OK.to_vec())),
    ]);
    let o = index(&addr, &["create", "fl", "--dim", "8", "--backend", "flat"]);
    assert_eq!(
        o.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(
        sent.lock().unwrap().is_empty(),
        "flat without --persistence ephemeral reached the server"
    );
    let o = index(
        &addr,
        &[
            "create",
            "fl",
            "--dim",
            "8",
            "--kind",
            "f32",
            "--backend",
            "flat",
            "--persistence",
            "ephemeral",
        ],
    );
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(
        String::from_utf8_lossy(&o.stdout).contains("lost at restart"),
        "{}",
        String::from_utf8_lossy(&o.stdout)
    );
}

/// Without a terminal to ask and without --yes, nothing is connected or sent.
#[test]
fn a_drop_is_confirmed_before_it_is_sent() {
    let (addr, sent) = peer(vec![("SKEG.VINDEX.DROP", On::Reply(b"+OK\r\n".to_vec()))]);
    let o = index(&addr, &["drop", "idx"]);
    assert_eq!(
        o.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(
        sent.lock().unwrap().is_empty(),
        "a drop with no confirmation reached the server"
    );
    let o = index(&addr, &["drop", "idx", "--yes", "--json"]);
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(commands(&sent, "SKEG.VINDEX.DROP").len(), 1);
}

#[test]
fn a_drop_of_an_absent_index_says_so() {
    let (addr, _) = peer(vec![("SKEG.VINDEX.DROP", On::Reply(b"-ERR [NOT_FOUND] vindex 'ghost' not found; SKEG.VINDEX.LIST lists the indexes you can see\r\n".to_vec()))]);
    let o = index(&addr, &["drop", "ghost", "--yes", "--json"]);
    assert_eq!(o.status.code(), Some(1));
    let e: serde_json::Value = serde_json::from_slice(&o.stderr).unwrap();
    assert!(
        e["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("not found")),
        "{e}"
    );
}

/// A drop whose answer is lost: unknown, exit 6, sent once.
#[test]
fn a_drop_whose_answer_is_lost_is_unknown_and_not_sent_again() {
    let (addr, sent) = peer(vec![("SKEG.VINDEX.DROP", On::Close)]);
    let o = index(&addr, &["drop", "idx", "--yes", "--json"]);
    assert_eq!(
        o.status.code(),
        Some(6),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert_eq!(
        commands(&sent, "SKEG.VINDEX.DROP").len(),
        1,
        "a drop with a lost answer was sent again"
    );
}

/// What INFO and LIST must be on the wire: text fields as text (an error frame
/// is not a kind), valid UTF-8, a dimension in the server's range, no empty
/// required field.
#[test]
fn info_and_list_are_checked_on_their_wire_types() {
    for (what, info) in [
        ("kind as an error frame", b"%5\r\n+dim\r\n:8\r\n+kind\r\n-tq2\r\n+backend\r\n+disk\r\n+persistence\r\n+durable\r\n+count\r\n:0\r\n".to_vec()),
        ("kind not UTF-8", b"%5\r\n+dim\r\n:8\r\n+kind\r\n$3\r\nt\xffq\r\n+backend\r\n+disk\r\n+persistence\r\n+durable\r\n+count\r\n:0\r\n".to_vec()),
        ("dim past the server's range", b"%5\r\n+dim\r\n:65537\r\n+kind\r\n+tq2\r\n+backend\r\n+disk\r\n+persistence\r\n+durable\r\n+count\r\n:0\r\n".to_vec()),
    ] {
        let (addr, _) = peer(vec![("SKEG.VINDEX.INFO", On::Reply(info))]);
        let o = index(&addr, &["describe", "idx", "--json"]);
        assert_eq!(o.status.code(), Some(1), "{what}: {}", String::from_utf8_lossy(&o.stdout));
    }
    for (what, line) in [
        ("an empty name", "name= dim=8 kind=tq2 backend=disk\n"),
        ("dim zero", "name=i dim=0 kind=tq2 backend=disk\n"),
        ("an empty kind", "name=i dim=8 kind= backend=disk\n"),
    ] {
        let (addr, _) = peer(vec![(
            "SKEG.VINDEX.LIST",
            On::Reply(format!("${}\r\n{line}\r\n", line.len()).into_bytes()),
        )]);
        let o = index(&addr, &["list", "--json"]);
        assert_eq!(
            o.status.code(),
            Some(1),
            "{what}: {}",
            String::from_utf8_lossy(&o.stdout)
        );
    }
}

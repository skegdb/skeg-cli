//! `skeg-cli kv` and `skeg-cli vector`, through the binary, against peers that
//! answer with the texts skeg 930e1291e9aa gave (tests/fixtures/ux06) and keep
//! every request they were sent: absent, empty and binary values kept apart,
//! each write confirmed only by its own command's answer, a lost answer an
//! unknown outcome that is never sent again.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::{Command, Output, Stdio};
use std::sync::mpsc;

use skeg_resp3::Frame;

const HELLO: &[u8] = b"%2\r\n$6\r\nserver\r\n$4\r\nskeg\r\n$7\r\nversion\r\n$5\r\n0.8.0\r\n";

/// What a peer does after HELLO, for each command it reads in turn.
enum Then {
    Reply(Vec<u8>),
    /// Read the command and close without answering.
    Hang,
}

/// A server answering HELLO, then each command with its `Then`; the commands
/// it was sent come back on the receiver, HELLO left out.
fn peer(script: Vec<Then>) -> (String, mpsc::Receiver<Vec<Vec<u8>>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let Ok((mut s, _)) = l.accept() else { return };
        let mut buf = Vec::new();
        let next = |s: &mut std::net::TcpStream, buf: &mut Vec<u8>| -> Option<Vec<Vec<u8>>> {
            loop {
                if let Ok(Some((f, used))) = skeg_resp3::parse_frame(buf) {
                    buf.drain(..used);
                    let Frame::Array(items) = f else { return None };
                    return Some(items.into_iter().map(|i| if let Frame::Bulk(b) = i { b.to_vec() } else { Vec::new() }).collect());
                }
                let mut b = [0u8; 65536];
                match s.read(&mut b) {
                    Ok(0) | Err(_) => return None,
                    Ok(n) => buf.extend_from_slice(&b[..n]),
                }
            }
        };
        if next(&mut s, &mut buf).is_none() || s.write_all(HELLO).is_err() {
            return;
        }
        for step in script {
            let Some(cmd) = next(&mut s, &mut buf) else { return };
            let _ = tx.send(cmd);
            match step {
                Then::Reply(r) => {
                    if s.write_all(&r).is_err() {
                        return;
                    }
                }
                Then::Hang => return,
            }
        }
        while let Some(cmd) = next(&mut s, &mut buf) {
            let _ = tx.send(cmd);
        }
    });
    (addr, rx)
}

fn bulk(b: &[u8]) -> Vec<u8> {
    let mut v = format!("${}\r\n", b.len()).into_bytes();
    v.extend_from_slice(b);
    v.extend_from_slice(b"\r\n");
    v
}

fn r(s: &str) -> Then {
    Then::Reply(s.as_bytes().to_vec())
}

fn cli(addr: &str, args: &[&str], stdin: Option<&[u8]>) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_skeg-cli"));
    c.args(args).args(["--addr", addr, "--client-config", "/nonexistent/skeg-ux06/client.json"]);
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().starts_with("SKEG_") {
            c.env_remove(k);
        }
    }
    c.stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() }).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = c.spawn().unwrap();
    if let Some(input) = stdin {
        child.stdin.take().unwrap().write_all(input).unwrap();
    }
    child.wait_with_output().unwrap()
}

fn json(o: &Output) -> serde_json::Value {
    serde_json::from_slice(&o.stdout).unwrap_or_else(|e| panic!("stdout is not JSON ({e}): {} / {}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)))
}

fn err_json(o: &Output) -> serde_json::Value {
    serde_json::from_slice(&o.stderr).unwrap_or_else(|e| panic!("stderr is not JSON ({e}): {}", String::from_utf8_lossy(&o.stderr)))
}

fn sent(rx: &mpsc::Receiver<Vec<Vec<u8>>>) -> Vec<Vec<Vec<u8>>> {
    rx.try_iter().collect()
}

fn cmd(parts: &[&[u8]]) -> Vec<Vec<u8>> {
    parts.iter().map(|p| p.to_vec()).collect()
}

// ── kv get ───────────────────────────────────────────────────────────

#[test]
fn absent_empty_and_binary_values_stay_apart_in_json() {
    let (addr, rx) = peer(vec![r("_\r\n")]);
    let j = json(&cli(&addr, &["kv", "get", "k", "--json"], None));
    assert_eq!((j["outcome"].as_str(), j["data"]["found"].as_bool(), &j["data"]["value"]), (Some("ok"), Some(false), &serde_json::Value::Null), "{j}");
    assert_eq!(sent(&rx), vec![cmd(&[b"GET", b"k"])]);

    let (addr, _) = peer(vec![Then::Reply(bulk(b""))]);
    let j = json(&cli(&addr, &["kv", "get", "e", "--json"], None));
    assert_eq!((j["data"]["found"].as_bool(), j["data"]["value"]["data"].as_str()), (Some(true), Some("")), "{j}");

    let (addr, _) = peer(vec![Then::Reply(bulk(&[0, 1, 2, 3, 0xff]))]);
    let j = json(&cli(&addr, &["kv", "get", "bin", "--json"], None));
    assert_eq!((j["data"]["value"]["encoding"].as_str(), j["data"]["value"]["data"].as_str()), (Some("base64"), Some("AAECA/8=")), "{j}");
}

#[test]
fn raw_writes_the_bytes_alone_and_an_absent_key_is_its_own_exit() {
    let (addr, _) = peer(vec![Then::Reply(bulk(&[0, 0xff, b'\n']))]);
    let o = cli(&addr, &["kv", "get", "bin", "--raw"], None);
    assert_eq!((o.status.code(), o.stdout.as_slice()), (Some(0), [0u8, 0xff, b'\n'].as_slice()));

    let (addr, _) = peer(vec![Then::Reply(bulk(b""))]);
    let o = cli(&addr, &["kv", "get", "e", "--raw"], None);
    assert_eq!((o.status.code(), o.stdout.len()), (Some(0), 0), "an empty value is found");

    let (addr, _) = peer(vec![r("_\r\n")]);
    let o = cli(&addr, &["kv", "get", "k", "--raw"], None);
    assert_eq!((o.status.code(), o.stdout.len()), (Some(1), 0), "absent is not empty: {}", String::from_utf8_lossy(&o.stderr));
}

#[test]
fn text_output_escapes_control_bytes_and_shows_absent_and_empty() {
    let (addr, _) = peer(vec![Then::Reply(bulk(b"a\x1b]0;x\x07b"))]);
    let o = cli(&addr, &["kv", "get", "t"], None);
    let text = String::from_utf8(o.stdout).unwrap();
    assert!(!text.contains('\x1b') && !text.contains('\x07'), "{text:?}");
    let (addr, _) = peer(vec![r("_\r\n")]);
    let absent = String::from_utf8(cli(&addr, &["kv", "get", "k"], None).stdout).unwrap();
    let (addr, _) = peer(vec![Then::Reply(bulk(b""))]);
    let empty = String::from_utf8(cli(&addr, &["kv", "get", "e"], None).stdout).unwrap();
    assert_ne!(absent, empty);
    assert_eq!(empty.trim_end(), "\"\"");
}

// ── kv set / append ──────────────────────────────────────────────────

#[test]
fn set_takes_exactly_one_value_source() {
    let (addr, rx) = peer(vec![r("+OK\r\n")]);
    let o = cli(&addr, &["kv", "set", "k", "--stdin", "--json"], Some(&[0, 1, 0xff]));
    assert_eq!(o.status.code(), Some(0), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(sent(&rx), vec![cmd(&[b"SET", b"k", &[0, 1, 0xff]])]);

    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("v.bin");
    std::fs::write(&f, b"from file").unwrap();
    let (addr, rx) = peer(vec![r("+OK\r\n")]);
    assert_eq!(cli(&addr, &["kv", "set", "k", "--value-file", f.to_str().unwrap()], None).status.code(), Some(0));
    assert_eq!(sent(&rx), vec![cmd(&[b"SET", b"k", b"from file"])]);

    let (addr, rx) = peer(vec![r("+OK\r\n")]);
    assert_eq!(cli(&addr, &["kv", "set", "k", "--value", ""], None).status.code(), Some(0), "an empty value is a value");
    assert_eq!(sent(&rx), vec![cmd(&[b"SET", b"k", b""])]);

    for bad in [vec!["kv", "set", "k"], vec!["kv", "set", "k", "--value", "a", "--stdin"], vec!["kv", "set", "k", "v"]] {
        let (addr, rx) = peer(vec![]);
        let o = cli(&addr, &bad, None);
        assert_eq!(o.status.code(), Some(2), "{bad:?}: {}", String::from_utf8_lossy(&o.stderr));
        assert!(sent(&rx).is_empty(), "{bad:?} sent something");
    }
}

#[test]
fn a_reserved_key_refusal_is_rejected_and_shown_as_the_server_words_it() {
    let refusal = "-ERR ERR the key lies in the reserved payload namespace (\\0vp/\\0vq)\r\n";
    let (addr, _) = peer(vec![r(refusal)]);
    let o = cli(&addr, &["kv", "set", "k", "--value", "v", "--json"], None);
    assert_eq!(o.status.code(), Some(1));
    let e = err_json(&o);
    assert_eq!(e["error"]["write_outcome"], "rejected", "{e}");
    assert!(e["error"]["message"].as_str().unwrap().contains("ERR ERR the key lies in the reserved"), "{e}");
}

#[test]
fn a_set_whose_answer_is_lost_is_unknown_and_not_sent_again() {
    let (addr, rx) = peer(vec![Then::Hang]);
    let o = cli(&addr, &["kv", "set", "k", "--value", "v", "--json"], None);
    assert_eq!(o.status.code(), Some(6), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(err_json(&o)["error"]["write_outcome"], "unknown");
    assert_eq!(sent(&rx).len(), 1);
}

#[test]
fn append_reports_the_new_length() {
    let (addr, rx) = peer(vec![r(":3\r\n")]);
    let j = json(&cli(&addr, &["kv", "append", "k", "--value", "ab", "--json"], None));
    assert_eq!(j["data"]["length"].as_u64(), Some(3), "{j}");
    assert_eq!(sent(&rx), vec![cmd(&[b"APPEND", b"k", b"ab"])]);
}

#[test]
fn a_write_answered_with_another_commands_reply_is_unknown() {
    let (addr, _) = peer(vec![r(":1\r\n")]);
    let o = cli(&addr, &["kv", "set", "k", "--value", "v", "--json"], None);
    assert_eq!(o.status.code(), Some(6));
}

// ── kv incr ──────────────────────────────────────────────────────────

#[test]
fn incr_and_incr_by_keep_the_whole_i64() {
    let (addr, rx) = peer(vec![r(":1\r\n"), r(":9223372036854775807\r\n")]);
    let j = json(&cli(&addr, &["kv", "incr", "n", "--json"], None));
    assert_eq!(j["data"]["value"], "1", "{j}");
    let (addr2, rx2) = peer(vec![r(":9223372036854775807\r\n")]);
    let j = json(&cli(&addr2, &["kv", "incr", "n", "--by", "-41", "--json"], None));
    assert_eq!(j["data"]["value"], "9223372036854775807", "{j}");
    assert_eq!(sent(&rx), vec![cmd(&[b"INCR", b"n"])]);
    assert_eq!(sent(&rx2), vec![cmd(&[b"INCRBY", b"n", b"-41"])]);
}

#[test]
fn incr_refusals_are_rejected_and_a_bad_by_is_usage() {
    let (addr, _) = peer(vec![r("-ERR increment or decrement would overflow\r\n")]);
    let o = cli(&addr, &["kv", "incr", "n", "--by", "9223372036854775807", "--json"], None);
    assert_eq!((o.status.code(), err_json(&o)["error"]["write_outcome"].as_str()), (Some(1), Some("rejected")));
    for by in ["x", "9223372036854775808", "1.5", ""] {
        let (addr, rx) = peer(vec![]);
        assert_eq!(cli(&addr, &["kv", "incr", "n", "--by", by], None).status.code(), Some(2), "--by {by:?}");
        assert!(sent(&rx).is_empty());
    }
}

// ── kv delete ────────────────────────────────────────────────────────

#[test]
fn delete_of_one_key_needs_no_confirmation_and_reports_the_count() {
    let (addr, rx) = peer(vec![r(":0\r\n")]);
    let j = json(&cli(&addr, &["kv", "delete", "k", "--json"], None));
    assert_eq!((j["data"]["deleted"].as_u64(), j["data"]["keys"][0].as_str()), (Some(0), Some("k")), "{j}");
    assert_eq!(sent(&rx), vec![cmd(&[b"DEL", b"k"])]);
}

#[test]
fn delete_of_several_keys_needs_yes_without_a_terminal() {
    let (addr, rx) = peer(vec![]);
    let o = cli(&addr, &["kv", "delete", "a", "b", "--no-input"], None);
    assert_eq!(o.status.code(), Some(2), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(sent(&rx).is_empty());
    let (addr, rx) = peer(vec![r(":2\r\n")]);
    assert_eq!(cli(&addr, &["kv", "delete", "a", "b", "--yes"], None).status.code(), Some(0));
    assert_eq!(sent(&rx), vec![cmd(&[b"DEL", b"a", b"b"])]);
}

#[test]
fn a_delete_error_part_way_is_unknown_and_a_count_past_the_keys_unrelated() {
    let (addr, _) = peer(vec![r("-ERR storage: I/O error\r\n")]);
    let o = cli(&addr, &["kv", "delete", "a", "b", "--yes", "--json"], None);
    assert_eq!((o.status.code(), err_json(&o)["error"]["write_outcome"].as_str()), (Some(6), Some("unknown")), "DEL is not atomic");
    let (addr, _) = peer(vec![r("-ERR ERR the key lies in the reserved payload namespace\r\n")]);
    let o = cli(&addr, &["kv", "delete", "a", "--json"], None);
    assert_eq!((o.status.code(), err_json(&o)["error"]["write_outcome"].as_str()), (Some(1), Some("rejected")), "refused before any key");
    let (addr, _) = peer(vec![r(":3\r\n")]);
    assert_eq!(cli(&addr, &["kv", "delete", "a", "b", "--yes"], None).status.code(), Some(6), "3 of 2 keys");
}

#[test]
fn an_unknown_kv_command_is_usage() {
    let (addr, rx) = peer(vec![]);
    assert_eq!(cli(&addr, &["kv", "frob", "k"], None).status.code(), Some(2));
    assert!(sent(&rx).is_empty());
}

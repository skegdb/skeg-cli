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

#[path = "support/server_log.rs"]
mod server_log;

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
                    return Some(
                        items
                            .into_iter()
                            .map(|i| {
                                if let Frame::Bulk(b) = i {
                                    b.to_vec()
                                } else {
                                    Vec::new()
                                }
                            })
                            .collect(),
                    );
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
            let Some(cmd) = next(&mut s, &mut buf) else {
                return;
            };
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
    c.args(args).args([
        "--addr",
        addr,
        "--client-config",
        "/nonexistent/skeg-ux06/client.json",
    ]);
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().starts_with("SKEG_") {
            c.env_remove(k);
        }
    }
    c.stdin(if stdin.is_some() {
        Stdio::piped()
    } else {
        Stdio::null()
    })
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());
    let mut child = c.spawn().unwrap();
    if let Some(input) = stdin {
        child.stdin.take().unwrap().write_all(input).unwrap();
    }
    child.wait_with_output().unwrap()
}

fn json(o: &Output) -> serde_json::Value {
    serde_json::from_slice(&o.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout is not JSON ({e}): {} / {}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        )
    })
}

fn err_json(o: &Output) -> serde_json::Value {
    serde_json::from_slice(&o.stderr).unwrap_or_else(|e| {
        panic!(
            "stderr is not JSON ({e}): {}",
            String::from_utf8_lossy(&o.stderr)
        )
    })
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
    assert_eq!(
        (
            j["outcome"].as_str(),
            j["data"]["found"].as_bool(),
            &j["data"]["value"]
        ),
        (Some("ok"), Some(false), &serde_json::Value::Null),
        "{j}"
    );
    assert_eq!(sent(&rx), vec![cmd(&[b"GET", b"k"])]);

    let (addr, _) = peer(vec![Then::Reply(bulk(b""))]);
    let j = json(&cli(&addr, &["kv", "get", "e", "--json"], None));
    assert_eq!(
        (
            j["data"]["found"].as_bool(),
            j["data"]["value"]["data"].as_str()
        ),
        (Some(true), Some("")),
        "{j}"
    );

    let (addr, _) = peer(vec![Then::Reply(bulk(&[0, 1, 2, 3, 0xff]))]);
    let j = json(&cli(&addr, &["kv", "get", "bin", "--json"], None));
    assert_eq!(
        (
            j["data"]["value"]["encoding"].as_str(),
            j["data"]["value"]["data"].as_str()
        ),
        (Some("base64"), Some("AAECA/8=")),
        "{j}"
    );
}

#[test]
fn raw_writes_the_bytes_alone_and_an_absent_key_is_its_own_exit() {
    let (addr, _) = peer(vec![Then::Reply(bulk(&[0, 0xff, b'\n']))]);
    let o = cli(&addr, &["kv", "get", "bin", "--raw"], None);
    assert_eq!(
        (o.status.code(), o.stdout.as_slice()),
        (Some(0), [0u8, 0xff, b'\n'].as_slice())
    );

    let (addr, _) = peer(vec![Then::Reply(bulk(b""))]);
    let o = cli(&addr, &["kv", "get", "e", "--raw"], None);
    assert_eq!(
        (o.status.code(), o.stdout.len()),
        (Some(0), 0),
        "an empty value is found"
    );

    let (addr, _) = peer(vec![r("_\r\n")]);
    let o = cli(&addr, &["kv", "get", "k", "--raw"], None);
    assert_eq!(
        (o.status.code(), o.stdout.len()),
        (Some(1), 0),
        "absent is not empty: {}",
        String::from_utf8_lossy(&o.stderr)
    );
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
    let o = cli(
        &addr,
        &["kv", "set", "k", "--stdin", "--json"],
        Some(&[0, 1, 0xff]),
    );
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(sent(&rx), vec![cmd(&[b"SET", b"k", &[0, 1, 0xff]])]);

    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("v.bin");
    std::fs::write(&f, b"from file").unwrap();
    let (addr, rx) = peer(vec![r("+OK\r\n")]);
    assert_eq!(
        cli(
            &addr,
            &["kv", "set", "k", "--value-file", f.to_str().unwrap()],
            None
        )
        .status
        .code(),
        Some(0)
    );
    assert_eq!(sent(&rx), vec![cmd(&[b"SET", b"k", b"from file"])]);

    let (addr, rx) = peer(vec![r("+OK\r\n")]);
    assert_eq!(
        cli(&addr, &["kv", "set", "k", "--value", ""], None)
            .status
            .code(),
        Some(0),
        "an empty value is a value"
    );
    assert_eq!(sent(&rx), vec![cmd(&[b"SET", b"k", b""])]);

    for bad in [
        vec!["kv", "set", "k"],
        vec!["kv", "set", "k", "--value", "a", "--stdin"],
        vec!["kv", "set", "k", "v"],
    ] {
        let (addr, rx) = peer(vec![]);
        let o = cli(&addr, &bad, None);
        assert_eq!(
            o.status.code(),
            Some(2),
            "{bad:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        assert!(sent(&rx).is_empty(), "{bad:?} sent something");
    }
}

#[test]
fn a_reserved_key_refusal_without_a_code_is_unknown_and_shown_as_the_server_words_it() {
    let refusal = "-ERR ERR the key lies in the reserved payload namespace (\\0vp/\\0vq)\r\n";
    let (addr, _) = peer(vec![r(refusal)]);
    let o = cli(&addr, &["kv", "set", "k", "--value", "v", "--json"], None);
    assert_eq!(o.status.code(), Some(6));
    let e = err_json(&o);
    assert_eq!(e["error"]["write_outcome"], "unknown", "{e}");
    assert!(
        e["error"]["message"]
            .as_str()
            .unwrap()
            .contains("ERR ERR the key lies in the reserved"),
        "{e}"
    );
}

#[test]
fn a_set_whose_answer_is_lost_is_unknown_and_not_sent_again() {
    let (addr, rx) = peer(vec![Then::Hang]);
    let o = cli(&addr, &["kv", "set", "k", "--value", "v", "--json"], None);
    assert_eq!(
        o.status.code(),
        Some(6),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(err_json(&o)["error"]["write_outcome"], "unknown");
    assert_eq!(sent(&rx).len(), 1);
}

#[test]
fn append_reports_the_new_length() {
    let (addr, rx) = peer(vec![r(":3\r\n")]);
    let j = json(&cli(
        &addr,
        &["kv", "append", "k", "--value", "ab", "--json"],
        None,
    ));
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
    let j = json(&cli(
        &addr2,
        &["kv", "incr", "n", "--by", "-41", "--json"],
        None,
    ));
    assert_eq!(j["data"]["value"], "9223372036854775807", "{j}");
    assert_eq!(sent(&rx), vec![cmd(&[b"INCR", b"n"])]);
    assert_eq!(sent(&rx2), vec![cmd(&[b"INCRBY", b"n", b"-41"])]);
}

#[test]
fn incr_refusals_are_rejected_and_a_bad_by_is_usage() {
    let (addr, _) = peer(vec![r(
        "-ERR [INTEGER_OVERFLOW] increment or decrement would overflow\r\n",
    )]);
    let o = cli(
        &addr,
        &["kv", "incr", "n", "--by", "9223372036854775807", "--json"],
        None,
    );
    assert_eq!(
        (
            o.status.code(),
            err_json(&o)["error"]["write_outcome"].as_str()
        ),
        (Some(1), Some("rejected"))
    );
    for by in ["x", "9223372036854775808", "1.5", ""] {
        let (addr, rx) = peer(vec![]);
        assert_eq!(
            cli(&addr, &["kv", "incr", "n", "--by", by], None)
                .status
                .code(),
            Some(2),
            "--by {by:?}"
        );
        assert!(sent(&rx).is_empty());
    }
}

// ── kv delete ────────────────────────────────────────────────────────

#[test]
fn delete_of_one_key_needs_no_confirmation_and_reports_the_count() {
    let (addr, rx) = peer(vec![r(":0\r\n")]);
    let j = json(&cli(&addr, &["kv", "delete", "k", "--json"], None));
    assert_eq!(
        (j["data"]["deleted"].as_u64(), j["data"]["keys"][0].as_str()),
        (Some(0), Some("k")),
        "{j}"
    );
    assert_eq!(sent(&rx), vec![cmd(&[b"DEL", b"k"])]);
}

#[test]
fn delete_of_several_keys_needs_yes_without_a_terminal() {
    let (addr, rx) = peer(vec![]);
    let o = cli(&addr, &["kv", "delete", "a", "b", "--no-input"], None);
    assert_eq!(
        o.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(sent(&rx).is_empty());
    let (addr, rx) = peer(vec![r(":2\r\n")]);
    assert_eq!(
        cli(&addr, &["kv", "delete", "a", "b", "--yes"], None)
            .status
            .code(),
        Some(0)
    );
    assert_eq!(sent(&rx), vec![cmd(&[b"DEL", b"a", b"b"])]);
}

#[test]
fn a_delete_error_part_way_is_unknown_and_a_count_past_the_keys_unrelated() {
    let (addr, _) = peer(vec![r("-ERR storage: I/O error\r\n")]);
    let o = cli(&addr, &["kv", "delete", "a", "b", "--yes", "--json"], None);
    assert_eq!(
        (
            o.status.code(),
            err_json(&o)["error"]["write_outcome"].as_str()
        ),
        (Some(6), Some("unknown")),
        "DEL is not atomic"
    );
    let (addr, _) = peer(vec![r("-ERR [DENIED] admin privileges required\r\n")]);
    let o = cli(&addr, &["kv", "delete", "a", "--json"], None);
    assert_eq!(
        err_json(&o)["error"]["write_outcome"].as_str(),
        Some("rejected"),
        "refused before any key"
    );
    let (addr, _) = peer(vec![r(":3\r\n")]);
    assert_eq!(
        cli(&addr, &["kv", "delete", "a", "b", "--yes"], None)
            .status
            .code(),
        Some(6),
        "3 of 2 keys"
    );
}

#[test]
fn an_unknown_kv_command_is_usage() {
    let (addr, rx) = peer(vec![]);
    assert_eq!(
        cli(&addr, &["kv", "frob", "k"], None).status.code(),
        Some(2)
    );
    assert!(sent(&rx).is_empty());
}

// ── vector ───────────────────────────────────────────────────────────

fn f32s(v: &[f32]) -> Vec<u8> {
    v.iter().flat_map(|x| x.to_le_bytes()).collect()
}

const MAX: &str = "18446744073709551615";

#[test]
fn vector_get_reads_floats_or_absent_and_keeps_the_whole_u64_id() {
    let (addr, rx) = peer(vec![Then::Reply(bulk(&f32s(&[1.0, -0.5, 0.0, 3.25])))]);
    let j = json(&cli(&addr, &["vector", "get", "idx", MAX, "--json"], None));
    assert_eq!(
        (
            j["data"]["id"].as_str(),
            j["data"]["found"].as_bool(),
            j["data"]["dim"].as_u64()
        ),
        (Some(MAX), Some(true), Some(4)),
        "{j}"
    );
    assert_eq!(
        j["data"]["vector"],
        serde_json::json!([1.0, -0.5, 0.0, 3.25])
    );
    assert_eq!(
        sent(&rx),
        vec![cmd(&[b"SKEG.VGET", b"idx", MAX.as_bytes()])]
    );

    let (addr, _) = peer(vec![r("_\r\n")]);
    let j = json(&cli(&addr, &["vector", "get", "idx", "9", "--json"], None));
    assert_eq!(
        (j["data"]["found"].as_bool(), &j["data"]["vector"]),
        (Some(false), &serde_json::Value::Null),
        "{j}"
    );
}

#[test]
fn vector_get_of_bytes_that_are_not_floats_is_an_unreadable_answer() {
    let (addr, _) = peer(vec![Then::Reply(bulk(b"1234567"))]);
    let o = cli(&addr, &["vector", "get", "idx", "1", "--json"], None);
    assert_eq!(o.status.code(), Some(1));
    assert!(
        err_json(&o)["error"]["message"]
            .as_str()
            .unwrap()
            .contains("cannot be read"),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let (addr, _) = peer(vec![r(
        "-ERR [NOT_FOUND] vindex 'idx' not found; SKEG.VINDEX.LIST lists the indexes you can see\r\n",
    )]);
    let o = cli(&addr, &["vector", "get", "idx", "1"], None);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("not found"));
}

#[test]
fn an_id_that_is_not_a_u64_is_refused_before_sending() {
    for id in ["18446744073709551616", "-1", "1.0", "1e3", "", " 1", "+1"] {
        let (addr, rx) = peer(vec![]);
        let o = cli(&addr, &["vector", "get", "idx", id], None);
        assert_eq!(o.status.code(), Some(2), "id {id:?}");
        assert!(sent(&rx).is_empty(), "id {id:?} was sent");
    }
}

#[test]
fn vector_put_sends_the_floats_and_the_payload_as_given() {
    let (addr, rx) = peer(vec![r("+OK\r\n")]);
    let o = cli(
        &addr,
        &[
            "vector",
            "put",
            "idx",
            MAX,
            "--vector",
            "[1, 0.5, -2, 0]",
            "--json",
        ],
        None,
    );
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(json(&o)["data"]["id"].as_str(), Some(MAX));
    assert_eq!(
        sent(&rx),
        vec![cmd(&[
            b"SKEG.VSET",
            b"idx",
            MAX.as_bytes(),
            &f32s(&[1.0, 0.5, -2.0, 0.0])
        ])]
    );

    let (addr, rx) = peer(vec![r("+OK\r\n")]);
    assert_eq!(
        cli(
            &addr,
            &[
                "vector",
                "put",
                "idx",
                "1",
                "--vector",
                "[1]",
                "--payload",
                ""
            ],
            None
        )
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        sent(&rx),
        vec![cmd(&[
            b"SKEG.VSET",
            b"idx",
            b"1",
            &f32s(&[1.0]),
            b"PAYLOAD",
            b""
        ])],
        "VSET keeps an empty payload"
    );
}

#[test]
fn vector_put_reads_a_row_from_a_file_and_refuses_what_is_not_one_finite_row() {
    let dir = tempfile::tempdir().unwrap();
    let raw = dir.path().join("q.f32");
    std::fs::write(&raw, f32s(&[0.25, 4.0])).unwrap();
    let (addr, rx) = peer(vec![r("+OK\r\n")]);
    let at = format!("@{}", raw.display());
    assert_eq!(
        cli(&addr, &["vector", "put", "idx", "2", "--vector", &at], None)
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        sent(&rx),
        vec![cmd(&[b"SKEG.VSET", b"idx", b"2", &f32s(&[0.25, 4.0])])]
    );

    let odd = dir.path().join("odd.f32");
    std::fs::write(&odd, b"1234567").unwrap();
    let odd = format!("@{}", odd.display());
    for v in [
        "[1, NaN]",
        "[1, 1e39]",
        "[]",
        "[\"1\"]",
        "1,2",
        odd.as_str(),
        "@/nonexistent/q.f32",
    ] {
        let (addr, rx) = peer(vec![]);
        let o = cli(&addr, &["vector", "put", "idx", "1", "--vector", v], None);
        assert_eq!(
            o.status.code(),
            Some(2),
            "--vector {v:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        assert!(sent(&rx).is_empty(), "--vector {v:?} was sent");
    }
}

#[test]
fn vector_put_refusals_are_rejected_and_a_lost_answer_unknown() {
    for refusal in [
        "-ERR [DIM_MISMATCH] vector dim mismatch: index 'idx' expects 8, got 4 (SKEG.VINDEX.INFO idx)\r\n",
        "-ERR [QUOTA] tenant vector quota exceeded for tenant 0x00000000000000000000000000000001\r\n",
    ] {
        let (addr, _) = peer(vec![r(refusal)]);
        let o = cli(
            &addr,
            &[
                "vector",
                "put",
                "idx",
                "1",
                "--vector",
                "[1,2,3,4]",
                "--json",
            ],
            None,
        );
        assert_eq!(
            (
                o.status.code(),
                err_json(&o)["error"]["write_outcome"].as_str()
            ),
            (Some(1), Some("rejected")),
            "{refusal}"
        );
    }
    let (addr, rx) = peer(vec![Then::Hang]);
    let o = cli(
        &addr,
        &["vector", "put", "idx", "1", "--vector", "[1]", "--json"],
        None,
    );
    assert_eq!(
        (
            o.status.code(),
            err_json(&o)["error"]["write_outcome"].as_str()
        ),
        (Some(6), Some("unknown"))
    );
    assert_eq!(sent(&rx).len(), 1);
}

#[test]
fn vector_delete_reports_whether_the_id_was_there() {
    let (addr, rx) = peer(vec![r(":1\r\n")]);
    let j = json(&cli(
        &addr,
        &["vector", "delete", "idx", MAX, "--json"],
        None,
    ));
    assert_eq!(
        (j["data"]["id"].as_str(), j["data"]["was_present"].as_bool()),
        (Some(MAX), Some(true)),
        "{j}"
    );
    assert_eq!(
        sent(&rx),
        vec![cmd(&[b"SKEG.VDEL", b"idx", MAX.as_bytes()])]
    );
    let (addr, _) = peer(vec![r(":0\r\n")]);
    let o = cli(&addr, &["vector", "delete", "idx", "1", "--json"], None);
    assert_eq!(
        (o.status.code(), json(&o)["data"]["was_present"].as_bool()),
        (Some(0), Some(false)),
        "0 is not an error"
    );
    let (addr, _) = peer(vec![r(":2\r\n")]);
    assert_eq!(
        cli(&addr, &["vector", "delete", "idx", "1"], None)
            .status
            .code(),
        Some(6),
        "2 is no answer of VDEL"
    );
}

#[test]
fn search_keeps_the_servers_order_scores_and_payloads() {
    // Deliberately not sorted: the server's order is the result's.
    let reply = format!("*6\r\n$1\r\n7\r\n,0.25\r\n$20\r\n{MAX}\r\n,0.75\r\n$1\r\n3\r\n,0.5\r\n");
    let (addr, rx) = peer(vec![r(&reply)]);
    let j = json(&cli(
        &addr,
        &[
            "vector", "search", "idx", "--vector", "[1,0]", "--k", "3", "--json",
        ],
        None,
    ));
    let hits = j["data"]["hits"]
        .as_array()
        .unwrap_or_else(|| panic!("{j}"));
    let got: Vec<(&str, f64)> = hits
        .iter()
        .map(|h| (h["id"].as_str().unwrap(), h["score"].as_f64().unwrap()))
        .collect();
    assert_eq!(got, vec![("7", 0.25), (MAX, 0.75), ("3", 0.5)]);
    assert!(hits[0].get("payload").is_none(), "no payload asked for");
    assert_eq!(
        sent(&rx),
        vec![cmd(&[
            b"SKEG.VSEARCH",
            b"idx",
            b"3",
            b"0",
            &f32s(&[1.0, 0.0])
        ])]
    );
}

#[test]
fn search_with_payload_filter_and_l_sends_each_and_keeps_null_apart_from_empty() {
    let reply = "*6\r\n$1\r\n1\r\n,1\r\n$2\r\np1\r\n$1\r\n2\r\n,0.5\r\n_\r\n";
    let (addr, rx) = peer(vec![r(reply)]);
    let j = json(&cli(
        &addr,
        &[
            "vector",
            "search",
            "idx",
            "--vector",
            "[1]",
            "--k",
            "2",
            "--l",
            "64",
            "--with-payload",
            "--filter",
            "tenant=acme",
            "--json",
        ],
        None,
    ));
    let hits = j["data"]["hits"]
        .as_array()
        .unwrap_or_else(|| panic!("{j}"));
    assert_eq!(hits[0]["payload"]["data"].as_str(), Some("cDE="));
    assert_eq!(hits[1]["payload"], serde_json::Value::Null);
    assert_eq!(
        sent(&rx),
        vec![cmd(&[
            b"SKEG.VSEARCH",
            b"idx",
            b"2",
            b"64",
            &f32s(&[1.0]),
            b"WITHPAYLOAD",
            b"FILTER",
            b"tenant=acme"
        ])]
    );
}

#[test]
fn search_explain_keeps_the_servers_text() {
    let reply = "*2\r\n*2\r\n$1\r\n1\r\n,1\r\n$15\r\nvisited=3 l=32\n\r\n";
    let (addr, rx) = peer(vec![r(reply)]);
    let j = json(&cli(
        &addr,
        &[
            "vector",
            "search",
            "idx",
            "--vector",
            "[1]",
            "--explain",
            "--json",
        ],
        None,
    ));
    assert_eq!(
        (
            j["data"]["hits"][0]["id"].as_str(),
            j["data"]["explain"].as_str()
        ),
        (Some("1"), Some("visited=3 l=32\n")),
        "{j}"
    );
    assert_eq!(sent(&rx)[0].last().unwrap(), b"EXPLAIN");
}

#[test]
fn a_search_answer_that_cannot_be_read_is_an_error_never_a_rounded_id() {
    for reply in [
        "*2\r\n$20\r\n18446744073709551616\r\n,1\r\n",
        "*2\r\n$2\r\n-1\r\n,1\r\n",
        "*3\r\n$1\r\n1\r\n,1\r\n$1\r\n2\r\n",
        "*2\r\n$1\r\n1\r\n$3\r\none\r\n",
    ] {
        let (addr, _) = peer(vec![r(reply)]);
        let o = cli(
            &addr,
            &["vector", "search", "idx", "--vector", "[1]", "--json"],
            None,
        );
        assert_eq!(o.status.code(), Some(1), "{reply:?}");
        assert!(o.stdout.is_empty());
    }
}

#[test]
fn search_needs_one_vector_and_takes_only_exposed_flags() {
    for bad in [
        vec!["vector", "search", "idx"],
        vec!["vector", "search", "idx", "--vector", "[1]", "--k", "x"],
        vec![
            "vector", "search", "idx", "--vector", "[1]", "--metric", "l2",
        ],
        vec!["vector", "frob", "idx"],
    ] {
        let (addr, rx) = peer(vec![]);
        assert_eq!(cli(&addr, &bad, None).status.code(), Some(2), "{bad:?}");
        assert!(sent(&rx).is_empty());
    }
}

/// 2^53 + 1: the first u64 a double cannot hold.
const PAST_DOUBLE: &str = "9007199254740993";

#[test]
fn an_id_past_a_doubles_precision_goes_out_and_comes_back_exact() {
    let (addr, rx) = peer(vec![r("+OK\r\n")]);
    let j = json(&cli(
        &addr,
        &[
            "vector",
            "put",
            "idx",
            PAST_DOUBLE,
            "--vector",
            "[1]",
            "--json",
        ],
        None,
    ));
    assert_eq!(j["data"]["id"].as_str(), Some(PAST_DOUBLE), "{j}");
    assert_eq!(sent(&rx)[0][2], PAST_DOUBLE.as_bytes());
    let (addr, rx) = peer(vec![r(":1\r\n")]);
    cli(&addr, &["vector", "delete", "idx", PAST_DOUBLE], None);
    assert_eq!(sent(&rx)[0][2], PAST_DOUBLE.as_bytes());
    let reply = format!("*2\r\n$16\r\n{PAST_DOUBLE}\r\n,1\r\n");
    let (addr, _) = peer(vec![r(&reply)]);
    let j = json(&cli(
        &addr,
        &["vector", "search", "idx", "--vector", "[1]", "--json"],
        None,
    ));
    assert_eq!(
        j["data"]["hits"][0]["id"].as_str(),
        Some(PAST_DOUBLE),
        "{j}"
    );
}

#[test]
fn a_search_id_with_a_sign_or_a_space_is_not_read_as_a_number() {
    for id in ["+1", " 1", "1 "] {
        let reply = format!("*2\r\n${}\r\n{id}\r\n,1\r\n", id.len());
        let (addr, _) = peer(vec![r(&reply)]);
        assert_eq!(
            cli(&addr, &["vector", "search", "idx", "--vector", "[1]"], None)
                .status
                .code(),
            Some(1),
            "id {id:?}"
        );
    }
}

fn npy(rows: usize, dim: usize) -> Vec<u8> {
    let dict = format!("{{'descr': '<f4', 'fortran_order': False, 'shape': ({rows}, {dim}), }}");
    let mut header = dict.into_bytes();
    while (10 + header.len() + 1) % 64 != 0 {
        header.push(b' ');
    }
    header.push(b'\n');
    let mut out = b"\x93NUMPY\x01\x00".to_vec();
    out.extend_from_slice(&u16::try_from(header.len()).unwrap().to_le_bytes());
    out.extend_from_slice(&header);
    #[allow(clippy::cast_precision_loss)]
    out.extend(f32s(&(0..rows * dim).map(|i| i as f32).collect::<Vec<_>>()));
    out
}

#[test]
fn a_npy_vector_must_be_one_row() {
    let dir = tempfile::tempdir().unwrap();
    let one = dir.path().join("one.npy");
    std::fs::write(&one, npy(1, 3)).unwrap();
    let (addr, rx) = peer(vec![r("+OK\r\n")]);
    assert_eq!(
        cli(
            &addr,
            &[
                "vector",
                "put",
                "idx",
                "1",
                "--vector",
                &format!("@{}", one.display())
            ],
            None
        )
        .status
        .code(),
        Some(0)
    );
    assert_eq!(sent(&rx)[0][3], f32s(&[0.0, 1.0, 2.0]));
    let two = dir.path().join("two.npy");
    std::fs::write(&two, npy(2, 3)).unwrap();
    let (addr, rx) = peer(vec![]);
    let o = cli(
        &addr,
        &[
            "vector",
            "put",
            "idx",
            "1",
            "--vector",
            &format!("@{}", two.display()),
        ],
        None,
    );
    assert_eq!(
        o.status.code(),
        Some(2),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(sent(&rx).is_empty());
}

// ── batches ──────────────────────────────────────────────────────────

fn records(o: &Output) -> Vec<serde_json::Value> {
    String::from_utf8_lossy(&o.stdout)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("{e}: {l:?}")))
        .collect()
}

fn statuses(recs: &[serde_json::Value]) -> Vec<String> {
    recs.iter()
        .filter(|r| r["type"] == "result")
        .map(|r| r["status"].as_str().unwrap().to_owned())
        .collect()
}

fn summary(recs: &[serde_json::Value]) -> &serde_json::Value {
    let s = recs.last().unwrap();
    assert_eq!(s["type"], "summary", "the last record is the summary: {s}");
    s
}

#[test]
fn kv_batch_sends_one_command_per_line_never_mset_and_reports_each() {
    let input = concat!(
        r#"{"op":"set","key":"a","value":"1"}"#,
        "\n",
        r#"{"op":"set","key":"b","value_base64":"AP8="}"#,
        "\n",
        r#"{"op":"incr","key":"n","by":"-2"}"#,
        "\n",
        r#"{"op":"append","key":"a","value":"x"}"#,
        "\n",
    );
    let (addr, rx) = peer(vec![r("+OK\r\n"), r("+OK\r\n"), r(":-2\r\n"), r(":2\r\n")]);
    let o = cli(
        &addr,
        &["kv", "batch", "--from", "-"],
        Some(input.as_bytes()),
    );
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let recs = records(&o);
    assert_eq!(statuses(&recs), ["applied"; 4]);
    assert_eq!(
        (recs[2]["line"].as_u64(), recs[2]["value"].as_str()),
        (Some(3), Some("-2"))
    );
    assert_eq!(summary(&recs)["applied"].as_u64(), Some(4));
    assert_eq!(
        sent(&rx),
        vec![
            cmd(&[b"SET", b"a", b"1"]),
            cmd(&[b"SET", b"b", &[0, 0xff]]),
            cmd(&[b"INCRBY", b"n", b"-2"]),
            cmd(&[b"APPEND", b"a", b"x"])
        ]
    );
}

#[test]
fn kv_batch_goes_on_after_a_refusal_and_stops_after_an_unknown() {
    let input = "{\"op\":\"incr\",\"key\":\"k\"}\n{\"op\":\"set\",\"key\":\"a\",\"value\":\"1\"}\n{\"op\":\"set\",\"key\":\"b\",\"value\":\"2\"}\n{\"op\":\"set\",\"key\":\"c\",\"value\":\"3\"}\n";
    let (addr, rx) = peer(vec![
        r("-ERR [NOT_INTEGER] value is not an integer or out of range\r\n"),
        r("+OK\r\n"),
        Then::Hang,
    ]);
    let o = cli(
        &addr,
        &["kv", "batch", "--from", "-"],
        Some(input.as_bytes()),
    );
    assert_eq!(
        o.status.code(),
        Some(6),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let recs = records(&o);
    assert_eq!(
        statuses(&recs),
        ["refused", "applied", "unknown", "not_sent"]
    );
    assert!(
        recs[0]["error"]
            .as_str()
            .unwrap()
            .contains("not an integer")
    );
    let s = summary(&recs);
    assert_eq!(
        (
            s["refused"].as_u64(),
            s["unknown"].as_u64(),
            s["not_sent"].as_u64(),
            s["resume_at"].as_u64()
        ),
        (Some(1), Some(1), Some(1), Some(3)),
        "{s}"
    );
    assert_eq!(sent(&rx).len(), 3, "nothing after the unknown line");

    let (addr, _) = peer(vec![r(
        "-ERR [NOT_INTEGER] value is not an integer or out of range\r\n",
    )]);
    assert_eq!(
        cli(
            &addr,
            &["kv", "batch", "--from", "-"],
            Some(b"{\"op\":\"incr\",\"key\":\"k\"}\n")
        )
        .status
        .code(),
        Some(3)
    );
}

#[test]
fn kv_batch_stops_at_a_line_that_does_not_parse() {
    let input = "{\"op\":\"set\",\"key\":\"a\",\"value\":\"1\"}\n{\"op\":\"set\",\"key\":\"b\"}\n{\"op\":\"set\",\"key\":\"c\",\"value\":\"3\"}\n";
    let (addr, rx) = peer(vec![r("+OK\r\n")]);
    let o = cli(
        &addr,
        &["kv", "batch", "--from", "-"],
        Some(input.as_bytes()),
    );
    assert_eq!(o.status.code(), Some(1));
    let recs = records(&o);
    assert_eq!(statuses(&recs), ["applied", "not_sent", "not_sent"]);
    let s = summary(&recs);
    assert_eq!(s["parse_error"]["line"].as_u64(), Some(2), "{s}");
    assert_eq!(sent(&rx).len(), 1);
}

#[test]
fn kv_batch_deletes_need_yes() {
    let input = b"{\"op\":\"delete\",\"key\":\"a\"}\n";
    let (addr, rx) = peer(vec![]);
    let o = cli(&addr, &["kv", "batch", "--from", "-"], Some(input));
    assert_eq!(o.status.code(), Some(1));
    assert!(sent(&rx).is_empty());
    let (addr, rx) = peer(vec![r(":1\r\n")]);
    assert_eq!(
        cli(&addr, &["kv", "batch", "--from", "-", "--yes"], Some(input))
            .status
            .code(),
        Some(0)
    );
    assert_eq!(sent(&rx), vec![cmd(&[b"DEL", b"a"])]);
}

fn put_line(id: &str, v: &[f32], payload: Option<&str>) -> String {
    let mut o = serde_json::json!({"op": "put", "id": id, "vector": v});
    if let Some(p) = payload {
        o["payload"] = serde_json::json!(p);
    }
    format!("{o}\n")
}

#[test]
fn vector_batch_sends_one_vmset_and_keeps_each_items_outcome_in_order() {
    let input = [
        put_line("1", &[1.0, 0.0], Some("p1")),
        put_line(MAX, &[1.0], None),
        put_line("3", &[0.0, 1.0], None),
    ]
    .concat();
    let reply = "*3\r\n+OK\r\n-ERR [DIM_MISMATCH] vector dim mismatch: index 'idx' expects 2, got 1 (SKEG.VINDEX.INFO idx)\r\n+OK\r\n";
    let (addr, rx) = peer(vec![r(reply)]);
    let o = cli(
        &addr,
        &["vector", "batch", "idx", "--from", "-"],
        Some(input.as_bytes()),
    );
    assert_eq!(
        o.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let recs = records(&o);
    assert_eq!(statuses(&recs), ["applied", "refused", "applied"]);
    assert_eq!(recs[1]["id"].as_str(), Some(MAX));
    assert_eq!(
        sent(&rx),
        vec![cmd(&[
            b"SKEG.VMSET",
            b"idx",
            b"1",
            &f32s(&[1.0, 0.0]),
            b"p1",
            MAX.as_bytes(),
            &f32s(&[1.0]),
            b"",
            b"3",
            &f32s(&[0.0, 1.0]),
            b""
        ])]
    );
}

#[test]
fn vector_batch_groups_at_the_servers_item_cap_and_stays_in_step() {
    let input: String = (0..4097)
        .map(|i| put_line(&i.to_string(), &[1.0], None))
        .collect();
    let ok = |n: usize| format!("*{n}\r\n{}", "+OK\r\n".repeat(n));
    let (addr, rx) = peer(vec![r(&ok(4096)), r(&ok(1))]);
    let o = cli(
        &addr,
        &["vector", "batch", "idx", "--from", "-"],
        Some(input.as_bytes()),
    );
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let groups: Vec<usize> = sent(&rx).iter().map(|c| (c.len() - 2) / 3).collect();
    assert_eq!(groups, [4096, 1]);
    assert_eq!(summary(&records(&o))["applied"].as_u64(), Some(4097));
}

#[test]
fn vector_batch_stops_after_a_group_with_an_unknown_item() {
    let input: String = (0..4097)
        .map(|i| put_line(&i.to_string(), &[1.0], None))
        .collect();
    let mut reply = "*4096\r\n-ERR storage: I/O error writing the delta\r\n".to_owned();
    reply += &"+OK\r\n".repeat(4095);
    let (addr, rx) = peer(vec![r(&reply)]);
    let o = cli(
        &addr,
        &["vector", "batch", "idx", "--from", "-"],
        Some(input.as_bytes()),
    );
    assert_eq!(o.status.code(), Some(6));
    let recs = records(&o);
    let st = statuses(&recs);
    assert_eq!(
        (st[0].as_str(), st[1].as_str(), st[4096].as_str()),
        ("unknown", "applied", "not_sent")
    );
    assert_eq!(
        summary(&recs)["resume_at"].as_u64(),
        Some(1),
        "resume at the first line whose outcome is not known applied"
    );
    assert_eq!(sent(&rx).len(), 1, "the next group was not sent");
}

#[test]
fn a_whole_batch_refusal_refuses_every_line_and_a_wrong_length_is_unknown() {
    let input = [put_line("1", &[1.0], None), put_line("2", &[1.0], None)].concat();
    let (addr, _) = peer(vec![r(
        "-ERR [TOO_LARGE] SKEG.VMSET items: at most 4096, got 4097; send it in smaller pieces\r\n",
    )]);
    let o = cli(
        &addr,
        &["vector", "batch", "idx", "--from", "-"],
        Some(input.as_bytes()),
    );
    assert_eq!(
        (o.status.code(), statuses(&records(&o))),
        (Some(3), vec!["refused".to_owned(), "refused".to_owned()])
    );
    let (addr, _) = peer(vec![r("*1\r\n+OK\r\n")]);
    let o = cli(
        &addr,
        &["vector", "batch", "idx", "--from", "-"],
        Some(input.as_bytes()),
    );
    assert_eq!(
        (o.status.code(), statuses(&records(&o))),
        (Some(6), vec!["unknown".to_owned(), "unknown".to_owned()])
    );
}

#[test]
fn a_vector_batch_line_that_vmset_would_change_does_not_parse() {
    for bad in [
        put_line("1", &[1.0], Some("")),
        "{\"op\":\"put\",\"id\":1,\"vector\":[1]}\n".to_owned(),
        "{\"op\":\"put\",\"id\":\"1\",\"vector\":[1e39]}\n".to_owned(),
        "{\"op\":\"delete\",\"id\":\"1\"}\n".to_owned(),
    ] {
        let (addr, rx) = peer(vec![]);
        let o = cli(
            &addr,
            &["vector", "batch", "idx", "--from", "-"],
            Some(bad.as_bytes()),
        );
        assert_eq!(
            o.status.code(),
            Some(1),
            "{bad:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        assert!(sent(&rx).is_empty(), "{bad:?}");
    }
}

#[test]
fn a_group_refused_whole_does_not_stop_the_next() {
    let input: String = (0..4097)
        .map(|i| put_line(&i.to_string(), &[1.0], None))
        .collect();
    let (addr, rx) = peer(vec![
        r(
            "-ERR [TOO_LARGE] SKEG.VMSET items: at most 4096, got 4097; send it in smaller pieces\r\n",
        ),
        r("*1\r\n+OK\r\n"),
    ]);
    let o = cli(
        &addr,
        &["vector", "batch", "idx", "--from", "-"],
        Some(input.as_bytes()),
    );
    assert_eq!(o.status.code(), Some(3));
    let s = records(&o);
    let s = summary(&s);
    assert_eq!(
        (s["refused"].as_u64(), s["applied"].as_u64()),
        (Some(4096), Some(1)),
        "{s}"
    );
    assert_eq!(sent(&rx).len(), 2);
}

// ── against the named server ─────────────────────────────────────────

#[path = "support/child.rs"]
mod child;

const CHEAP: [&str; 6] = [
    "--argon2-memory-kib",
    "8",
    "--argon2-iterations",
    "1",
    "--argon2-parallelism",
    "1",
];

fn live_server(data: &std::path::Path, extra: &[&str]) -> (child::Guard, String) {
    use std::io::BufRead;
    let bin = std::env::var_os("SKEG_CLI_TEST_SERVER")
        .expect("needs SKEG_CLI_TEST_SERVER=<skeg 0.8 binary>");
    let mut c = Command::new(bin);
    c.args([
        "--data-dir",
        data.to_str().unwrap(),
        "--addr",
        "127.0.0.1:0",
    ])
    .args(extra)
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(server_log::stderr("manual-commands"));
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().starts_with("SKEG_") {
            c.env_remove(k);
        }
    }
    let mut guard = child::Guard::spawn(c);
    let out = guard.child().stdout.take().unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in std::io::BufReader::new(out).lines().map_while(Result::ok) {
            if let Some((_, rest)) = line.split_once(" listening on ") {
                let _ = tx.send(
                    rest.split_whitespace()
                        .next()
                        .unwrap_or_default()
                        .to_owned(),
                );
            }
        }
    });
    let addr = rx
        .recv_timeout(std::time::Duration::from_secs(120))
        .expect("no address");
    (guard, addr)
}

/// UX06 against the named binary: alice of acme on a strict server.
#[test]
#[ignore = "needs SKEG_CLI_TEST_SERVER=<skeg 0.8 binary>"]
fn manual_commands_against_the_named_binary() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let (data, store) = (dir.path().join("data"), dir.path().join("auth.kdb"));
    let pw = |name: &str| {
        let p = dir.path().join(format!("{name}-pw"));
        std::fs::write(&p, format!("{name}-pw")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        p
    };
    let (root, alice) = (pw("root"), pw("alice"));
    let s = store.to_str().unwrap();
    for args in [
        vec![
            "auth",
            "init",
            "--store",
            s,
            "--admin-user",
            "root",
            "--admin-tenant",
            "ops",
            "--password-file",
            root.to_str().unwrap(),
        ],
        vec![
            "auth",
            "user",
            "create",
            "--store",
            s,
            "--user",
            "alice",
            "--tenant",
            "acme",
            "--password-file",
            alice.to_str().unwrap(),
        ],
    ] {
        let o = Command::new(env!("CARGO_BIN_EXE_skeg-cli"))
            .args(&args)
            .args(CHEAP)
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    }
    let (guard, addr) = live_server(
        &data,
        &[
            "--tenant-auth",
            s,
            "--tenant-strict",
            "--admin-tenant",
            "ops",
        ],
    );
    let alice = alice.to_str().unwrap().to_owned();
    let run = |args: &[&str], stdin: Option<&[u8]>| -> Output {
        let mut full: Vec<&str> = args.to_vec();
        full.extend(["--user", "alice", "--password-file", &alice]);
        cli(&addr, &full, stdin)
    };
    let ok = |o: &Output| {
        assert_eq!(
            o.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&o.stderr)
        )
    };

    // KV: binary, empty and absent stay apart.
    ok(&run(
        &["kv", "set", "bin", "--stdin"],
        Some(&[0, 1, 0xff, b'\n']),
    ));
    let o = run(&["kv", "get", "bin", "--raw"], None);
    assert_eq!(
        (o.status.code(), o.stdout.as_slice()),
        (Some(0), [0u8, 1, 0xff, b'\n'].as_slice())
    );
    ok(&run(&["kv", "set", "e", "--value", ""], None));
    let j = json(&run(&["kv", "get", "e", "--json"], None));
    assert_eq!(
        (
            j["data"]["found"].as_bool(),
            j["data"]["value"]["data"].as_str()
        ),
        (Some(true), Some("")),
        "{j}"
    );
    assert_eq!(
        run(&["kv", "get", "ghost", "--raw"], None).status.code(),
        Some(1)
    );

    // Concurrent INCR from eight processes. The server may refuse a login
    // with BACKPRESSURE while its auth workers are busy: that is before any
    // command, never retried. The total is exactly the confirmed ones.
    let children: Vec<_> = (0..8)
        .map(|_| {
            let mut c = Command::new(env!("CARGO_BIN_EXE_skeg-cli"));
            c.args([
                "kv",
                "incr",
                "n",
                "--addr",
                &addr,
                "--user",
                "alice",
                "--password-file",
                &alice,
                "--client-config",
                "/nonexistent/skeg-ux06/client.json",
            ]);
            c.stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap()
        })
        .collect();
    let mut confirmed = 0u32;
    for c in children {
        let o = c.wait_with_output().unwrap();
        match o.status.code() {
            Some(0) => confirmed += 1,
            _ => assert!(
                String::from_utf8_lossy(&o.stderr).contains("HELLO: BACKPRESSURE"),
                "{}",
                String::from_utf8_lossy(&o.stderr)
            ),
        }
    }
    assert!(confirmed >= 1);
    assert_eq!(
        run(&["kv", "get", "n", "--raw"], None).stdout,
        confirmed.to_string().as_bytes()
    );

    // Vectors: the largest id with a payload, an absent id, a filter.
    ok(&run(
        &[
            "index",
            "create",
            "v",
            "--dim",
            "4",
            "--kind",
            "f32",
            "--backend",
            "flat",
            "--persistence",
            "ephemeral",
        ],
        None,
    ));
    ok(&run(
        &[
            "vector",
            "put",
            "v",
            MAX,
            "--vector",
            "[1,0,0,0]",
            "--payload",
            "lang=en n=3",
        ],
        None,
    ));
    let j = json(&run(&["vector", "get", "v", MAX, "--json"], None));
    assert_eq!(
        (j["data"]["id"].as_str(), &j["data"]["vector"]),
        (Some(MAX), &serde_json::json!([1.0, 0.0, 0.0, 0.0])),
        "{j}"
    );
    let j = json(&run(&["vector", "get", "v", "7", "--json"], None));
    assert_eq!(j["data"]["found"].as_bool(), Some(false));

    // A VMSET [OK, ERR, OK] in the first group, a second group on the same session.
    let mut input = [
        put_line("1", &[0.0, 1.0, 0.0, 0.0], None),
        put_line("2", &[1.0, 2.0], None),
        put_line("3", &[0.0, 0.0, 1.0, 0.0], None),
    ]
    .concat();
    input += &(4..4100)
        .map(|i| put_line(&i.to_string(), &[0.0, 0.0, 0.0, 1.0], None))
        .collect::<String>();
    let o = run(
        &["vector", "batch", "v", "--from", "-"],
        Some(input.as_bytes()),
    );
    assert_eq!(
        o.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let recs = records(&o);
    let st = statuses(&recs);
    assert_eq!(
        (
            st[0].as_str(),
            st[1].as_str(),
            st[2].as_str(),
            st[4098].as_str()
        ),
        ("applied", "refused", "applied", "applied")
    );
    assert_eq!(summary(&recs)["applied"].as_u64(), Some(4098));
    assert_eq!(
        json(&run(&["vector", "get", "v", "3", "--json"], None))["data"]["found"].as_bool(),
        Some(true),
        "the sibling of a refused item is stored"
    );

    let j = json(&run(
        &[
            "vector",
            "search",
            "v",
            "--vector",
            "[1,0,0,0]",
            "--k",
            "3",
            "--with-payload",
            "--filter",
            "lang=en",
            "--json",
        ],
        None,
    ));
    let hits = j["data"]["hits"]
        .as_array()
        .unwrap_or_else(|| panic!("{j}"));
    assert_eq!(
        (
            hits.len(),
            hits[0]["id"].as_str(),
            hits[0]["payload"]["data"].as_str()
        ),
        (1, Some(MAX), Some("bGFuZz1lbiBuPTM=")),
        "{j}"
    );

    let j = json(&run(&["vector", "delete", "v", MAX, "--json"], None));
    assert_eq!(j["data"]["was_present"].as_bool(), Some(true));
    let j = json(&run(&["vector", "delete", "v", MAX, "--json"], None));
    assert_eq!(j["data"]["was_present"].as_bool(), Some(false));

    // kv batch on the same server: a refused line, then the rest applied.
    let input = "{\"op\":\"incr\",\"key\":\"bin\"}\n{\"op\":\"set\",\"key\":\"x\",\"value\":\"1\"}\n{\"op\":\"delete\",\"key\":\"x\"}\n";
    let o = run(
        &["kv", "batch", "--from", "-", "--yes"],
        Some(input.as_bytes()),
    );
    assert_eq!(
        o.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(statuses(&records(&o)), ["refused", "applied", "applied"]);
    drop(guard);
}

// ── server faults are not refusals ───────────────────────────────────

/// Faults the server has after a write may have reached a shard, and texts
/// this CLI does not know: none says nothing was written.
const FAULTS: [&str; 5] = [
    "-ERR shard unavailable\r\n",
    "-ERR storage error: disk full\r\n",
    "-ERR storage error: vset failed: entity not found\r\n",
    "-ERR [INDEX_FAULT] storage error: vindex 'payloads' is registered but cannot be opened\r\n",
    "-ERR a text no skeg sends yet\r\n",
];

#[test]
fn a_single_write_answered_with_a_fault_is_unknown() {
    let writes: [&[&str]; 5] = [
        &["kv", "set", "k", "--value", "v"],
        &["kv", "append", "k", "--value", "v"],
        &["kv", "incr", "n"],
        &["vector", "put", "idx", "1", "--vector", "[1]"],
        &["vector", "delete", "idx", "1"],
    ];
    for fault in FAULTS {
        for w in writes {
            let (addr, _) = peer(vec![r(fault)]);
            let o = cli(&addr, &[w, &["--json"]].concat(), None);
            assert_eq!(
                (
                    o.status.code(),
                    err_json(&o)["error"]["write_outcome"].as_str()
                ),
                (Some(6), Some("unknown")),
                "{w:?} on {fault:?}"
            );
        }
    }
}

#[test]
fn refusals_made_before_the_write_stay_refusals() {
    let cases: [(&[&str], &str); 6] = [
        (
            &["kv", "incr", "n"],
            "-ERR [INTEGER_OVERFLOW] increment or decrement would overflow\r\n",
        ),
        (
            &["kv", "set", "k", "--value", "v"],
            "-BACKPRESSURE out of budget at the write: memory budget: no headroom\r\n",
        ),
        (
            &["vector", "put", "idx", "1", "--vector", "[1]"],
            "-ERR [NOT_FOUND] vindex 'idx' not found; SKEG.VINDEX.LIST lists the indexes you can see\r\n",
        ),
        (
            &["vector", "put", "idx", "1", "--vector", "[1]"],
            "-ERR [QUOTA] tenant disk quota exceeded: tenant 0x01 may hold 1 bytes, this write needs 1 more\r\n",
        ),
        (
            &["vector", "put", "idx", "1", "--vector", "[1]"],
            "-ERR [TOO_LARGE] SKEG.VSET payload bytes: at most 1, got 2; send it in smaller pieces\r\n",
        ),
        (
            &["kv", "incr", "n"],
            "-ERR [NOT_INTEGER] value is not an integer or out of range\r\n",
        ),
    ];
    for (w, refusal) in cases {
        let (addr, _) = peer(vec![r(refusal)]);
        let o = cli(&addr, &[w, &["--json"]].concat(), None);
        assert_eq!(
            (
                o.status.code(),
                err_json(&o)["error"]["write_outcome"].as_str()
            ),
            (Some(1), Some("rejected")),
            "{w:?} on {refusal:?}"
        );
    }
}

#[test]
fn a_kv_batch_line_answered_with_a_fault_is_unknown_and_stops() {
    let input =
        "{\"op\":\"delete\",\"key\":\"a\"}\n{\"op\":\"set\",\"key\":\"b\",\"value\":\"1\"}\n";
    for fault in FAULTS {
        let (addr, rx) = peer(vec![r(fault)]);
        let o = cli(
            &addr,
            &["kv", "batch", "--from", "-", "--yes"],
            Some(input.as_bytes()),
        );
        assert_eq!(
            o.status.code(),
            Some(6),
            "{fault:?}: {}",
            String::from_utf8_lossy(&o.stdout)
        );
        assert_eq!(statuses(&records(&o)), ["unknown", "not_sent"], "{fault:?}");
        assert_eq!(sent(&rx).len(), 1);
    }
}

#[test]
fn a_vmset_item_is_refused_only_by_a_known_refusal() {
    let input = "{\"op\":\"put\",\"id\":\"1\",\"vector\":[1]}\n";
    for fault in FAULTS {
        let (addr, _) = peer(vec![Then::Reply(format!("*1\r\n{fault}").into_bytes())]);
        let o = cli(
            &addr,
            &["vector", "batch", "idx", "--from", "-"],
            Some(input.as_bytes()),
        );
        assert_eq!(
            (o.status.code(), statuses(&records(&o))),
            (Some(6), vec!["unknown".to_owned()]),
            "{fault:?}"
        );
    }
    let (addr, _) = peer(vec![r(
        "*1\r\n-BACKPRESSURE out of budget at the write: memory budget: no headroom\r\n",
    )]);
    let o = cli(
        &addr,
        &["vector", "batch", "idx", "--from", "-"],
        Some(input.as_bytes()),
    );
    assert_eq!(
        (o.status.code(), statuses(&records(&o))),
        (Some(3), vec!["refused".to_owned()])
    );
}

/// `args` fed `lines` with a pause longer than the timeout before the last.
fn slow_batch(addr: &str, args: &[&str], lines: &[&str]) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_skeg-cli"));
    c.args(args).args([
        "--from",
        "-",
        "--timeout",
        "500",
        "--addr",
        addr,
        "--client-config",
        "/nonexistent/skeg-ux06/client.json",
    ]);
    let mut child = c
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    for (i, l) in lines.iter().enumerate() {
        if i + 1 == lines.len() {
            std::thread::sleep(std::time::Duration::from_millis(1200));
        }
        stdin.write_all(l.as_bytes()).unwrap();
    }
    drop(stdin);
    child.wait_with_output().unwrap()
}

#[test]
fn a_batch_slower_than_the_timeout_is_not_cut_short() {
    let (addr, rx) = peer(vec![r("+OK\r\n"), r("+OK\r\n")]);
    let o = slow_batch(
        &addr,
        &["kv", "batch"],
        &[
            "{\"op\":\"set\",\"key\":\"a\",\"value\":\"1\"}\n",
            "{\"op\":\"set\",\"key\":\"b\",\"value\":\"2\"}\n",
        ],
    );
    assert_eq!(
        (o.status.code(), statuses(&records(&o))),
        (Some(0), vec!["applied".to_owned(), "applied".to_owned()]),
        "{}",
        String::from_utf8_lossy(&o.stdout)
    );
    assert_eq!(sent(&rx).len(), 2);

    // A group goes out once its input ends: after the first timeout.
    let (addr, _) = peer(vec![r("*1\r\n+OK\r\n")]);
    let o = slow_batch(
        &addr,
        &["vector", "batch", "idx"],
        &["", "{\"op\":\"put\",\"id\":\"1\",\"vector\":[1]}\n"],
    );
    assert_eq!(
        (o.status.code(), statuses(&records(&o))),
        (Some(0), vec!["applied".to_owned()]),
        "{}",
        String::from_utf8_lossy(&o.stdout)
    );
}

#[test]
fn search_text_keeps_binary_payloads_apart() {
    let reply = b"*9\r\n$1\r\n1\r\n,0.5\r\n$2\r\n\xff\xfe\r\n$1\r\n2\r\n,0.4\r\n$2\r\n\xef\xbf\r\n$1\r\n3\r\n,0.3\r\n$6\r\n(none)\r\n".to_vec();
    let (addr, _) = peer(vec![Then::Reply(reply)]);
    let o = cli(
        &addr,
        &[
            "vector",
            "search",
            "idx",
            "--vector",
            "[1]",
            "--k",
            "3",
            "--with-payload",
        ],
        None,
    );
    let text = String::from_utf8_lossy(&o.stdout);
    assert!(
        text.contains("\tbase64://4=\n") && text.contains("\tbase64:778=\n"),
        "{text}"
    );
    assert!(
        text.contains("\t\"(none)\"\n"),
        "a payload reading (none) is not an absent one: {text}"
    );
}

#[test]
fn text_values_escape_the_backslash() {
    let (addr, _) = peer(vec![Then::Reply(bulk(b"a\nb"))]);
    let newline = cli(&addr, &["kv", "get", "k"], None).stdout;
    let (addr, _) = peer(vec![Then::Reply(bulk(b"a\\nb"))]);
    let backslash_n = cli(&addr, &["kv", "get", "k"], None).stdout;
    assert_ne!(newline, backslash_n);
}

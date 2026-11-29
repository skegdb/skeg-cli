//! `skeg-cli index list|describe`, through the binary, against peers that
//! answer with the texts the named server gave (tests/fixtures/ux05): each
//! line read into typed fields, an unknown field kept, a line that cannot be
//! read an error and never an empty list; a refusal of authority its own exit.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::{Command, Output, Stdio};

const HELLO: &[u8] = b"%2\r\n$6\r\nserver\r\n$4\r\nskeg\r\n$7\r\nversion\r\n$5\r\n0.8.0\r\n";

fn bulk(s: &str) -> Vec<u8> {
    format!("${}\r\n{s}\r\n", s.len()).into_bytes()
}

/// A server answering HELLO, then the next command with `reply`.
fn peer(reply: Vec<u8>) -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let mut buf = Vec::new();
        for r in [HELLO.to_vec(), reply] {
            loop {
                if let Ok(Some((_, used))) = skeg_resp3::parse_frame(&buf) {
                    buf.drain(..used);
                    break;
                }
                let mut b = [0u8; 4096];
                match s.read(&mut b) {
                    Ok(0) | Err(_) => return,
                    Ok(n) => buf.extend_from_slice(&b[..n]),
                }
            }
            if s.write_all(&r).is_err() {
                return;
            }
        }
        let _ = s.read_to_end(&mut Vec::new());
    });
    addr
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

fn json(o: &Output) -> serde_json::Value {
    serde_json::from_slice(&o.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout is not JSON ({e}): {} / {}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        )
    })
}

/// As the named server listed two indexes (fixture "list").
const LISTED: &str = "name=fl dim=8 kind=f32 backend=flat n_vectors=0 delta=0 runs=0 run_rows=0 tombs=0 base=0 resident=8/8\nname=idx dim=8 kind=tq2 backend=disk n_vectors=3 delta=1 runs=0 run_rows=0 tombs=0 base=2 resident=0/0 future=x\n";

#[test]
fn a_listing_is_read_into_typed_rows() {
    let o = index(&peer(bulk(LISTED)), &["list", "--json"]);
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let rows = json(&o)["data"]["indexes"].clone();
    assert_eq!(rows.as_array().map(Vec::len), Some(2), "{rows}");
    assert_eq!(
        (
            rows[1]["name"].as_str(),
            rows[1]["dim"].as_u64(),
            rows[1]["kind"].as_str(),
            rows[1]["backend"].as_str()
        ),
        (Some("idx"), Some(8), Some("tq2"), Some("disk"))
    );
    assert_eq!(rows[1]["n_vectors"].as_u64(), Some(3));
    assert_eq!(
        rows[1]["extra"]["future"], "x",
        "an unknown field was dropped: {rows}"
    );
    let o = index(&peer(bulk("")), &["list", "--json"]);
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(json(&o)["data"]["indexes"], serde_json::json!([]));
}

/// A listing that cannot be read, or an answer that is not one, is an error:
/// never an empty list.
#[test]
fn a_listing_that_cannot_be_read_is_never_an_empty_list() {
    for (what, reply, code) in [
        (
            "a token without =",
            bulk("name=idx dim=8 kind=tq2 backend=disk garbage\n"),
            1,
        ),
        (
            "a row without its kind",
            bulk("name=idx dim=8 backend=disk\n"),
            1,
        ),
        (
            "a dim that is not a number",
            bulk("name=idx dim=eight kind=tq2 backend=disk\n"),
            1,
        ),
        ("an integer", b":3\r\n".to_vec(), 1),
        (
            "the operator's refusal",
            b"-ERR [DENIED] admin privileges required\r\n".to_vec(),
            5,
        ),
        (
            "before login",
            b"-NOAUTH authentication required (server is in strict mode)\r\n".to_vec(),
            5,
        ),
    ] {
        let o = index(&peer(reply), &["list", "--json"]);
        assert_eq!(
            o.status.code(),
            Some(code),
            "{what}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        assert!(
            o.stdout.is_empty(),
            "{what}: {}",
            String::from_utf8_lossy(&o.stdout)
        );
    }
}

#[test]
fn describe_gives_the_server_s_fields_or_says_it_is_absent() {
    let info = b"%7\r\n+dim\r\n:8\r\n+kind\r\n+tq2\r\n+backend\r\n+disk\r\n+persistence\r\n+durable\r\n+count\r\n:0\r\n+created_at\r\n_\r\n+sample_coverage\r\n,1\r\n".to_vec();
    let o = index(&peer(info), &["describe", "idx", "--json"]);
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let d = json(&o)["data"].clone();
    assert_eq!(
        (
            d["index"].as_str(),
            d["info"]["dim"].as_u64(),
            d["info"]["kind"].as_str()
        ),
        (Some("idx"), Some(8), Some("tq2")),
        "{d}"
    );
    assert!(
        d["info"]["created_at"].is_null() && d["info"]["sample_coverage"].as_f64() == Some(1.0),
        "{d}"
    );
    let absent = b"-ERR [NOT_FOUND] vindex 'ghost' not found; SKEG.VINDEX.LIST lists the indexes you can see\r\n".to_vec();
    let o = index(&peer(absent), &["describe", "ghost", "--json"]);
    assert_eq!(o.status.code(), Some(1));
    let e: serde_json::Value = serde_json::from_slice(&o.stderr).unwrap();
    assert!(
        e["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("not found")),
        "{e}"
    );
    let o = index(&peer(bulk("dim=8")), &["describe", "idx", "--json"]);
    assert_eq!(
        o.status.code(),
        Some(1),
        "an INFO that is not a map was accepted"
    );
}

#[test]
fn hostile_names_cannot_drive_the_terminal() {
    let o = index(
        &peer(bulk("name=a\u{1b}]0;x\u{7}b dim=8 kind=tq2 backend=disk\n")),
        &["list"],
    );
    let text = String::from_utf8_lossy(&o.stdout);
    assert!(
        !text.contains('\u{1b}') && !text.contains('\u{7}'),
        "{text:?}"
    );
}

fn info(fields: &[(&str, &str)]) -> Vec<u8> {
    let mut out = format!("%{}\r\n", fields.len()).into_bytes();
    for (k, v) in fields {
        out.extend(format!("+{k}\r\n{v}\r\n").into_bytes());
    }
    out
}

/// INFO is accepted only with its core fields, of their types and in range,
/// each once; any other map is an unreadable answer.
#[test]
fn describe_accepts_only_an_info_answer() {
    let good: Vec<(&str, &str)> = vec![
        ("dim", ":8"),
        ("kind", "+tq2"),
        ("backend", "+disk"),
        ("persistence", "+durable"),
        ("count", ":0"),
    ];
    let o = index(&peer(info(&good)), &["describe", "idx", "--json"]);
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    for (what, fields) in [
        ("no dim", good[1..].to_vec()),
        (
            "dim as text",
            [vec![("dim", "+8")], good[1..].to_vec()].concat(),
        ),
        (
            "dim zero",
            [vec![("dim", ":0")], good[1..].to_vec()].concat(),
        ),
        (
            "count negative",
            [good[..4].to_vec(), vec![("count", ":-1")]].concat(),
        ),
        (
            "kind as a number",
            [vec![good[0], ("kind", ":2")], good[2..].to_vec()].concat(),
        ),
        ("a key twice", [good.clone(), vec![("dim", ":16")]].concat()),
        (
            "an unrelated map",
            vec![("server", "+skeg"), ("version", "+0.8.0")],
        ),
    ] {
        let o = index(&peer(info(&fields)), &["describe", "idx", "--json"]);
        assert_eq!(
            o.status.code(),
            Some(1),
            "{what}: an INFO answer was accepted: {}",
            String::from_utf8_lossy(&o.stdout)
        );
        assert!(o.stdout.is_empty(), "{what}");
    }
}

/// A listing with bytes that are not UTF-8, or a key twice in a row, is an
/// error: no row is returned altered.
#[test]
fn a_listing_with_bad_bytes_or_a_key_twice_is_an_error() {
    let raw: &[u8] = b"name=id\xff\xfex dim=8 kind=tq2 backend=disk\n";
    let mut bad = format!("${}\r\n", raw.len()).into_bytes();
    bad.extend_from_slice(raw);
    bad.extend_from_slice(b"\r\n");
    for (what, reply) in [
        ("bytes that are not UTF-8", bad),
        (
            "a key twice",
            bulk("name=idx dim=8 kind=tq2 backend=disk dim=16\n"),
        ),
    ] {
        let o = index(&peer(reply), &["list", "--json"]);
        assert_eq!(
            o.status.code(),
            Some(1),
            "{what}: {}",
            String::from_utf8_lossy(&o.stdout)
        );
        assert!(o.stdout.is_empty(), "{what}");
    }
}

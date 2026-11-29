//! `skeg-cli doctor`, through the binary, against scripted servers: every
//! section says ok, problem or unavailable with its reason, a section it could
//! not check is never ok; it reads nothing of the data, shows no secret, and
//! writes its report only to a new private file asked for.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Command, Output, Stdio};

const HELLO: &[u8] = b"%2\r\n$6\r\nserver\r\n$4\r\nskeg\r\n$7\r\nversion\r\n$5\r\n0.8.0\r\n";
const FIGURES: &[u8] = b"$44\r\ncache_bytes=1 evictions=0 n_keys=2 budget=3\n\r\n";
const SENTINEL: &str = "pw-SENTINEL-d0c7";

/// A server that answers HELLO with `hello`, PING with PONG, SKEG.STATS with
/// `stats`, and records every command name it is sent.
fn server(
    hello: &'static [u8],
    stats: &'static [u8],
) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let sent = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let s2 = std::sync::Arc::clone(&sent);
    std::thread::spawn(move || {
        for conn in l.incoming() {
            let Ok(mut s) = conn else { return };
            let sent = std::sync::Arc::clone(&s2);
            std::thread::spawn(move || serve(&mut s, hello, stats, &sent));
        }
    });
    (addr, sent)
}

fn serve(s: &mut TcpStream, hello: &[u8], stats: &[u8], sent: &std::sync::Mutex<Vec<String>>) {
    let mut buf = Vec::new();
    loop {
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
        let name = match &frame {
            skeg_resp3::Frame::Array(a) => match a.first() {
                Some(skeg_resp3::Frame::Bulk(b)) => String::from_utf8_lossy(b).into_owned(),
                _ => String::new(),
            },
            _ => String::new(),
        };
        sent.lock().unwrap().push(name.clone());
        let reply: &[u8] = match name.as_str() {
            "HELLO" => hello,
            "PING" => b"+PONG\r\n",
            "SKEG.STATS" => stats,
            _ => b"-ERR [UNKNOWN_COMMAND] unknown command\r\n",
        };
        if s.write_all(reply).is_err() {
            return;
        }
    }
}

fn doctor(dir: &Path, args: &[&str]) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_skeg-cli"));
    c.arg("doctor")
        .args(args)
        .args(["--client-config", dir.join("client.json").to_str().unwrap()]);
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().starts_with("SKEG_") {
            c.env_remove(k);
        }
    }
    let o = c.stdin(Stdio::null()).output().unwrap();
    for text in [&o.stdout, &o.stderr] {
        assert!(
            !String::from_utf8_lossy(text).contains(SENTINEL),
            "a secret's path was shown: {}",
            String::from_utf8_lossy(text)
        );
    }
    o
}

fn report(o: &Output) -> serde_json::Value {
    serde_json::from_slice(&o.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout is not JSON ({e}): {} / {}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        )
    })
}

fn section<'a>(r: &'a serde_json::Value, name: &str) -> (&'a str, &'a str) {
    let s = &r["data"]["sections"][name];
    (
        s["status"].as_str().unwrap_or("?"),
        s["reason"].as_str().unwrap_or(""),
    )
}

#[test]
fn a_healthy_server_is_ok_in_every_section_and_nothing_of_its_data_is_read() {
    let dir = tempfile::tempdir().unwrap();
    let (addr, sent) = server(HELLO, FIGURES);
    let o = doctor(dir.path(), &["--addr", &addr, "--json"]);
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let r = report(&o);
    assert_eq!(
        (r["schema_version"].as_u64(), r["command"].as_str()),
        (Some(1), Some("doctor"))
    );
    for name in ["client", "connection", "server", "authorization"] {
        assert_eq!(section(&r, name).0, "ok", "{name}: {r}");
    }
    assert!(
        r["data"]["sections"].get("local").is_none(),
        "local checks run without --local"
    );
    let sent = sent.lock().unwrap().clone();
    assert!(
        sent.iter()
            .all(|c| ["HELLO", "PING", "SKEG.STATS"].contains(&c.as_str())),
        "doctor read more than it may: {sent:?}"
    );
}

#[test]
fn nothing_listening_leaves_every_later_section_unavailable() {
    let dir = tempfile::tempdir().unwrap();
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let o = doctor(
        dir.path(),
        &["--addr", &format!("127.0.0.1:{port}"), "--json"],
    );
    assert_eq!(
        o.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let r = report(&o);
    assert_eq!(section(&r, "connection").0, "problem", "{r}");
    for name in ["server", "authorization"] {
        assert_eq!(
            section(&r, name),
            ("unavailable", "not_connected"),
            "{name}: {r}"
        );
    }
}

#[test]
fn a_refused_unsupported_or_misshapen_answer_is_said_as_such() {
    for (what, hello, stats, name, want) in [
        (
            "figures refused",
            HELLO,
            &b"-ERR [DENIED] admin privileges required\r\n"[..],
            "authorization",
            ("unavailable", "permission_denied"),
        ),
        (
            "command unknown",
            HELLO,
            b"-ERR [UNKNOWN_COMMAND] unknown command 'SKEG.STATS'\r\n",
            "authorization",
            ("unavailable", "unsupported"),
        ),
        (
            "figures misshapen",
            HELLO,
            b":1\r\n",
            "authorization",
            ("unavailable", "invalid_response"),
        ),
        (
            "no version",
            b"%1\r\n$6\r\nserver\r\n$4\r\nskeg\r\n",
            FIGURES,
            "server",
            ("problem", "missing_version"),
        ),
        (
            "old peer",
            b"%2\r\n$6\r\nserver\r\n$4\r\nskeg\r\n$7\r\nversion\r\n$5\r\n0.7.2\r\n",
            FIGURES,
            "server",
            ("problem", "unsupported_version"),
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let (addr, _) = server(hello, stats);
        let o = doctor(dir.path(), &["--addr", &addr, "--json"]);
        assert_eq!(
            o.status.code(),
            Some(3),
            "{what}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        let r = report(&o);
        assert_eq!(section(&r, name), want, "{what}: {r}");
        assert_eq!(section(&r, "connection").0, "ok", "{what}: {r}");
    }
}

#[test]
fn hostile_server_text_cannot_drive_the_terminal() {
    let dir = tempfile::tempdir().unwrap();
    let (addr, _) = server(
        b"%2\r\n$6\r\nserver\r\n$12\r\nsk\x1b]0;x\x07eg!!\r\n$7\r\nversion\r\n$5\r\n0.8.0\r\n",
        FIGURES,
    );
    let o = doctor(dir.path(), &["--addr", &addr]);
    let text = String::from_utf8_lossy(&o.stdout);
    assert!(
        !text.contains('\u{1b}') && !text.contains('\u{7}'),
        "{text:?}"
    );
    let o = doctor(dir.path(), &["--addr", &addr, "--json"]);
    report(&o);
}

/// The report goes to a file only when asked, a new private one, never over
/// an existing file; a password file is checked by its metadata alone and
/// named nowhere.
#[test]
fn the_report_file_is_new_private_and_free_of_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let (addr, _) = server(HELLO, FIGURES);
    let pw = dir.path().join(SENTINEL);
    std::fs::write(&pw, "secret").unwrap();
    std::fs::set_permissions(&pw, std::fs::Permissions::from_mode(0o644)).unwrap();
    let out = dir.path().join("report.json");
    let o = doctor(
        dir.path(),
        &[
            "--addr",
            &addr,
            "--user",
            "ops",
            "--password-file",
            pw.to_str().unwrap(),
            "--json",
            "--output",
            out.to_str().unwrap(),
        ],
    );
    assert_eq!(
        o.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let r = report(&o);
    assert_eq!(
        section(&r, "client"),
        ("problem", "password_file_not_private"),
        "{r}"
    );
    assert_eq!(
        std::fs::metadata(&out).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let written = std::fs::read_to_string(&out).unwrap();
    assert!(
        !written.contains(SENTINEL) && !written.contains("secret"),
        "{written}"
    );
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&written).unwrap()["data"],
        r["data"]
    );
    let o = doctor(
        dir.path(),
        &["--addr", &addr, "--output", out.to_str().unwrap()],
    );
    assert_eq!(
        o.status.code(),
        Some(2),
        "an existing report was overwritten: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(std::fs::read_to_string(&out).unwrap(), written);
}

#[test]
fn local_checks_run_only_when_asked() {
    let dir = tempfile::tempdir().unwrap();
    let (addr, _) = server(HELLO, FIGURES);
    let r = report(&doctor(dir.path(), &["--addr", &addr, "--json", "--local"]));
    assert!(["ok", "problem"].contains(&section(&r, "local").0), "{r}");
}

/// A user whose password cannot be used is a problem of the client, and the
/// connection is not checked: no anonymous login in its place, even on a
/// server that would let one in.
#[test]
fn an_unusable_password_never_becomes_an_anonymous_login() {
    for (what, content, mode, reason) in [
        ("empty", &b""[..], 0o600, "password_empty"),
        (
            "too large",
            &[b'x'; 70 * 1024][..],
            0o600,
            "password_too_large",
        ),
        ("not private", b"pw", 0o644, "password_file_not_private"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let (addr, sent) = server(HELLO, FIGURES);
        let pw = dir.path().join("pw");
        std::fs::write(&pw, content).unwrap();
        std::fs::set_permissions(&pw, std::fs::Permissions::from_mode(mode)).unwrap();
        let o = doctor(
            dir.path(),
            &[
                "--addr",
                &addr,
                "--user",
                "ops",
                "--password-file",
                pw.to_str().unwrap(),
                "--json",
            ],
        );
        assert_eq!(
            o.status.code(),
            Some(3),
            "{what}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        let r = report(&o);
        assert_eq!(section(&r, "client"), ("problem", reason), "{what}: {r}");
        assert_eq!(
            section(&r, "connection"),
            ("unavailable", "credentials_unusable"),
            "{what}: {r}"
        );
        assert!(
            sent.lock().unwrap().is_empty(),
            "{what}: the server was reached without the login: {:?}",
            sent.lock().unwrap()
        );
    }
}

//! `skeg-cli status`, through the binary: reachable and signed in, a refused
//! login, the operator's figures refused to a signed-in tenant, and nothing
//! listening. A refusal of authority is never reported as an unavailable
//! server. First against peers that script the server's answers, then -
//! ignored by default - against a real skeg 0.8 (`SKEG_CLI_TEST_SERVER`).

use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

#[path = "support/server_log.rs"]
mod server_log;

#[path = "support/child.rs"]
mod child;

const HELLO_MAP: &[u8] = b"%4\r\n$6\r\nserver\r\n$4\r\nskeg\r\n$7\r\nversion\r\n$5\r\n0.8.0\r\n$5\r\nproto\r\n:3\r\n$4\r\nmode\r\n$10\r\nstandalone\r\n";
const CHEAP: [&str; 6] = [
    "--argon2-memory-kib",
    "8",
    "--argon2-iterations",
    "1",
    "--argon2-parallelism",
    "1",
];

fn cli(args: &[&str], dir: &Path) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_skeg-cli"));
    c.args(args)
        .args(["--client-config", dir.join("client.json").to_str().unwrap()]);
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().starts_with("SKEG_") {
            c.env_remove(k);
        }
    }
    c.stdin(Stdio::null()).output().unwrap()
}

fn json_out(o: &Output) -> serde_json::Value {
    serde_json::from_slice(&o.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout is not JSON ({e}): {} / {}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        )
    })
}

fn json_err(o: &Output) -> serde_json::Value {
    serde_json::from_slice(&o.stderr).unwrap_or_else(|e| {
        panic!(
            "stderr is not JSON ({e}): {}",
            String::from_utf8_lossy(&o.stderr)
        )
    })
}

fn password(dir: &Path, name: &str, pw: &str) -> String {
    let p = dir.join(name);
    std::fs::write(&p, pw).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    p.display().to_string()
}

/// A scripted server: HELLO answered with `hello`, then PING with PONG, then
/// SKEG.STATS with `stats`.
fn scripted(hello: &'static [u8], stats: &'static [u8]) -> (String, std::thread::JoinHandle<()>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let t = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut buf = Vec::new();
        for reply in [hello, b"+PONG\r\n", stats] {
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
            if s.write_all(reply).is_err() {
                return;
            }
        }
        let _ = s.read_to_end(&mut Vec::new());
    });
    (addr, t)
}

#[test]
fn the_operator_s_figures_refused_leave_the_server_reachable() {
    let dir = tempfile::tempdir().unwrap();
    let (addr, t) = scripted(HELLO_MAP, b"-ERR [DENIED] admin privileges required\r\n");
    let o = cli(&["status", "--addr", &addr, "--json"], dir.path());
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let j = json_out(&o);
    assert_eq!(
        (
            j["schema_version"].as_u64(),
            j["command"].as_str(),
            j["outcome"].as_str()
        ),
        (Some(1), Some("status"), Some("ok")),
        "{j}"
    );
    let d = &j["data"];
    assert_eq!(d["reachable"], true, "{j}");
    assert_eq!(
        (
            d["server"]["name"].as_str(),
            d["server"]["version"].as_str()
        ),
        (Some("skeg"), Some("0.8.0")),
        "{j}"
    );
    assert_eq!(
        (d["stats"]["status"].as_str(), d["stats"]["reason"].as_str()),
        (Some("unavailable"), Some("permission_denied")),
        "{j}"
    );
    assert!(d["latency_ms"].as_f64().is_some_and(|l| l >= 0.0), "{j}");
    t.join().unwrap();
}

#[test]
fn a_refused_login_is_denied_not_unreachable() {
    let dir = tempfile::tempdir().unwrap();
    let pw = password(dir.path(), "pw", "wrong");
    let (addr, t) = scripted(b"-WRONGPASS invalid username-password pair\r\n", b"");
    let o = cli(
        &[
            "status",
            "--addr",
            &addr,
            "--user",
            "ops",
            "--password-file",
            &pw,
            "--json",
        ],
        dir.path(),
    );
    assert_eq!(
        o.status.code(),
        Some(5),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(o.stdout.is_empty());
    assert_eq!(json_err(&o)["error"]["code"], "denied");
    t.join().unwrap();
}

#[test]
fn nothing_listening_is_unreachable() {
    let dir = tempfile::tempdir().unwrap();
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let o = cli(
        &["status", "--addr", &format!("127.0.0.1:{port}"), "--json"],
        dir.path(),
    );
    assert_eq!(
        o.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let e = json_err(&o);
    assert_eq!(e["error"]["code"], "operational", "{e}");
    assert!(
        e["error"]["message"]
            .as_str()
            .is_some_and(|m| m.contains("cannot connect")),
        "{e}"
    );
    let o = cli(&["status"], dir.path());
    assert_eq!(
        o.status.code(),
        Some(2),
        "no address: {}",
        String::from_utf8_lossy(&o.stderr)
    );
}

// ---- against a real server ----

fn server_bin() -> PathBuf {
    PathBuf::from(
        std::env::var_os("SKEG_CLI_TEST_SERVER")
            .expect("needs SKEG_CLI_TEST_SERVER=<skeg 0.8 binary>"),
    )
}

/// A strict server over a store with `root` (admin tenant ops) and `alice`
/// (tenant acme), guarded from its spawn; its address.
// ponytail: a second copy of auth_cli.rs's Live start; one support module once a third test file needs it.
fn real_server(dir: &Path) -> (child::Guard, String) {
    use std::io::BufRead;
    let store = dir.join("auth.kdb");
    let (s, root, alice) = (
        store.to_str().unwrap().to_owned(),
        password(dir, "root-pw", "root-pw"),
        password(dir, "alice-pw", "alice-pw"),
    );
    let run = |args: &[&str]| {
        let o = Command::new(env!("CARGO_BIN_EXE_skeg-cli"))
            .args(args)
            .args(CHEAP)
            .output()
            .unwrap();
        assert!(
            o.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
    };
    run(&[
        "auth",
        "init",
        "--store",
        &s,
        "--admin-user",
        "root",
        "--admin-tenant",
        "ops",
        "--password-file",
        &root,
    ]);
    run(&[
        "auth",
        "user",
        "create",
        "--store",
        &s,
        "--user",
        "alice",
        "--tenant",
        "acme",
        "--password-file",
        &alice,
    ]);
    let mut c = Command::new(server_bin());
    c.args([
        "--data-dir",
        dir.join("data").to_str().unwrap(),
        "--addr",
        "127.0.0.1:0",
        "--tenant-auth",
        &s,
        "--tenant-strict",
        "--admin-tenant",
        "ops",
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::piped())
    .stderr(server_log::stderr("status-cli"));
    let mut guard = child::Guard::spawn(c);
    let out = guard.child().stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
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
        .recv_timeout(Duration::from_secs(120))
        .expect("the server announced no address");
    (guard, addr)
}

#[test]
#[ignore = "needs SKEG_CLI_TEST_SERVER=<skeg 0.8 binary>"]
fn status_against_a_real_server() {
    let dir = tempfile::tempdir().unwrap();
    let (_server, addr) = real_server(dir.path());
    let (root, alice, wrong) = (
        dir.path().join("root-pw"),
        dir.path().join("alice-pw"),
        password(dir.path(), "wrong-pw", "nope"),
    );
    let started = Instant::now();

    let o = cli(
        &[
            "status",
            "--addr",
            &addr,
            "--user",
            "root",
            "--password-file",
            root.to_str().unwrap(),
            "--json",
        ],
        dir.path(),
    );
    assert_eq!(
        o.status.code(),
        Some(0),
        "root: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    let d = json_out(&o)["data"].clone();
    assert_eq!(
        (
            d["reachable"].as_bool(),
            d["auth"]["authenticated"].as_bool(),
            d["stats"]["status"].as_str()
        ),
        (Some(true), Some(true), Some("available")),
        "root: {d}"
    );

    let o = cli(
        &[
            "status",
            "--addr",
            &addr,
            "--user",
            "alice",
            "--password-file",
            alice.to_str().unwrap(),
            "--json",
        ],
        dir.path(),
    );
    assert_eq!(
        o.status.code(),
        Some(0),
        "alice: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    let d = json_out(&o)["data"].clone();
    assert_eq!(
        (
            d["reachable"].as_bool(),
            d["stats"]["status"].as_str(),
            d["stats"]["reason"].as_str()
        ),
        (Some(true), Some("unavailable"), Some("permission_denied")),
        "alice: {d}"
    );

    let o = cli(
        &[
            "status",
            "--addr",
            &addr,
            "--user",
            "alice",
            "--password-file",
            &wrong,
            "--json",
        ],
        dir.path(),
    );
    assert_eq!(
        o.status.code(),
        Some(5),
        "wrong password: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(json_err(&o)["error"]["code"], "denied");

    drop(_server);
    let o = cli(&["status", "--addr", &addr, "--json"], dir.path());
    assert_eq!(
        o.status.code(),
        Some(1),
        "after the stop: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(started.elapsed() < Duration::from_secs(60));
}

/// The operator's figures are confirmed by their own shape only: a text whose
/// first line names them. Any other answer is an invalid response for that
/// section; the server stays reachable, as its PING showed.
#[test]
fn an_answer_that_is_not_the_figures_is_an_invalid_response() {
    let valid: &'static [u8] = b"$44\r\ncache_bytes=1 evictions=0 n_keys=2 budget=3\n\r\n";
    for (what, reply, want) in [
        ("null", &b"_\r\n"[..], "invalid_response"),
        ("integer", b":5\r\n", "invalid_response"),
        (
            "push",
            b">2\r\n$7\r\nmessage\r\n$1\r\nx\r\n",
            "invalid_response",
        ),
        ("other text", b"+hello\r\n", "invalid_response"),
        ("the figures", valid, "available"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let (addr, t) = scripted(HELLO_MAP, reply);
        let o = cli(&["status", "--addr", &addr, "--json"], dir.path());
        assert_eq!(
            o.status.code(),
            Some(0),
            "{what}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        let d = json_out(&o)["data"].clone();
        assert_eq!(d["reachable"], true, "{what}: {d}");
        let got = if d["stats"]["status"] == "available" {
            "available"
        } else {
            d["stats"]["reason"].as_str().unwrap_or("?")
        };
        assert_eq!(got, want, "{what}: {d}");
        t.join().unwrap();
    }
}

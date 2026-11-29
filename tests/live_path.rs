//! The 0.8 working path through the CLI's public commands, on a live server:
//! the auth store written by `auth init` / `auth user create`, a durable disk
//! index from `index create`, vectors with payloads from `vector put`, a
//! filtered `vector search`, an update and a `vector delete`, a clean SIGTERM
//! stop and a start on the same data directory, then `index describe` before
//! any create, and the same contents, payloads, filter and deletion.
//!
//! `SKEG_CLI_TEST_SERVER` names the server binary. Without it the test skips,
//! unless `SKEG_REQUIRE_SERVER=1`, which makes its absence a failure.

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;

#[path = "support/server_log.rs"]
mod server_log;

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

fn server_bin() -> Option<PathBuf> {
    match std::env::var_os("SKEG_CLI_TEST_SERVER") {
        Some(p) => Some(PathBuf::from(p)),
        None => {
            assert!(
                std::env::var("SKEG_REQUIRE_SERVER").as_deref() != Ok("1"),
                "SKEG_REQUIRE_SERVER=1: set SKEG_CLI_TEST_SERVER to a skeg 0.8 binary"
            );
            eprintln!("skipping: set SKEG_CLI_TEST_SERVER");
            None
        }
    }
}

/// A server held by its guard from the spawn.
struct Live {
    guard: child::Guard,
    addr: String,
}

impl Live {
    fn start(bin: &Path, data: &Path, store: &Path) -> Self {
        use std::io::BufRead;
        let mut c = Command::new(bin);
        c.args([
            "--data-dir",
            data.to_str().unwrap(),
            "--addr",
            "127.0.0.1:0",
            "--tenant-auth",
            store.to_str().unwrap(),
        ])
        .args(["--tenant-strict", "--admin-tenant", "ops"])
        .env("SKEG_SHARDS", "4")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(server_log::stderr("live-path"));
        let mut guard = child::Guard::spawn(c);
        let out = guard.child().stdout.take().expect("piped stdout");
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
        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            if let Ok(addr) = rx.recv_timeout(Duration::from_millis(20)) {
                return Self { guard, addr };
            }
            if let Some(status) = guard.child().try_wait().expect("try_wait") {
                panic!("the server exited at startup: {status}");
            }
            assert!(Instant::now() < deadline, "no address within 120 s");
        }
    }

    /// SIGTERM; the exit status it ended with, or an error when it was still
    /// running 120 s later (the guard then kills its group).
    fn stop(mut self) -> Result<std::process::ExitStatus, String> {
        let pid = self.guard.child().id();
        // SAFETY: kill takes no pointers; the child is not reaped yet.
        unsafe { libc::kill(libc::pid_t::try_from(pid).unwrap(), libc::SIGTERM) };
        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            if let Some(status) = self.guard.child().try_wait().expect("try_wait") {
                return Ok(status);
            }
            if Instant::now() >= deadline {
                return Err(format!("pid {pid}: still running 120 s after SIGTERM"));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

fn cli(addr: &str, args: &[&str]) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_skeg-cli"));
    c.args(args).args([
        "--addr",
        addr,
        "--client-config",
        "/nonexistent/skeg-live-path/client.json",
    ]);
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().starts_with("SKEG_") {
            c.env_remove(k);
        }
    }
    c.stdin(Stdio::null()).output().unwrap()
}

fn json(o: &Output) -> Value {
    serde_json::from_slice(&o.stdout).unwrap_or_else(|e| {
        panic!(
            "not JSON ({e}): {}\n{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        )
    })
}

fn vec_text(i: u64) -> String {
    let v: Vec<String> = (0..8)
        .map(|j| {
            if j == i % 8 {
                "1".to_owned()
            } else {
                format!("{}", 0.01 * (j + 1) as f64)
            }
        })
        .collect();
    format!("[{}]", v.join(","))
}

fn ids(j: &Value) -> Vec<String> {
    let mut v: Vec<String> = j["data"]["hits"]
        .as_array()
        .unwrap_or_else(|| panic!("{j}"))
        .iter()
        .map(|h| h["id"].as_str().unwrap().to_owned())
        .collect();
    v.sort();
    v
}

#[test]
fn the_durable_path_survives_a_restart() {
    use std::os::unix::fs::PermissionsExt;
    let Some(bin) = server_bin() else { return };
    let dir = tempfile::tempdir().unwrap();
    let (data, store) = (dir.path().join("data"), dir.path().join("auth.kdb"));
    let pw = |name: &str| {
        let p = dir.path().join(format!("{name}.pw"));
        std::fs::write(&p, format!("{name}-pw-0")).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        p.to_str().unwrap().to_owned()
    };
    let (root, ana) = (pw("root"), pw("ana"));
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
            &root,
        ],
        vec![
            "auth",
            "user",
            "create",
            "--store",
            s,
            "--user",
            "ana",
            "--tenant",
            "acme",
            "--password-file",
            &ana,
        ],
    ] {
        let o = Command::new(env!("CARGO_BIN_EXE_skeg-cli"))
            .args(&args)
            .args(CHEAP)
            .output()
            .unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    }
    let srv = Live::start(&bin, &data, &store);
    let addr = srv.addr.clone();
    let run = |args: &[&str]| -> Output {
        let mut full: Vec<&str> = args.to_vec();
        full.extend(["--user", "ana", "--password-file", &ana]);
        cli(&addr, &full)
    };
    let ok = |o: &Output| {
        assert_eq!(
            o.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&o.stderr)
        )
    };

    // Without a login the strict server refuses: exit 5, denied.
    let o = cli(&addr, &["index", "describe", "docs", "--json"]);
    assert_eq!(
        o.status.code(),
        Some(5),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );

    ok(&run(&[
        "index",
        "create",
        "docs",
        "--dim",
        "8",
        "--kind",
        "tq2",
        "--backend",
        "disk",
        "--persistence",
        "durable",
    ]));
    let before = json(&run(&["index", "describe", "docs", "--json"]));
    let incarnation = before["data"]["info"]["incarnation"]
        .as_str()
        .unwrap_or_else(|| panic!("{before}"))
        .to_owned();
    assert_eq!(
        before["data"]["info"]["persistence"].as_str(),
        Some("durable"),
        "{before}"
    );
    for i in 1..=6u64 {
        let payload = format!(
            "lang={} year={}",
            if i % 2 == 1 { "en" } else { "it" },
            2018 + i
        );
        ok(&run(&[
            "vector",
            "put",
            "docs",
            &i.to_string(),
            "--vector",
            &vec_text(i),
            "--payload",
            &payload,
        ]));
    }
    let search = |q: u64, filter: &str| {
        json(&run(&[
            "vector",
            "search",
            "docs",
            "--vector",
            &vec_text(q),
            "--k",
            "10",
            "--with-payload",
            "--filter",
            filter,
            "--json",
        ]))
    };
    assert_eq!(ids(&search(2, "lang = it")), ["2", "4", "6"]);
    assert_eq!(ids(&search(5, "year >= 2023")), ["5", "6"]);

    ok(&run(&[
        "vector",
        "put",
        "docs",
        "3",
        "--vector",
        &vec_text(7),
        "--payload",
        "lang=it year=2030",
    ]));
    let j = json(&run(&["vector", "delete", "docs", "4", "--json"]));
    assert_eq!(j["data"]["was_present"].as_bool(), Some(true), "{j}");
    assert_eq!(ids(&search(2, "lang = it")), ["2", "3", "6"]);

    let stopped = srv.stop();
    eprintln!("restart: {stopped:?}");
    assert!(
        matches!(&stopped, Ok(s) if s.success()),
        "not a clean SIGTERM stop: {stopped:?}"
    );
    let srv = Live::start(&bin, &data, &store);
    let addr = srv.addr.clone();
    let run = |args: &[&str]| -> Output {
        let mut full: Vec<&str> = args.to_vec();
        full.extend(["--user", "ana", "--password-file", &ana]);
        cli(&addr, &full)
    };

    // Described before anything could create it: the same incarnation.
    let described = run(&["index", "describe", "docs", "--json"]);
    assert_eq!(
        described.status.code(),
        Some(0),
        "the index is there after the restart: {}",
        String::from_utf8_lossy(&described.stderr)
    );
    let after = json(&described);
    assert_eq!(
        after["data"]["info"]["incarnation"].as_str(),
        Some(incarnation.as_str()),
        "adopted, not created: {after}"
    );
    let get = |id: &str| json(&run(&["vector", "get", "docs", id, "--json"]));
    let three = get("3");
    // As f32, which is what is stored: two decimal renderings of one f32 can
    // parse to different f64s.
    let want: Vec<f32> = serde_json::from_str::<Vec<f64>>(&vec_text(7))
        .unwrap()
        .iter()
        .map(|x| *x as f32)
        .collect();
    let got: Vec<f32> = three["data"]["vector"]
        .as_array()
        .unwrap_or_else(|| panic!("{three}"))
        .iter()
        .map(|x| x.as_f64().unwrap() as f32)
        .collect();
    assert_eq!(got, want, "{three}");
    assert_eq!(get("4")["data"]["found"].as_bool(), Some(false));
    let search = |q: u64, filter: &str| {
        json(&run(&[
            "vector",
            "search",
            "docs",
            "--vector",
            &vec_text(q),
            "--k",
            "10",
            "--with-payload",
            "--filter",
            filter,
            "--json",
        ]))
    };
    let found = search(3, "lang = it");
    assert_eq!(ids(&found), ["2", "3", "6"]);
    let payload = |id: &str| {
        let h = found["data"]["hits"]
            .as_array()
            .unwrap()
            .iter()
            .find(|h| h["id"].as_str() == Some(id))
            .unwrap()
            .clone();
        h["payload"]["data"].as_str().unwrap().to_owned()
    };
    // Base64 of the payload text: "lang=it year=2030", "lang=it year=2020".
    assert_eq!(payload("3"), "bGFuZz1pdCB5ZWFyPTIwMzA=");
    assert_eq!(payload("2"), "bGFuZz1pdCB5ZWFyPTIwMjA=");
    assert_eq!(ids(&search(1, "lang = en")), ["1", "5"]);
    let stopped = srv.stop();
    assert!(
        matches!(&stopped, Ok(s) if s.success()),
        "not a clean SIGTERM stop: {stopped:?}"
    );
}

//! `backup create` / `backup restore` against a real skeg 0.8
//! (`SKEG_CLI_TEST_SERVER`, ignored by default like `server_e2e.rs`).

use std::collections::BTreeMap;
use std::io::BufRead;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use skeg_cli::resp::{self, Conn};
use skeg_resp3::Frame;

#[path = "support/server_log.rs"]
mod server_log;

const NEEDS: &str = "needs SKEG_CLI_TEST_SERVER=<skeg 0.8 binary>";
const CHEAP: [&str; 6] = [
    "--argon2-memory-kib",
    "8",
    "--argon2-iterations",
    "1",
    "--argon2-parallelism",
    "1",
];

fn bin() -> String {
    std::env::var("SKEG_CLI_TEST_SERVER").expect(NEEDS)
}

fn cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_skeg-cli"))
        .args(args)
        .output()
        .unwrap()
}

fn ok(args: &[&str]) -> Output {
    let o = cli(args);
    assert!(
        o.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    o
}

fn fails(args: &[&str], want: &str) {
    let o = cli(args);
    let e = String::from_utf8_lossy(&o.stderr);
    assert!(
        !o.status.success() && e.contains(want),
        "{args:?}: want {want:?}, got {e}"
    );
}

fn inventory(dir: &Path) -> BTreeMap<PathBuf, (u64, u32, i64, i64)> {
    use std::os::unix::fs::MetadataExt;
    let mut out = BTreeMap::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let m = std::fs::symlink_metadata(e.as_ref().unwrap().path()).unwrap();
            if m.is_dir() {
                stack.push(e.as_ref().unwrap().path());
            }
            out.insert(
                e.unwrap().path(),
                (m.len(), m.mode(), m.mtime(), m.mtime_nsec()),
            );
        }
    }
    out
}

fn allocated(dir: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    let mut total = 0;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let m = std::fs::symlink_metadata(e.as_ref().unwrap().path()).unwrap();
            if m.is_dir() {
                stack.push(e.unwrap().path());
            } else {
                total += m.blocks() * 512;
            }
        }
    }
    total
}

/// Names in `dir`, hidden ones included: what a failed run left.
fn names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

struct Live {
    child: Option<std::process::Child>,
    addr: String,
}

impl Live {
    fn start(data: &Path, auth: Option<&Path>) -> Self {
        let mut cmd = Command::new(bin());
        cmd.args([
            "--data-dir",
            data.to_str().unwrap(),
            "--addr",
            "127.0.0.1:0",
        ]);
        if let Some(a) = auth {
            cmd.args(["--tenant-auth", a.to_str().unwrap(), "--tenant-strict"]);
        }
        let mut child = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(server_log::stderr("backup-ops"))
            .spawn()
            .unwrap();
        let mut lines = std::io::BufReader::new(child.stdout.take().unwrap()).lines();
        let addr = lines
            .by_ref()
            .map_while(Result::ok)
            .find_map(|l| {
                l.split_once(" listening on ")
                    .map(|(_, r)| r.split_whitespace().next().unwrap().to_owned())
            })
            .expect("no address");
        std::thread::spawn(move || lines.for_each(drop));
        Self {
            child: Some(child),
            addr,
        }
    }

    fn login(&self, user: &str, pw: &str) -> Conn {
        let mut c = Conn::open(&self.addr, std::time::Duration::from_secs(60)).unwrap();
        c.ok("HELLO", &["HELLO", "3", "AUTH", user, pw]).unwrap();
        c
    }

    fn stop(mut self) {
        let mut child = self.child.take().unwrap();
        // SAFETY: kill takes no pointers; the child is not reaped yet.
        unsafe { libc::kill(libc::pid_t::try_from(child.id()).unwrap(), libc::SIGTERM) };
        assert!(child.wait().unwrap().success());
    }
}

impl Drop for Live {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn v(x: f32) -> Vec<u8> {
    [x, 1.0 - x, 0.5, x * x]
        .iter()
        .flat_map(|f| f.to_le_bytes())
        .collect()
}

fn pw_file(dir: &Path, pw: &str) -> String {
    let p = dir.join(format!("pw-{pw}"));
    std::fs::write(&p, pw).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    p.display().to_string()
}

/// A stopped store with two tenants' data: vectors with payloads, a
/// deleted row, KV keys of the same name in both tenants.
fn populated(root: &Path) -> (PathBuf, PathBuf) {
    let data = root.join("data");
    let auth = root.join("auth.kdb");
    let (a, s) = (auth.display().to_string(), pw_file(root, "a-pw"));
    let mut init = vec![
        "auth",
        "init",
        "--store",
        &a,
        "--admin-user",
        "alice",
        "--admin-tenant",
        "acme",
        "--password-file",
        &s,
    ];
    init.extend(CHEAP);
    ok(&init);
    let b = pw_file(root, "b-pw");
    let mut create = vec![
        "auth",
        "user",
        "create",
        "--store",
        &a,
        "--user",
        "bob",
        "--tenant",
        "zeta",
        "--password-file",
        &b,
    ];
    create.extend(CHEAP);
    ok(&create);

    let srv = Live::start(&data, Some(&auth));
    for (user, pw, tag) in [("alice", "a-pw", "A"), ("bob", "b-pw", "B")] {
        let mut c = srv.login(user, pw);
        c.ok(
            "CREATE",
            &[
                b"SKEG.VINDEX.CREATE".as_slice(),
                b"docs",
                b"4",
                b"BACKEND",
                b"disk",
            ],
        )
        .unwrap();
        for i in 0..40u8 {
            let id = i.to_string();
            let payload = format!("{tag}-{i}");
            c.ok(
                "VSET",
                &[
                    b"SKEG.VSET".as_slice(),
                    b"docs",
                    id.as_bytes(),
                    &v(f32::from(i) / 40.0),
                    b"PAYLOAD",
                    payload.as_bytes(),
                ],
            )
            .unwrap();
        }
        c.ok("VDEL", &["SKEG.VDEL", "docs", "7"]).unwrap();
        c.ok("SET", &["SET", "k", tag]).unwrap();
    }
    srv.stop();
    (data, auth)
}

fn check_restored(data: &Path, auth: &Path) {
    let srv = Live::start(data, Some(auth));
    for (user, pw, tag) in [("alice", "a-pw", "A"), ("bob", "b-pw", "B")] {
        let mut c = srv.login(user, pw);
        let info = c.ok("INFO", &["SKEG.VINDEX.INFO", "docs"]).unwrap();
        assert_eq!(
            resp::field(&info, "count").map(resp::text).as_deref(),
            Some("39"),
            "{user}"
        );
        assert!(
            matches!(
                c.call(&["SKEG.VGET", "docs", "7"]).unwrap(),
                Frame::Null | Frame::Error(_)
            ),
            "{user}: deleted row back"
        );
        assert_eq!(resp::text(&c.ok("GET", &["GET", "k"]).unwrap()), tag);
        let hits = c
            .ok(
                "VSEARCH",
                &[
                    b"SKEG.VSEARCH".as_slice(),
                    b"docs",
                    b"1",
                    b"100",
                    &v(0.5),
                    b"WITHPAYLOAD",
                ],
            )
            .unwrap();
        let text = format!("{hits:?}");
        assert!(text.contains(&format!("{tag}-20")), "{user}: {text}");
        c.ok("VSET", &[b"SKEG.VSET".as_slice(), b"docs", b"100", &v(0.9)])
            .unwrap();
    }
    srv.stop();
    // A second start: the write after the restore is durable.
    let srv = Live::start(data, Some(auth));
    let mut c = srv.login("alice", "a-pw");
    let info = c.ok("INFO", &["SKEG.VINDEX.INFO", "docs"]).unwrap();
    assert_eq!(
        resp::field(&info, "count").map(resp::text).as_deref(),
        Some("40")
    );
    drop(c);
    srv.stop();
}

#[test]
#[ignore = "needs SKEG_CLI_TEST_SERVER=<skeg 0.8 binary>"]
fn a_full_bundle_restores_both_tenants_data_and_logins() {
    let root = tempfile::tempdir().unwrap();
    let (data, auth) = populated(root.path());
    let before = inventory(&data);
    let bundle = root.path().join("b.tar.zst");
    let (d, a, b, s) = (
        data.display().to_string(),
        auth.display().to_string(),
        bundle.display().to_string(),
        bin(),
    );
    ok(&[
        "backup",
        "create",
        "--data-dir",
        &d,
        "--output",
        &b,
        "--auth-store",
        &a,
        "--server",
        &s,
    ]);
    assert_eq!(inventory(&data), before, "create changed the source");
    let o = ok(&["backup", "verify", &b]);
    assert!(String::from_utf8_lossy(&o.stdout).starts_with("ok: Full bundle of skeg 0.8."));

    let new = root.path().join("restored");
    let new_auth = root.path().join("restored-auth.kdb");
    let (n, na) = (new.display().to_string(), new_auth.display().to_string());
    ok(&[
        "backup",
        "restore",
        &b,
        "--data-dir",
        &n,
        "--auth-store",
        &na,
        "--server",
        &s,
    ]);
    assert_eq!(
        std::fs::metadata(&new_auth).unwrap().permissions().mode() & 0o777,
        0o600
    );
    // Every entry comes back with its mode.
    let modes = |root: &Path| -> BTreeMap<PathBuf, u32> {
        inventory(root)
            .into_iter()
            .map(|(p, m)| (p.strip_prefix(root).unwrap().to_path_buf(), m.1))
            .collect()
    };
    assert_eq!(modes(&new), modes(&data));
    // Preallocated segments come back as holes, not gigabytes of zeros.
    assert!(
        allocated(&new) <= 2 * allocated(&data) + (1 << 20),
        "{} vs {}",
        allocated(&new),
        allocated(&data)
    );
    assert!(
        !names(root.path())
            .iter()
            .any(|n| n.contains(".restore-") || n.contains(".tmp-")),
        "{:?}",
        names(root.path())
    );
    check_restored(&new, &new_auth);
}

#[test]
#[ignore = "needs SKEG_CLI_TEST_SERVER=<skeg 0.8 binary>"]
fn create_refuses_a_store_open_for_writing_and_leaves_nothing() {
    let root = tempfile::tempdir().unwrap();
    let (data, _) = populated(root.path());
    let srv = Live::start(&data, None);
    let b = root.path().join("b.tar.zst");
    let (d, bb, s) = (data.display().to_string(), b.display().to_string(), bin());
    fails(
        &[
            "backup",
            "create",
            "--data-dir",
            &d,
            "--output",
            &bb,
            "--without-auth",
            "--server",
            &s,
        ],
        "is open for writing",
    );
    srv.stop();
    assert!(
        !names(root.path())
            .iter()
            .any(|n| n.starts_with("b.tar.zst") || n.contains(".tmp-"))
    );
    // A read-only server holds the lock shared: a copy is allowed meanwhile.
    let mut ro = Command::new(bin())
        .args(["--data-dir", &d, "--addr", "127.0.0.1:0", "--mode", "serve"])
        .stdout(Stdio::piped())
        .stderr(server_log::stderr("backup-ops-read-only"))
        .spawn()
        .unwrap();
    let mut first = String::new();
    std::io::BufReader::new(ro.stdout.take().unwrap())
        .read_line(&mut first)
        .unwrap();
    ok(&[
        "backup",
        "create",
        "--data-dir",
        &d,
        "--output",
        &bb,
        "--without-auth",
        "--server",
        &s,
    ]);
    let _ = ro.kill();
    let _ = ro.wait();
}

#[test]
#[ignore = "needs SKEG_CLI_TEST_SERVER=<skeg 0.8 binary>"]
fn create_refuses_what_it_cannot_copy_faithfully() {
    let root = tempfile::tempdir().unwrap();
    let (data, auth) = populated(root.path());
    let (d, a, s) = (
        data.display().to_string(),
        auth.display().to_string(),
        bin(),
    );
    let out = root.path().join("o.tar.zst");
    let o = out.display().to_string();

    std::fs::write(&out, b"mine").unwrap();
    fails(
        &[
            "backup",
            "create",
            "--data-dir",
            &d,
            "--output",
            &o,
            "--auth-store",
            &a,
            "--server",
            &s,
        ],
        "never overwritten",
    );
    assert_eq!(std::fs::read(&out).unwrap(), b"mine");
    std::fs::remove_file(&out).unwrap();

    fails(
        &[
            "backup",
            "create",
            "--data-dir",
            &d,
            "--output",
            &o,
            "--server",
            &s,
        ],
        "exactly one of --auth-store or --without-auth",
    );

    std::os::unix::fs::symlink("/etc/hosts", data.join("shard-0/planted")).unwrap();
    fails(
        &[
            "backup",
            "create",
            "--data-dir",
            &d,
            "--output",
            &o,
            "--without-auth",
            "--server",
            &s,
        ],
        "link or a special file",
    );
    std::fs::remove_file(data.join("shard-0/planted")).unwrap();

    // A damaged auth store is refused, not bundled.
    let good = std::fs::read(&auth).unwrap();
    let mut twice = good.clone();
    let records = twice[16..].to_vec();
    let n = u32::from_le_bytes(twice[12..16].try_into().unwrap());
    twice[12..16].copy_from_slice(&(2 * n).to_le_bytes());
    twice.extend(records);
    std::fs::write(&auth, &twice).unwrap();
    fails(
        &[
            "backup",
            "create",
            "--data-dir",
            &d,
            "--output",
            &o,
            "--auth-store",
            &a,
            "--server",
            &s,
        ],
        "recorded twice",
    );
    std::fs::write(&auth, &good).unwrap();

    std::fs::set_permissions(&auth, std::fs::Permissions::from_mode(0o644)).unwrap();
    fails(
        &[
            "backup",
            "create",
            "--data-dir",
            &d,
            "--output",
            &o,
            "--auth-store",
            &a,
            "--server",
            &s,
        ],
        "private to its owner",
    );
    std::fs::set_permissions(&auth, std::fs::Permissions::from_mode(0o600)).unwrap();

    let before = inventory(&data);
    std::fs::remove_file(data.join("shard-3/.skeg.lock")).unwrap();
    fails(
        &[
            "backup",
            "create",
            "--data-dir",
            &d,
            "--output",
            &o,
            "--without-auth",
            "--server",
            &s,
        ],
        "not one to copy",
    );
    assert!(
        !data.join("shard-3/.skeg.lock").exists(),
        "create made a lock file in the source"
    );
    assert_eq!(inventory(&data).len(), before.len() - 1);
    assert!(!out.exists());
}

#[test]
#[ignore = "needs SKEG_CLI_TEST_SERVER=<skeg 0.8 binary>"]
fn restore_refuses_before_publishing_anything() {
    let root = tempfile::tempdir().unwrap();
    let (data, auth) = populated(root.path());
    let bundle = root.path().join("b.tar.zst");
    let (d, a, b, s) = (
        data.display().to_string(),
        auth.display().to_string(),
        bundle.display().to_string(),
        bin(),
    );
    ok(&[
        "backup",
        "create",
        "--data-dir",
        &d,
        "--output",
        &b,
        "--auth-store",
        &a,
        "--server",
        &s,
    ]);
    let new = root.path().join("new");
    let na = root.path().join("new.kdb");
    let (n, nas) = (new.display().to_string(), na.display().to_string());
    let clean = |root: &Path| {
        let left = names(root);
        assert!(
            !left
                .iter()
                .any(|x| x == "new" || x == "new.kdb" || x.contains(".restore-")),
            "{left:?}"
        );
    };

    fails(
        &["backup", "restore", &b, "--data-dir", &n, "--server", &s],
        "needs --auth-store",
    );
    fails(
        &[
            "backup",
            "restore",
            &b,
            "--data-dir",
            &d,
            "--auth-store",
            &nas,
            "--server",
            &s,
        ],
        "never overwritten",
    );

    // Another binary: same version, different bytes.
    let wrapper = root.path().join("skeg-wrapper");
    std::fs::write(&wrapper, format!("#!/bin/sh\nexec '{s}' \"$@\"\n")).unwrap();
    std::fs::set_permissions(&wrapper, std::fs::Permissions::from_mode(0o755)).unwrap();
    fails(
        &[
            "backup",
            "restore",
            &b,
            "--data-dir",
            &n,
            "--auth-store",
            &nas,
            "--server",
            wrapper.to_str().unwrap(),
        ],
        "restore with the same binary",
    );
    clean(root.path());

    // One flipped byte anywhere in the compressed bundle.
    let mut bytes = std::fs::read(&bundle).unwrap();
    let at = bytes.len() / 2;
    bytes[at] ^= 0x40;
    let bad = root.path().join("bad.tar.zst");
    std::fs::write(&bad, &bytes).unwrap();
    let o = cli(&[
        "backup",
        "restore",
        bad.to_str().unwrap(),
        "--data-dir",
        &n,
        "--auth-store",
        &nas,
        "--server",
        &s,
    ]);
    assert!(!o.status.success());
    clean(root.path());

    // A data-only bundle takes no auth store.
    let data_only = root.path().join("d.tar.zst");
    ok(&[
        "backup",
        "create",
        "--data-dir",
        &d,
        "--output",
        data_only.to_str().unwrap(),
        "--without-auth",
        "--server",
        &s,
    ]);
    fails(
        &[
            "backup",
            "restore",
            data_only.to_str().unwrap(),
            "--data-dir",
            &n,
            "--auth-store",
            &nas,
            "--server",
            &s,
        ],
        "no auth store to restore",
    );
    ok(&[
        "backup",
        "restore",
        data_only.to_str().unwrap(),
        "--data-dir",
        &n,
        "--server",
        &s,
    ]);
    assert!(new.join("LAYOUT").is_file());
}

/// A bundle that verifies but holds no store the server can open: restore
/// must stop at its read-only probe and publish nothing.
#[test]
#[ignore = "needs SKEG_CLI_TEST_SERVER=<skeg 0.8 binary>"]
fn a_staged_store_the_server_refuses_is_never_published() {
    use sha2::{Digest, Sha256};
    use skeg_cli::backup::{
        DirEntry, FileEntry, Limits, Manifest, Platform, SCHEMA, Scope, ServerIdentity,
        write_bundle,
    };
    let hex = |b: &[u8]| {
        Sha256::digest(b)
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect::<String>()
    };
    let root = tempfile::tempdir().unwrap();
    let registry: &[u8] = &[1, 0, 0, 0, 4, 0, b'd', b'o', b'c', b's', 8, 0, 0, 0];
    let file = |path: &str, bytes: &[u8]| FileEntry {
        path: path.to_owned(),
        size: bytes.len() as u64,
        mode: 0o644,
        sha256: hex(bytes),
    };
    let version = String::from_utf8(
        Command::new(bin())
            .arg("--version")
            .output()
            .unwrap()
            .stdout,
    )
    .unwrap();
    let manifest = Manifest {
        schema: SCHEMA.to_owned(),
        created_unix_secs: 1,
        platform: Platform {
            os: "macos".to_owned(),
            arch: "aarch64".to_owned(),
        },
        server: ServerIdentity {
            version: version.trim().strip_prefix("skeg ").unwrap().to_owned(),
            sha256: hex(&std::fs::read(bin()).unwrap()),
        },
        source_sha: None,
        shards: 1,
        scope: Scope::DataOnly,
        dirs: vec![
            DirEntry {
                path: "data".to_owned(),
                mode: 0o755,
            },
            DirEntry {
                path: "data/shard-0".to_owned(),
                mode: 0o755,
            },
        ],
        files: vec![
            file("data/shard-0/.skeg.lock", b""),
            file("data/shard-0/vindexes.registry", registry),
        ],
    };
    let bundle = root.path().join("b.tar.zst");
    let out = std::fs::File::create(&bundle).unwrap();
    write_bundle(out, &manifest, &Limits::default(), |f| {
        Ok(std::io::Cursor::new(if f.path.ends_with("registry") {
            registry.to_vec()
        } else {
            Vec::new()
        }))
    })
    .unwrap();
    ok(&["backup", "verify", bundle.to_str().unwrap()]);
    let new = root.path().join("new");
    let o = cli(&[
        "backup",
        "restore",
        bundle.to_str().unwrap(),
        "--data-dir",
        new.to_str().unwrap(),
        "--server",
        &bin(),
    ]);
    assert!(!o.status.success());
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("server stderr"),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(names(root.path()), vec!["b.tar.zst".to_owned()]);
}

//! The UX05 routes as a named server binary answers them, on temporary
//! stores: what a command that drives a route may assume. One JSON line per
//! case in `tests/fixtures/ux05/<binary sha256 prefix>.jsonl`, recorded with
//! `SKEG_CLI_FIXTURE_WRITE=1`, compared otherwise. The binary is named by
//! `SKEG_CLI_TEST_SERVER`; a reading of the current source is a separate
//! document (skeg-internal's UX05 inventory), never mixed with these.
//!
//! Replies are kept as their shape: values that change from run to run
//! (times, sizes, incarnations, a tenant's hex) are replaced by a marker.

use std::io::BufRead;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use skeg_cli::resp::Conn;
use skeg_resp3::Frame;

#[path = "support/child.rs"]
mod child;

const CHEAP: [&str; 6] = ["--argon2-memory-kib", "8", "--argon2-iterations", "1", "--argon2-parallelism", "1"];
/// The fields that change from run to run, by the route that answers them:
/// their value is hidden, their type is not.
const VARYING: [(&str, &[&str]); 1] = [(
    "SKEG.VINDEX.INFO",
    &["created_at", "incarnation", "base_written_at", "bytes_disk", "bytes_ram", "bytes_mapped", "query_cache_bytes", "query_cache_budget"],
)];

/// The fixture's tenants: their ids, and the names they are shown by. An id
/// that is not one of them is kept as it is.
const TENANTS: [&str; 2] = ["acme", "ops"];

fn server_bin() -> PathBuf {
    PathBuf::from(std::env::var_os("SKEG_CLI_TEST_SERVER").expect("needs SKEG_CLI_TEST_SERVER=<skeg 0.8 binary>"))
}

fn sha_prefix(p: &Path) -> String {
    use sha2::Digest;
    let digest = sha2::Sha256::digest(std::fs::read(p).unwrap());
    digest.iter().take(6).map(|b| format!("{b:02x}")).collect()
}

/// `s` with each fixture tenant's id shown by its name.
fn tenants(s: &str) -> String {
    TENANTS.iter().fold(s.to_owned(), |s, t| s.replace(&skeg_tenant::TenantId::from_name(t).to_string(), &format!("<tenant:{t}>")))
}

fn kind(f: &Frame) -> &'static str {
    match f {
        Frame::Simple(_) => "simple",
        Frame::Error(_) => "error",
        Frame::Integer(_) => "integer",
        Frame::Bulk(_) => "bulk",
        Frame::Null => "null",
        Frame::Boolean(_) => "boolean",
        Frame::Double(_) => "double",
        Frame::Array(_) => "array",
        Frame::Map(_) => "map",
        Frame::Set(_) => "set",
        Frame::Push(_) => "push",
        _ => "other",
    }
}

/// `f` as `route` answered it, kept as a shape: the fixture tenants' ids by
/// name, the route's varying fields by their type, everything else as it is.
fn shape_in(route: &str, f: &Frame) -> serde_json::Value {
    use serde_json::json;
    let varying: &[&str] = VARYING.iter().find(|(r, _)| *r == route).map_or(&[], |(_, v)| v);
    let all = |a: &[Frame]| a.iter().map(|x| shape_in(route, x)).collect::<Vec<_>>();
    match f {
        Frame::Simple(s) => json!({"simple": tenants(s)}),
        Frame::Error(e) => json!({"error": tenants(e)}),
        Frame::Integer(i) => json!({"integer": i}),
        Frame::Bulk(b) => json!({"bulk": tenants(&String::from_utf8_lossy(b))}),
        Frame::Null => json!("null"),
        Frame::Boolean(b) => json!({"boolean": b}),
        Frame::Double(d) => json!({"double": d}),
        Frame::Array(a) => json!({"array": all(a)}),
        Frame::Set(a) => json!({"set": all(a)}),
        Frame::Push(a) => json!({"push": all(a)}),
        Frame::Map(m) => json!({"map": m.iter().map(|(k, v)| {
            let key = skeg_cli::resp::text(k);
            let value = if varying.contains(&key.as_str()) { json!({"varies": kind(v)}) } else { shape_in(route, v) };
            json!([key, value])
        }).collect::<Vec<_>>()}),
        _ => json!("other"),
    }
}

fn password(dir: &Path, name: &str) -> PathBuf {
    let p = dir.join(format!("{name}-pw"));
    std::fs::write(&p, format!("{name}-pw")).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    p
}

/// A server on `data`, guarded from its spawn, with `extra` flags; its address.
fn start(data: &Path, extra: &[&str]) -> (child::Guard, String) {
    let mut c = Command::new(server_bin());
    c.args(["--data-dir", data.to_str().unwrap(), "--addr", "127.0.0.1:0"]).args(extra).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
    let mut guard = child::Guard::spawn(c);
    let out = guard.child().stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in std::io::BufReader::new(out).lines().map_while(Result::ok) {
            if let Some((_, rest)) = line.split_once(" listening on ") {
                let _ = tx.send(rest.split_whitespace().next().unwrap_or_default().to_owned());
            }
        }
    });
    let addr = rx.recv_timeout(Duration::from_secs(120)).expect("no address");
    (guard, addr)
}

/// SIGTERM, then the exit within 60 s; the guard ends the group either way.
#[allow(unsafe_code)]
fn stop(mut g: child::Guard) {
    let pid = g.child().id();
    // SAFETY: kill takes no pointers; the child is not reaped yet.
    unsafe { libc::kill(libc::pid_t::try_from(pid).unwrap(), libc::SIGTERM) };
    let deadline = std::time::Instant::now() + Duration::from_secs(60);
    while g.child().try_wait().unwrap().is_none() && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn conn(addr: &str, login: Option<(&str, &Path)>) -> Conn {
    let mut c = Conn::open(addr, Duration::from_secs(60)).unwrap();
    let hello = match login {
        Some((u, p)) => c.call(&["HELLO".as_bytes(), b"3", b"AUTH", u.as_bytes(), &std::fs::read(p).unwrap()]).unwrap(),
        None => c.call(&["HELLO", "3"]).unwrap(),
    };
    assert!(matches!(hello, Frame::Map(_) | Frame::Error(_)), "{hello:?}");
    c
}

struct Book(Vec<serde_json::Value>);

impl Book {
    /// A case whose arguments are bytes (vectors); `shown` is what is recorded.
    fn case_raw(&mut self, name: &str, who: &str, c: &mut Conn, args: &[Vec<u8>], shown: &[&str]) {
        let f = c.call(args).unwrap();
        self.0.push(serde_json::json!({"case": name, "as": who, "command": shown, "reply": shape_in(&String::from_utf8_lossy(&args[0]), &f)}));
    }

    fn case(&mut self, name: &str, who: &str, c: &mut Conn, args: &[&str]) {
        let f = c.call(args).unwrap();
        self.0.push(serde_json::json!({"case": name, "as": who, "command": args, "reply": shape_in(args[0], &f)}));
    }
}

#[test]
#[ignore = "needs SKEG_CLI_TEST_SERVER=<skeg 0.8 binary>"]
fn ux05_routes_as_the_named_binary_answers_them() {
    let dir = tempfile::tempdir().unwrap();
    let (data, store) = (dir.path().join("data"), dir.path().join("auth.kdb"));
    let (root, alice) = (password(dir.path(), "root"), password(dir.path(), "alice"));
    let cli = |args: &[&str]| {
        let o = Command::new(env!("CARGO_BIN_EXE_skeg-cli")).args(args).args(CHEAP).output().unwrap();
        assert!(o.status.success(), "{args:?}: {}", String::from_utf8_lossy(&o.stderr));
    };
    let s = store.to_str().unwrap();
    cli(&["auth", "init", "--store", s, "--admin-user", "root", "--admin-tenant", "ops", "--password-file", root.to_str().unwrap()]);
    cli(&["auth", "user", "create", "--store", s, "--user", "alice", "--tenant", "acme", "--password-file", alice.to_str().unwrap()]);
    let strict = ["--tenant-auth", s, "--tenant-strict", "--admin-tenant", "ops"];
    let mut book = Book(Vec::new());
    // Not hex digits, so a name is never taken for a tenant id.
    let (n206, n207) = ("n".repeat(206), "n".repeat(207));

    // A: a strict server, a tenant and the admin, nothing destroyed yet.
    let (g, addr) = start(&data, &strict);
    let mut anon = Conn::open(&addr, Duration::from_secs(60)).unwrap();
    book.case("capabilities before login", "anonymous", &mut anon, &["SKEG.CAPABILITIES"]);
    let mut a = conn(&addr, Some(("alice", &alice)));
    for (name, args) in [
        ("create", vec!["SKEG.VINDEX.CREATE", "idx", "8", "KIND", "tq2", "BACKEND", "disk", "PERSISTENCE", "durable"]),
        ("create again, same", vec!["SKEG.VINDEX.CREATE", "idx", "8", "KIND", "tq2", "BACKEND", "disk", "PERSISTENCE", "durable", "IFNOTEXISTS"]),
        ("create again, other dim", vec!["SKEG.VINDEX.CREATE", "idx", "16", "KIND", "tq2", "BACKEND", "disk", "PERSISTENCE", "durable", "IFNOTEXISTS"]),
        ("create exists", vec!["SKEG.VINDEX.CREATE", "idx", "8", "KIND", "tq2", "BACKEND", "disk", "PERSISTENCE", "durable"]),
        ("create a tenant's 206-byte name", vec!["SKEG.VINDEX.CREATE", &n206, "8", "BACKEND", "disk", "PERSISTENCE", "durable"]),
        ("create a tenant's 207-byte name", vec!["SKEG.VINDEX.CREATE", &n207, "8", "BACKEND", "disk", "PERSISTENCE", "durable"]),
        ("create flat ephemeral", vec!["SKEG.VINDEX.CREATE", "fl", "8", "KIND", "f32", "BACKEND", "flat", "PERSISTENCE", "ephemeral"]),
        ("create flat durable", vec!["SKEG.VINDEX.CREATE", "fl2", "8", "KIND", "f32", "BACKEND", "flat", "PERSISTENCE", "durable"]),
        ("create disk ephemeral", vec!["SKEG.VINDEX.CREATE", "de", "8", "BACKEND", "disk", "PERSISTENCE", "ephemeral"]),
        ("list", vec!["SKEG.VINDEX.LIST"]),
        ("info", vec!["SKEG.VINDEX.INFO", "idx"]),
        ("info absent", vec!["SKEG.VINDEX.INFO", "ghost"]),
        ("shards", vec!["SKEG.VINDEX.SHARDS", "idx"]),
        ("check", vec!["SKEG.CHECK", "idx"]),
        ("health", vec!["SKEG.HEALTH", "idx"]),
        ("consolidate", vec!["SKEG.VINDEX.CONSOLIDATE", "idx"]),
        ("reshard", vec!["SKEG.VINDEX.RESHARD", "idx"]),
        ("overlap", vec!["SKEG.VINDEX.OVERLAP", "idx"]),
        ("whoami", vec!["SKEG.WHOAMI"]),
        ("quota get, not admin", vec!["SKEG.QUOTA.GET", "acme"]),
        ("tenant erase, not admin", vec!["SKEG.TENANT.ERASE", "acme"]),
        ("reclaim, not admin", vec!["SKEG.RECLAIM"]),
        ("stats, not admin", vec!["SKEG.STATS"]),
        ("drop", vec!["SKEG.VINDEX.DROP", "fl"]),
        ("drop absent", vec!["SKEG.VINDEX.DROP", "ghost"]),
    ] {
        book.case(name, "tenant", &mut a, &args);
    }
    // The placement jobs' success: an index with enough live vectors (at
    // least one per shard) to train a router.
    book.case("create for placement", "tenant", &mut a, &["SKEG.VINDEX.CREATE", "pos", "8", "KIND", "tq2", "BACKEND", "disk", "PERSISTENCE", "durable"]);
    let mut vmset: Vec<Vec<u8>> = vec![b"SKEG.VMSET".to_vec(), b"pos".to_vec()];
    for id in 0u32..64 {
        let v: Vec<u8> = (0..8u32).flat_map(|j| (((id * 7 + j * 3) % 11) as f32 + if j == id % 8 { 10.0 } else { 0.0 }).to_le_bytes()).collect();
        vmset.extend([id.to_string().into_bytes(), v, Vec::new()]);
    }
    book.case_raw("insert 64 vectors", "tenant", &mut a, &vmset, &["SKEG.VMSET", "pos", "(64 rows of dim 8)"]);
    book.case("reshard", "tenant", &mut a, &["SKEG.VINDEX.RESHARD", "pos"]);
    book.case("overlap", "tenant", &mut a, &["SKEG.VINDEX.OVERLAP", "pos"]);
    book.case("shards after placement", "tenant", &mut a, &["SKEG.VINDEX.SHARDS", "pos"]);
    let mut r = conn(&addr, Some(("root", &root)));
    for (name, args) in [
        ("quota set", vec!["SKEG.QUOTA.SET", "acme", "100", "*"]),
        ("quota get", vec!["SKEG.QUOTA.GET", "acme"]),
        ("quota get, unknown tenant", vec!["SKEG.QUOTA.GET", "nobody"]),
        ("qos get", vec!["SKEG.QOS.GET", "acme"]),
        ("qos set", vec!["SKEG.QOS.SET", "acme", "1", "1", "1"]),
        ("skeg auth", vec!["SKEG.AUTH"]),
        ("tenant delete, own", vec!["SKEG.TENANT.DELETE", "ops"]),
    ] {
        book.case(name, "admin", &mut r, &args);
    }
    drop((a, r, anon));
    stop(g);

    // C: the same store served read-only.
    let (g, addr) = start(&data, &[&strict[..], &["--mode", "serve"]].concat());
    let mut a = conn(&addr, Some(("alice", &alice)));
    book.case("serve: create", "tenant", &mut a, &["SKEG.VINDEX.CREATE", "x", "8", "BACKEND", "disk", "PERSISTENCE", "durable"]);
    book.case("serve: list", "tenant", &mut a, &["SKEG.VINDEX.LIST"]);
    book.case("serve: drop", "tenant", &mut a, &["SKEG.VINDEX.DROP", "idx"]);
    let mut r = conn(&addr, Some(("root", &root)));
    book.case("serve: quota set", "admin", &mut r, &["SKEG.QUOTA.SET", "acme", "1", "1"]);
    book.case("serve: quota get", "admin", &mut r, &["SKEG.QUOTA.GET", "acme"]);
    book.case("serve: tenant delete", "admin", &mut r, &["SKEG.TENANT.DELETE", "acme"]);
    drop((a, r));
    stop(g);

    // A again: what the admin destroys.
    let (g, addr) = start(&data, &strict);
    let mut r = conn(&addr, Some(("root", &root)));
    book.case("reclaim", "admin", &mut r, &["SKEG.RECLAIM"]);
    book.case("tenant erase", "admin", &mut r, &["SKEG.TENANT.ERASE", "acme"]);
    book.case("tenant delete", "admin", &mut r, &["SKEG.TENANT.DELETE", "acme"]);
    book.case("tenant delete again", "admin", &mut r, &["SKEG.TENANT.DELETE", "acme"]);
    drop(r);
    stop(g);

    // B: no backend, the anonymous tenant's names.
    let (g, addr) = start(&dir.path().join("data-b"), &[]);
    let mut n = conn(&addr, None);
    let (n240, n241) = ("m".repeat(240), "m".repeat(241));
    book.case("anonymous 240-byte name", "anonymous", &mut n, &["SKEG.VINDEX.CREATE", &n240, "8", "BACKEND", "disk", "PERSISTENCE", "durable"]);
    book.case("anonymous 241-byte name", "anonymous", &mut n, &["SKEG.VINDEX.CREATE", &n241, "8", "BACKEND", "disk", "PERSISTENCE", "durable"]);
    book.case("reclaim, no admin channel", "anonymous", &mut n, &["SKEG.RECLAIM"]);
    book.case("tenant erase, no backend", "anonymous", &mut n, &["SKEG.TENANT.ERASE", "acme"]);
    drop(n);
    stop(g);

    let file = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("tests/fixtures/ux05/{}.jsonl", sha_prefix(&server_bin())));
    let lines: Vec<String> = book.0.iter().map(|v| v.to_string()).collect();
    if std::env::var_os("SKEG_CLI_FIXTURE_WRITE").is_some() {
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, lines.join("\n") + "\n").unwrap();
        return;
    }
    let want = std::fs::read_to_string(&file).unwrap_or_else(|e| panic!("{}: {e}", file.display()));
    for (got, want) in lines.iter().zip(want.lines()) {
        assert_eq!(got, want);
    }
    assert_eq!(lines.len(), want.lines().count());
}

// ---- the normalizer itself, no server needed ----

fn bulk(s: &str) -> Frame {
    Frame::Bulk(s.as_bytes().to_vec().into())
}

fn map(k: &str, v: Frame) -> Frame {
    Frame::Map(vec![(Frame::Simple(k.into()), v)])
}

/// What the normalizer may hide and what it must not: a dynamic field's
/// type, the server's version, a tenant that is not the fixture's, an index
/// name of 32 hex digits; and a Unicode string is not a panic.
#[test]
fn the_normalizer_keeps_what_matters() {
    let acme = skeg_tenant::TenantId::from_name("acme").to_string();
    let other = skeg_tenant::TenantId::from_name("zeta").to_string();
    let differ = |route: &str, a: &Frame, b: &Frame, why: &str| assert_ne!(shape_in(route, a), shape_in(route, b), "{why}");
    differ("SKEG.VINDEX.INFO", &map("created_at", Frame::Integer(1)), &map("created_at", Frame::Null), "a dynamic field's type changed");
    differ("SKEG.CAPABILITIES", &map("version", bulk("0.8.0")), &map("version", bulk("0.8.1")), "the server's version changed");
    differ("SKEG.WHOAMI", &bulk(&format!("tenant={acme} mode=tenant-aware")), &bulk(&format!("tenant={other} mode=tenant-aware")), "another tenant");
    let hex_name = "0123456789abcdef0123456789abcdef";
    assert!(shape_in("SKEG.VINDEX.LIST", &bulk(&format!("name={hex_name} dim=8"))).to_string().contains(hex_name), "a 32-hex index name was hidden");
    let _ = shape_in("SKEG.VINDEX.LIST", &bulk("name=é😀 dim=8 ünïcode"));
    // What it hides: a dynamic field's value, the fixture tenant's id.
    assert_eq!(shape_in("SKEG.VINDEX.INFO", &map("created_at", Frame::Integer(1))), shape_in("SKEG.VINDEX.INFO", &map("created_at", Frame::Integer(2))));
    assert!(shape_in("SKEG.WHOAMI", &bulk(&format!("tenant={acme} mode=x"))).to_string().contains("<tenant:acme>"));
}

/// The index commands from the binary against the named server: create with
/// its parameters read back, describe, list, drop, and a second drop absent.
#[test]
#[ignore = "needs SKEG_CLI_TEST_SERVER=<skeg 0.8 binary>"]
fn index_commands_against_the_named_binary() {
    let dir = tempfile::tempdir().unwrap();
    let (data, store) = (dir.path().join("data"), dir.path().join("auth.kdb"));
    let (root, alice) = (password(dir.path(), "root"), password(dir.path(), "alice"));
    let s = store.to_str().unwrap();
    for args in [
        vec!["auth", "init", "--store", s, "--admin-user", "root", "--admin-tenant", "ops", "--password-file", root.to_str().unwrap()],
        vec!["auth", "user", "create", "--store", s, "--user", "alice", "--tenant", "acme", "--password-file", alice.to_str().unwrap()],
    ] {
        let o = Command::new(env!("CARGO_BIN_EXE_skeg-cli")).args(&args).args(CHEAP).output().unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    }
    let (g, addr) = start(&data, &["--tenant-auth", s, "--tenant-strict", "--admin-tenant", "ops"]);
    let run = |args: &[&str]| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_skeg-cli"));
        c.arg("index").args(args).args(["--addr", &addr, "--user", "alice", "--password-file", alice.to_str().unwrap(), "--client-config", "/nonexistent/skeg-ux05/client.json", "--json"]);
        c.stdin(Stdio::null()).output().unwrap()
    };
    let o = run(&["create", "idx", "--dim", "8", "--kind", "tq2", "--backend", "disk"]);
    assert_eq!(o.status.code(), Some(0), "create: {}", String::from_utf8_lossy(&o.stderr));
    let j: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!((j["data"]["verified"].as_bool(), j["data"]["effective"]["dim"].as_u64(), j["data"]["effective"]["kind"].as_str()), (Some(true), Some(8), Some("tq2")), "{j}");
    let o = run(&["describe", "idx"]);
    assert_eq!(o.status.code(), Some(0), "describe: {}", String::from_utf8_lossy(&o.stderr));
    let o = run(&["list"]);
    assert_eq!(o.status.code(), Some(0), "list: {}", String::from_utf8_lossy(&o.stderr));
    let j: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(j["data"]["indexes"][0]["name"], "idx", "{j}");
    assert_eq!(run(&["drop", "idx", "--yes"]).status.code(), Some(0));
    assert_eq!(run(&["drop", "idx", "--yes"]).status.code(), Some(1), "a second drop was not an absent index");
    stop(g);
}

/// quota from the binary against the named server: the admin sets and reads
/// back; 0 stays 0; the tenant itself is refused.
#[test]
#[ignore = "needs SKEG_CLI_TEST_SERVER=<skeg 0.8 binary>"]
fn quota_commands_against_the_named_binary() {
    let dir = tempfile::tempdir().unwrap();
    let (data, store) = (dir.path().join("data"), dir.path().join("auth.kdb"));
    let (root, alice) = (password(dir.path(), "root"), password(dir.path(), "alice"));
    let s = store.to_str().unwrap();
    for args in [
        vec!["auth", "init", "--store", s, "--admin-user", "root", "--admin-tenant", "ops", "--password-file", root.to_str().unwrap()],
        vec!["auth", "user", "create", "--store", s, "--user", "alice", "--tenant", "acme", "--password-file", alice.to_str().unwrap()],
    ] {
        let o = Command::new(env!("CARGO_BIN_EXE_skeg-cli")).args(&args).args(CHEAP).output().unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    }
    let (g, addr) = start(&data, &["--tenant-auth", s, "--tenant-strict", "--admin-tenant", "ops"]);
    let run = |user: &str, pw: &Path, args: &[&str]| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_skeg-cli"));
        c.arg("quota").args(args).args(["--addr", &addr, "--user", user, "--password-file", pw.to_str().unwrap(), "--client-config", "/nonexistent/skeg-ux05/client.json", "--json"]);
        c.stdin(Stdio::null()).output().unwrap()
    };
    let o = run("root", &root, &["set", "acme", "--max-vectors", "0", "--max-disk-bytes", "unlimited"]);
    assert_eq!(o.status.code(), Some(0), "set: {}", String::from_utf8_lossy(&o.stderr));
    let j: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!((j["data"]["observed"]["max_vectors"].as_str(), j["data"]["observed"]["max_disk_bytes"].as_str()), (Some("0"), Some("unlimited")), "{j}");
    let o = run("root", &root, &["show", "acme"]);
    assert_eq!(o.status.code(), Some(0), "show: {}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(run("alice", &alice, &["show", "acme"]).status.code(), Some(5), "the tenant read its own quota as admin");
    assert_eq!(run("root", &root, &["show", "nobody"]).status.code(), Some(1));
    stop(g);
}

/// tenant from the binary against the named server: erase keeps the login,
/// delete removes it, a second delete finds nothing left to remove.
#[test]
#[ignore = "needs SKEG_CLI_TEST_SERVER=<skeg 0.8 binary>"]
fn tenant_commands_against_the_named_binary() {
    let dir = tempfile::tempdir().unwrap();
    let (data, store) = (dir.path().join("data"), dir.path().join("auth.kdb"));
    let (root, alice) = (password(dir.path(), "root"), password(dir.path(), "alice"));
    let s = store.to_str().unwrap();
    for args in [
        vec!["auth", "init", "--store", s, "--admin-user", "root", "--admin-tenant", "ops", "--password-file", root.to_str().unwrap()],
        vec!["auth", "user", "create", "--store", s, "--user", "alice", "--tenant", "acme", "--password-file", alice.to_str().unwrap()],
    ] {
        let o = Command::new(env!("CARGO_BIN_EXE_skeg-cli")).args(&args).args(CHEAP).output().unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    }
    let (g, addr) = start(&data, &["--tenant-auth", s, "--tenant-strict", "--admin-tenant", "ops"]);
    let mut a = conn(&addr, Some(("alice", &alice)));
    assert!(matches!(a.call(&["SKEG.VINDEX.CREATE", "idx", "8", "BACKEND", "disk", "PERSISTENCE", "durable"]).unwrap(), Frame::Simple(_)));
    drop(a);
    let run = |args: &[&str]| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_skeg-cli"));
        c.arg("tenant").args(args).args(["--yes", "--addr", &addr, "--user", "root", "--password-file", root.to_str().unwrap(), "--client-config", "/nonexistent/skeg-ux05/client.json", "--json"]);
        c.stdin(Stdio::null()).output().unwrap()
    };
    let o = run(&["erase", "acme"]);
    assert_eq!(o.status.code(), Some(0), "erase: {}", String::from_utf8_lossy(&o.stderr));
    let j: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert!(j["data"]["vindex_shard_drops"].as_u64().is_some_and(|n| n >= 1), "{j}");
    let o = run(&["delete", "acme"]);
    assert_eq!(o.status.code(), Some(0), "delete: {}", String::from_utf8_lossy(&o.stderr));
    let j: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(j["data"]["logins_removed"].as_u64(), Some(1), "{j}");
    let o = run(&["delete", "acme"]);
    assert_eq!(o.status.code(), Some(0), "a second delete: {}", String::from_utf8_lossy(&o.stderr));
    let j: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(j["data"]["logins_removed"].as_u64(), Some(0), "{j}");
    stop(g);
}

/// maintenance from the binary against the named server: status and check
/// of a fresh index, its jobs, and reclaim as the admin.
#[test]
#[ignore = "needs SKEG_CLI_TEST_SERVER=<skeg 0.8 binary>"]
fn maintenance_commands_against_the_named_binary() {
    let dir = tempfile::tempdir().unwrap();
    let (data, store) = (dir.path().join("data"), dir.path().join("auth.kdb"));
    let (root, alice) = (password(dir.path(), "root"), password(dir.path(), "alice"));
    let s = store.to_str().unwrap();
    for args in [
        vec!["auth", "init", "--store", s, "--admin-user", "root", "--admin-tenant", "ops", "--password-file", root.to_str().unwrap()],
        vec!["auth", "user", "create", "--store", s, "--user", "alice", "--tenant", "acme", "--password-file", alice.to_str().unwrap()],
    ] {
        let o = Command::new(env!("CARGO_BIN_EXE_skeg-cli")).args(&args).args(CHEAP).output().unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    }
    let (g, addr) = start(&data, &["--tenant-auth", s, "--tenant-strict", "--admin-tenant", "ops"]);
    let mut a = conn(&addr, Some(("alice", &alice)));
    assert!(matches!(a.call(&["SKEG.VINDEX.CREATE", "pos", "8", "KIND", "tq2", "BACKEND", "disk", "PERSISTENCE", "durable"]).unwrap(), Frame::Simple(_)));
    let mut vmset: Vec<Vec<u8>> = vec![b"SKEG.VMSET".to_vec(), b"pos".to_vec()];
    for id in 0u32..64 {
        let v: Vec<u8> = (0..8u32).flat_map(|j| (((id * 7 + j * 3) % 11) as f32 + if j == id % 8 { 10.0 } else { 0.0 }).to_le_bytes()).collect();
        vmset.extend([id.to_string().into_bytes(), v, Vec::new()]);
    }
    a.call(&vmset).unwrap();
    drop(a);
    let run = |user: &str, pw: &Path, args: &[&str]| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_skeg-cli"));
        c.arg("maintenance").args(args).args(["--addr", &addr, "--user", user, "--password-file", pw.to_str().unwrap(), "--client-config", "/nonexistent/skeg-ux05/client.json", "--json"]);
        c.stdin(Stdio::null()).output().unwrap()
    };
    let o = run("alice", &alice, &["status", "pos", "--check"]);
    assert!(matches!(o.status.code(), Some(0 | 3)), "status: {}", String::from_utf8_lossy(&o.stderr));
    let j: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert!(j["data"]["state"].as_str().is_some() && j["data"]["problems"].is_array(), "{j}");
    assert_eq!(run("alice", &alice, &["run", "consolidate", "pos"]).status.code(), Some(0));
    let o = run("alice", &alice, &["run", "reshard", "pos"]);
    assert_eq!(o.status.code(), Some(0), "reshard: {}", String::from_utf8_lossy(&o.stderr));
    assert!(serde_json::from_slice::<serde_json::Value>(&o.stdout).unwrap()["data"]["rows_moved"].as_u64().is_some());
    assert_eq!(run("alice", &alice, &["run", "overlap", "pos"]).status.code(), Some(0));
    assert_eq!(run("alice", &alice, &["run", "reclaim", "--yes"]).status.code(), Some(5), "the tenant reclaimed the store");
    let o = run("root", &root, &["run", "reclaim", "--yes"]);
    assert_eq!(o.status.code(), Some(0), "reclaim: {}", String::from_utf8_lossy(&o.stderr));
    stop(g);
}

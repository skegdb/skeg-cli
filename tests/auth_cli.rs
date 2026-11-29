//! `skeg-cli auth`, through the binary. The lifecycle tests at the end run a
//! real skeg 0.8 against the store (`SKEG_CLI_TEST_SERVER`, ignored by
//! default, like `server_e2e.rs`).

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use skeg_cli::resp::{self, Conn};
use skeg_tenant::TenantId;

#[path = "support/server_log.rs"]
mod server_log;

/// The cheapest cost Argon2 accepts: these tests hash many times.
const CHEAP: [&str; 6] = [
    "--argon2-memory-kib",
    "8",
    "--argon2-iterations",
    "1",
    "--argon2-parallelism",
    "1",
];
const SENTINEL: &str = "pw-SENTINEL-5f2c";

fn cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_skeg-cli"))
        .args(args)
        .env_remove("SKEG_PASSWORD")
        .output()
        .unwrap()
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

struct Fixture {
    dir: tempfile::TempDir,
}

impl Fixture {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
        }
    }

    fn store(&self) -> PathBuf {
        self.dir.path().join("auth.kdb")
    }

    fn s(&self) -> String {
        self.store().display().to_string()
    }

    /// A private password file holding `pw`.
    fn pw(&self, pw: &str) -> String {
        let p = self.dir.path().join(format!("pw-{pw}"));
        std::fs::write(&p, pw).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        p.display().to_string()
    }

    fn run(&self, args: &[&str]) -> Output {
        let o = cli(args);
        for text in [out(&o), err(&o)] {
            assert!(
                !text.contains(SENTINEL) && !text.contains("$argon2"),
                "a secret was printed: {text}"
            );
        }
        o
    }

    fn ok(&self, args: &[&str]) -> Output {
        let o = self.run(args);
        assert!(o.status.success(), "{args:?}: {}", err(&o));
        o
    }

    fn init(&self, user: &str, tenant: &str, pw: &str) {
        let f = self.pw(pw);
        let s = self.s();
        let mut a = vec![
            "auth",
            "init",
            "--store",
            &s,
            "--admin-user",
            user,
            "--admin-tenant",
            tenant,
            "--password-file",
            &f,
        ];
        a.extend(CHEAP);
        self.ok(&a);
    }

    fn create(&self, user: &str, tenant: &str, pw: &str) -> Output {
        let f = self.pw(pw);
        let s = self.s();
        let mut a = vec![
            "auth",
            "user",
            "create",
            "--store",
            &s,
            "--user",
            user,
            "--tenant",
            tenant,
            "--password-file",
            &f,
        ];
        a.extend(CHEAP);
        self.run(&a)
    }

    fn passwd(&self, user: &str, pw: &str) -> Output {
        let f = self.pw(pw);
        let s = self.s();
        let mut a = vec![
            "auth",
            "user",
            "passwd",
            "--store",
            &s,
            "--user",
            user,
            "--password-file",
            &f,
        ];
        a.extend(CHEAP);
        self.run(&a)
    }

    fn bytes(&self) -> Vec<u8> {
        std::fs::read(self.store()).unwrap()
    }

    fn names(&self) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(self.dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        v.retain(|n| !n.starts_with("pw-"));
        v.sort();
        v
    }
}

fn hex(name: &str) -> String {
    TenantId::from_name(name).to_string()
}

#[test]
fn init_create_list_verify() {
    let f = Fixture::new();
    f.init("root", "ops", &format!("{SENTINEL}-root"));
    let mode = std::fs::metadata(f.store()).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    assert!(
        f.create("alice", "acme", &format!("{SENTINEL}-a"))
            .status
            .success()
    );
    assert!(
        f.create("bob", "acme", &format!("{SENTINEL}-b"))
            .status
            .success()
    );

    let o = f.ok(&["auth", "verify", "--store", &f.s()]);
    assert_eq!(out(&o), "ok: 3 users in 2 tenants\n");
    let o = f.ok(&["auth", "user", "list", "--store", &f.s()]);
    assert_eq!(
        out(&o),
        format!(
            "alice tenant={}\nbob tenant={}\nroot tenant={}\n",
            hex("acme"),
            hex("acme"),
            hex("ops")
        )
    );
    let o = f.ok(&[
        "auth",
        "user",
        "list",
        "--store",
        &f.s(),
        "--tenant",
        "ops",
        "--json",
    ]);
    assert_eq!(
        out(&o),
        format!("[{{\"user\":\"root\",\"tenant\":\"{}\"}}]\n", hex("ops"))
    );
}

#[test]
fn nothing_is_overwritten_or_invented() {
    let f = Fixture::new();
    f.init("root", "ops", "p0");
    let before = f.bytes();
    let s = f.s();
    let pw = f.pw("p1");
    let mut again = vec![
        "auth",
        "init",
        "--store",
        &s,
        "--admin-user",
        "x",
        "--admin-tenant",
        "y",
        "--password-file",
        &pw,
    ];
    again.extend(CHEAP);
    let o = f.run(&again);
    assert!(err(&o).contains("init never overwrites"), "{}", err(&o));
    let o = f.create("root", "other", "p2");
    assert!(
        err(&o).contains("exists: use 'auth user passwd'"),
        "{}",
        err(&o)
    );
    let o = f.passwd("ghost", "p3");
    assert!(err(&o).contains("no user \"ghost\""), "{}", err(&o));
    let o = f.run(&["auth", "user", "delete", "--store", &s, "--user", "ghost"]);
    assert!(err(&o).contains("no user \"ghost\""), "{}", err(&o));
    assert_eq!(f.bytes(), before);
}

#[test]
fn passwd_keeps_the_tenant_and_delete_removes() {
    let f = Fixture::new();
    f.init("root", "ops", "p0");
    assert!(f.create("alice", "acme", "p1").status.success());
    let before = f.bytes();
    assert!(f.passwd("alice", "p2").status.success());
    assert_ne!(f.bytes(), before);
    let o = f.ok(&[
        "auth",
        "user",
        "list",
        "--store",
        &f.s(),
        "--tenant",
        "acme",
    ]);
    assert_eq!(out(&o), format!("alice tenant={}\n", hex("acme")));
    f.ok(&[
        "auth",
        "user",
        "delete",
        "--store",
        &f.s(),
        "--user",
        "alice",
    ]);
    let o = f.ok(&["auth", "verify", "--store", &f.s()]);
    assert_eq!(out(&o), "ok: 1 users in 1 tenants\n");
}

#[test]
fn reads_and_failed_writes_create_nothing() {
    let f = Fixture::new();
    let s = f.s();
    for args in [
        vec!["auth", "verify", "--store", s.as_str()],
        vec!["auth", "user", "list", "--store", s.as_str()],
        vec![
            "auth",
            "user",
            "delete",
            "--store",
            s.as_str(),
            "--user",
            "x",
        ],
    ] {
        let o = f.run(&args);
        assert!(err(&o).contains("no auth store"), "{args:?}: {}", err(&o));
    }
    assert!(!f.passwd("x", "p").status.success());
    assert!(!f.create("x", "t", "p").status.success());
    // An invalid cost is refused before the store or its lock exists.
    let pw = f.pw("p");
    let o = f.run(&[
        "auth",
        "init",
        "--store",
        &s,
        "--admin-user",
        "r",
        "--admin-tenant",
        "t",
        "--password-file",
        &pw,
        "--argon2-memory-kib",
        "1",
    ]);
    assert!(err(&o).contains("invalid Argon2 cost"), "{}", err(&o));
    for (user, tenant) in [("", "t"), ("a b", "t"), ("r", ""), ("r", "t\n")] {
        let mut a = vec![
            "auth",
            "init",
            "--store",
            &s,
            "--admin-user",
            user,
            "--admin-tenant",
            tenant,
            "--password-file",
            &pw,
        ];
        a.extend(CHEAP);
        assert!(!f.run(&a).status.success(), "{user:?} {tenant:?}");
    }
    assert_eq!(f.names(), Vec::<String>::new());
}

#[test]
fn a_store_others_can_read_or_a_link_is_refused_unchanged() {
    let f = Fixture::new();
    f.init("root", "ops", "p0");
    let before = f.bytes();
    std::fs::set_permissions(f.store(), std::fs::Permissions::from_mode(0o640)).unwrap();
    for o in [
        f.run(&["auth", "verify", "--store", &f.s()]),
        f.create("a", "t", "p"),
        f.passwd("root", "p"),
    ] {
        assert!(
            err(&o).contains("must be private to its owner"),
            "{}",
            err(&o)
        );
    }
    std::fs::set_permissions(f.store(), std::fs::Permissions::from_mode(0o600)).unwrap();
    let link = f.dir.path().join("link.kdb");
    std::os::unix::fs::symlink(f.store(), &link).unwrap();
    let o = f.run(&["auth", "verify", "--store", link.to_str().unwrap()]);
    assert!(err(&o).contains("is a symlink"), "{}", err(&o));
    assert_eq!(f.bytes(), before);
}

/// A user recorded twice: the library's open keeps one silently, so a save
/// through it would drop the other. Refused, file unchanged.
#[test]
fn a_duplicated_user_is_refused_not_collapsed() {
    let f = Fixture::new();
    f.init("root", "ops", "p0");
    let mut b = f.bytes();
    let record = b[16..].to_vec();
    b[12..16].copy_from_slice(&2u32.to_le_bytes());
    b.extend(record);
    std::fs::write(f.store(), &b).unwrap();
    let o = f.run(&["auth", "verify", "--store", &f.s()]);
    assert!(err(&o).contains("recorded twice"), "{}", err(&o));
    assert!(!f.create("a", "t", "p").status.success());
    assert_eq!(f.bytes(), b);
}

/// Whoever holds the lock, exclusive like a writer or shared like a read-only
/// server, the write is refused without naming a holder the CLI cannot see.
#[test]
fn a_second_writer_is_refused_while_the_first_holds_the_lock() {
    use std::os::fd::AsRawFd;
    let f = Fixture::new();
    f.init("root", "ops", "p0");
    for (how, mode) in [("exclusive", libc::LOCK_EX), ("shared", libc::LOCK_SH)] {
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(f.dir.path().join("auth.kdb.lock"))
            .unwrap();
        // SAFETY: flock takes no pointers.
        assert_eq!(
            unsafe { libc::flock(lock.as_raw_fd(), mode | libc::LOCK_NB) },
            0,
            "{how}"
        );
        let before = f.bytes();
        let o = f.create("a", "t", "p");
        let said = err(&o);
        assert!(
            said.contains("auth.kdb.lock is locked by another process"),
            "{how}: {said}"
        );
        assert!(
            !said.contains("skeg-cli auth command"),
            "{how}: names a holder: {said}"
        );
        assert_eq!(f.bytes(), before, "{how}");
        // A child forked by a parallel test holds a copy of this descriptor
        // until its exec, and with it the lock: release it explicitly.
        // SAFETY: flock takes no pointers.
        unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_UN) };
        drop(lock);
    }
    assert!(f.create("a", "t", "p").status.success());
}

/// A temporary left by a crash lends the new store neither its mode nor its
/// target: the save makes its own, 0600, and leaves nothing behind.
#[test]
fn a_stale_temporary_lends_the_store_neither_its_mode_nor_its_target() {
    let f = Fixture::new();
    f.init("root", "ops", "p0");
    let tmp = f.dir.path().join("auth.kdb.tmp");
    std::fs::write(&tmp, b"stale").unwrap();
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(f.create("a", "t", "p").status.success());
    let mode = std::fs::symlink_metadata(f.store())
        .unwrap()
        .permissions()
        .mode()
        & 0o7777;
    assert_eq!(mode, 0o600, "the store took the stale temporary's mode");

    let outside = f.dir.path().join("outside");
    std::fs::write(&outside, b"not the store").unwrap();
    std::os::unix::fs::symlink(&outside, &tmp).unwrap();
    assert!(f.create("b", "t", "p").status.success());
    assert_eq!(
        std::fs::read(&outside).unwrap(),
        b"not the store",
        "the save wrote through a link"
    );
    assert!(
        std::fs::symlink_metadata(f.store()).unwrap().is_file(),
        "the store is a link"
    );
    f.ok(&["auth", "verify", "--store", &f.s()]);
    assert!(
        !f.names().contains(&"auth.kdb.tmp".to_owned()),
        "{:?}",
        f.names()
    );
}

/// A store with a second name is guarded by two leases, one per name: refused
/// by every command, unchanged.
#[test]
fn a_store_with_a_second_name_is_refused_unchanged() {
    let f = Fixture::new();
    f.init("root", "ops", "p0");
    let alias = f.dir.path().join("alias.kdb");
    std::fs::hard_link(f.store(), &alias).unwrap();
    let before = f.bytes();
    for o in [
        f.run(&["auth", "verify", "--store", &f.s()]),
        f.create("a", "t", "p"),
        f.passwd("root", "p"),
    ] {
        assert!(err(&o).contains("has another name"), "{}", err(&o));
    }
    let o = f.run(&[
        "auth",
        "user",
        "delete",
        "--store",
        alias.to_str().unwrap(),
        "--user",
        "root",
    ]);
    assert!(err(&o).contains("has another name"), "{}", err(&o));
    assert_eq!(f.bytes(), before);
}

// ---- lifecycle against a real server ----

fn server_bin() -> PathBuf {
    PathBuf::from(
        std::env::var_os("SKEG_CLI_TEST_SERVER")
            .expect("needs SKEG_CLI_TEST_SERVER=<skeg 0.8 binary>"),
    )
}

#[path = "support/child.rs"]
mod child;

/// The deadline of a server's start, from its spawn to its address, and of
/// its stop, from SIGTERM to its exit.
const START: Duration = Duration::from_secs(120);
const STOP: Duration = Duration::from_secs(120);

/// A server, guarded from its spawn: however a test ends, its whole group
/// is killed, reaped and confirmed gone.
struct Live {
    guard: child::Guard,
    addr: String,
}

impl Live {
    fn start(data: &Path, store: &Path) -> Self {
        Self::start_with(data, store, &[])
    }

    fn server(data: &Path, store: &Path, extra: &[&str]) -> Command {
        let mut c = Command::new(server_bin());
        c.args([
            "--data-dir",
            data.to_str().unwrap(),
            "--addr",
            "127.0.0.1:0",
            "--tenant-auth",
            store.to_str().unwrap(),
        ])
        .args(["--tenant-strict", "--admin-tenant", "ops"])
        .args(extra);
        c
    }

    fn start_with(data: &Path, store: &Path, extra: &[&str]) -> Self {
        Self::start_cmd(Self::server(data, store, extra), START).unwrap_or_else(|e| panic!("{e}"))
    }

    /// `command` started guarded and its address read within `limit`. An
    /// error comes once its group is gone, and starts with `group <id>:`.
    fn start_cmd(mut command: Command, limit: Duration) -> Result<Self, String> {
        use std::io::BufRead;
        use std::sync::mpsc::RecvTimeoutError;
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(server_log::stderr("auth-cli"));
        let deadline = Instant::now() + limit;
        let mut guard = child::Guard::spawn(command);
        let pid = guard.child().id();
        let out = guard.child().stdout.take().expect("piped stdout");
        let (tx, rx) = std::sync::mpsc::channel();
        // Keeps draining past the address line, so the pipe never fills.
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
        loop {
            match rx.recv_timeout(Duration::from_millis(20)) {
                Ok(addr) => return Ok(Self { guard, addr }),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {
                    std::thread::sleep(Duration::from_millis(20))
                }
            }
            if let Some(status) = guard.child().try_wait().expect("try_wait") {
                return Err(format!(
                    "group {pid}: the server exited at startup ({status})"
                ));
            }
            if Instant::now() >= deadline {
                return Err(format!("group {pid}: no address within {limit:?}"));
            }
        }
    }

    fn login(&self, user: &str, pw: &str) -> Result<Conn, String> {
        let mut c = Conn::open(&self.addr, Duration::from_secs(30)).unwrap();
        match c.call(&["HELLO", "3", "AUTH", user, pw]).unwrap() {
            skeg_resp3::Frame::Map(_) => Ok(c),
            other => Err(format!("{other:?}")),
        }
    }

    fn stop(self) {
        self.stop_within(STOP).unwrap_or_else(|e| panic!("{e}"));
    }

    /// SIGTERM, then a clean exit within `limit`. The child stays in its
    /// guard until reaped, and the group goes with the guard however this ends.
    fn stop_within(mut self, limit: Duration) -> Result<(), String> {
        let deadline = Instant::now() + limit;
        let pid = self.guard.child().id();
        // SAFETY: kill takes no pointers; the child is not reaped yet.
        unsafe { libc::kill(libc::pid_t::try_from(pid).unwrap(), libc::SIGTERM) };
        loop {
            if let Some(status) = self.guard.child().try_wait().expect("try_wait") {
                return if status.success() {
                    Ok(())
                } else {
                    Err(format!("group {pid}: exited with {status} on stop"))
                };
            }
            if Instant::now() >= deadline {
                return Err(format!(
                    "group {pid}: still running {limit:?} after SIGTERM"
                ));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

fn sh(script: &str) -> Command {
    let mut c = Command::new("/bin/sh");
    c.args(["-c", script]);
    c
}

fn group_of(e: &str) -> u32 {
    e.strip_prefix("group ")
        .and_then(|r| r.split(':').next())
        .and_then(|p| p.parse().ok())
        .unwrap_or_else(|| panic!("no group in {e:?}"))
}

/// Every way a server can misbehave ends within its deadline, its group gone:
/// alive and silent, dead at startup, deaf to the stop, a descendant left
/// holding its pipe.
#[test]
fn the_server_fixture_ends_every_child_within_its_deadline() {
    let limit = Duration::from_secs(2);
    let within = |t: Instant| assert!(t.elapsed() < limit + child::DRAIN, "{:?}", t.elapsed());
    let addr = "echo 'skeg 0.8.0 listening on 127.0.0.1:9 (resp3)'";

    let t = Instant::now();
    let e = Live::start_cmd(sh("exec sleep 600"), limit)
        .err()
        .expect("a silent server started");
    assert!(e.contains("no address"), "{e}");
    within(t);
    assert!(!child::group_alive(group_of(&e)), "{e}");

    let e = Live::start_cmd(sh("exit 3"), limit)
        .err()
        .expect("a dead server started");
    assert!(e.contains("exited at startup"), "{e}");
    assert!(!child::group_alive(group_of(&e)), "{e}");

    let t = Instant::now();
    let deaf =
        Live::start_cmd(sh(&format!("trap '' TERM; {addr}; exec sleep 600")), limit).unwrap();
    let e = deaf.stop_within(limit).unwrap_err();
    assert!(e.contains("still running"), "{e}");
    within(t);
    assert!(!child::group_alive(group_of(&e)), "{e}");

    let mut holder = Live::start_cmd(
        sh(&format!("trap 'exit 0' TERM; {addr}; sleep 600 & wait")),
        limit,
    )
    .unwrap();
    let pid = holder.guard.child().id();
    holder.stop_within(limit).unwrap();
    assert!(
        !child::group_alive(pid),
        "the descendant holding the pipe outlived the stop"
    );

    let t = Instant::now();
    let held = std::panic::catch_unwind(|| child::run_within(sh("sleep 600 & exit 0"), limit))
        .expect_err("a held pipe was collected");
    let e = held.downcast_ref::<String>().cloned().unwrap_or_default();
    assert!(e.contains("still open"), "{e}");
    within(t);
    assert!(!child::group_alive(group_of(&e)), "{e}");
}

fn list(c: &mut Conn) -> String {
    resp::text(&c.ok("LIST", &["SKEG.VINDEX.LIST"]).unwrap())
}

#[test]
#[ignore = "needs SKEG_CLI_TEST_SERVER=<skeg 0.8 binary>"]
fn the_server_applies_the_store_at_each_start() {
    let f = Fixture::new();
    let data = f.dir.path().join("data");
    f.init("root", "ops", "root-pw");
    assert!(f.create("alice", "acme", "alice-pw").status.success());
    assert!(f.create("bob", "acme", "bob-pw").status.success());
    assert!(f.create("carol", "zeta", "carol-pw").status.success());

    let srv = Live::start(&data, &f.store());
    assert!(srv.login("alice", "wrong").is_err());
    assert!(srv.login("nobody", "alice-pw").is_err());
    let mut alice = srv.login("alice", "alice-pw").unwrap();
    alice
        .ok(
            "CREATE",
            &["SKEG.VINDEX.CREATE", "shared", "4", "BACKEND", "disk"],
        )
        .unwrap();
    // Two logins of one tenant see the same index; another tenant does not.
    assert!(list(&mut srv.login("bob", "bob-pw").unwrap()).contains("name=shared "));
    assert!(!list(&mut srv.login("carol", "carol-pw").unwrap()).contains("shared"));
    // The admin tenant reads the operator's figures through stats; a tenant does not.
    let ok = skeg_cli::stats::fetch(
        &srv.addr,
        Some(&skeg_cli::stats::Login {
            user: "root",
            password: b"root-pw",
        }),
    );
    assert!(ok.is_ok(), "{:?}", ok.err());
    let no = skeg_cli::stats::fetch(
        &srv.addr,
        Some(&skeg_cli::stats::Login {
            user: "alice",
            password: b"alice-pw",
        }),
    );
    assert_eq!(no.unwrap_err().kind(), std::io::ErrorKind::PermissionDenied);
    drop(alice);
    srv.stop();

    assert!(f.passwd("alice", "alice-new").status.success());
    f.ok(&["auth", "user", "delete", "--store", &f.s(), "--user", "bob"]);
    let srv = Live::start(&data, &f.store());
    assert!(
        srv.login("alice", "alice-pw").is_err(),
        "the old password still works"
    );
    assert!(list(&mut srv.login("alice", "alice-new").unwrap()).contains("name=shared "));
    assert!(
        srv.login("bob", "bob-pw").is_err(),
        "a deleted login still works"
    );
    srv.stop();
}

/// A running server holds the credentials' lease, exclusive when it writes
/// them and shared when it only serves: either way a CLI write is refused
/// before it reads or changes the store, and goes through once it stops.
#[test]
#[ignore = "needs SKEG_CLI_TEST_SERVER=<skeg 0.8 binary>"]
fn a_running_server_refuses_a_cli_write_until_it_stops() {
    let f = Fixture::new();
    let data = f.dir.path().join("data");
    f.init("root", "ops", "root-pw");
    for extra in [&[][..], &["--mode", "serve"][..]] {
        let srv = Live::start_with(&data, &f.store(), extra);
        let before = f.bytes();
        for o in [
            f.create("a", "t", "p"),
            f.passwd("root", "x"),
            f.run(&[
                "auth",
                "user",
                "delete",
                "--store",
                &f.s(),
                "--user",
                "root",
            ]),
        ] {
            assert!(!o.status.success(), "{extra:?}: a CLI write went through");
            assert!(
                err(&o).contains("is locked by another process"),
                "{extra:?}: {}",
                err(&o)
            );
        }
        assert_eq!(f.bytes(), before, "{extra:?}");
        assert!(srv.login("root", "root-pw").is_ok(), "{extra:?}");
        srv.stop();
    }
    assert!(
        f.create("a", "t", "p").status.success(),
        "refused after the server stopped"
    );
}

/// A lease held by a CLI writer, here by this process, refuses a server's
/// start, writable or serving; once released, the server starts.
#[test]
#[ignore = "needs SKEG_CLI_TEST_SERVER=<skeg 0.8 binary>"]
fn a_held_cli_lease_refuses_a_server_start() {
    use std::os::fd::AsRawFd;
    let f = Fixture::new();
    let data = f.dir.path().join("data");
    f.init("root", "ops", "root-pw");
    Live::start(&data, &f.store()).stop();
    let before = f.bytes();
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(f.dir.path().join("auth.kdb.lock"))
        .unwrap();
    // SAFETY: flock takes no pointers.
    assert_eq!(
        unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    for extra in [&[][..], &["--mode", "serve"][..]] {
        let (code, _, stderr, _) = child::run_within(Live::server(&data, &f.store(), extra), START);
        assert_ne!(code, 0, "{extra:?}: the server started under a held lease");
        assert!(
            stderr.contains("is held by another user of these credentials"),
            "{extra:?}: {stderr}"
        );
    }
    assert_eq!(f.bytes(), before);
    drop(lock);
    let srv = Live::start_with(&data, &f.store(), &["--mode", "serve"]);
    assert!(srv.login("root", "root-pw").is_ok());
    srv.stop();
}

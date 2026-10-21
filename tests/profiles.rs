//! `skeg-cli profile`, through the binary: the client's own profiles file,
//! what each source of a connection field gives, and what is never shown.
//! Every test names its file with `--client-config`; the environment is
//! cleared of every `SKEG_` variable but those a test sets.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const SENTINEL: &str = "pw-SENTINEL-77a1";

struct Fx {
    dir: tempfile::TempDir,
}

impl Fx {
    fn new() -> Self {
        Self { dir: tempfile::tempdir().unwrap() }
    }

    fn file(&self) -> PathBuf {
        self.dir.path().join("client.json")
    }

    fn run_env(&self, args: &[&str], env: &[(&str, &str)]) -> Output {
        let mut c = Command::new(env!("CARGO_BIN_EXE_skeg-cli"));
        c.arg("profile");
        c.args(args);
        c.args(["--client-config", self.file().to_str().unwrap()]);
        for (k, _) in std::env::vars_os() {
            if k.to_string_lossy().starts_with("SKEG_") {
                c.env_remove(k);
            }
        }
        c.envs(env.iter().copied());
        let o = c.output().unwrap();
        for text in [&o.stdout, &o.stderr] {
            assert!(!String::from_utf8_lossy(text).contains(SENTINEL), "a password file's path was shown: {}", String::from_utf8_lossy(text));
        }
        o
    }

    fn run(&self, args: &[&str]) -> Output {
        self.run_env(args, &[])
    }

    fn ok(&self, args: &[&str]) -> String {
        let o = self.run(args);
        assert_eq!(o.status.code(), Some(0), "{args:?}: {}", err(&o));
        String::from_utf8(o.stdout).unwrap()
    }

    fn json(&self, args: &[&str], env: &[(&str, &str)]) -> serde_json::Value {
        let o = self.run_env(args, env);
        assert_eq!(o.status.code(), Some(0), "{args:?}: {}", err(&o));
        serde_json::from_slice(&o.stdout).unwrap()
    }
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
    v.sort();
    v
}

#[test]
fn a_profile_is_added_listed_used_shown_and_removed() {
    let f = Fx::new();
    let pw = format!("/secrets/{SENTINEL}");
    f.ok(&["add", "prod", "--addr", "10.0.0.5:6379", "--user", "ops", "--password-file", &pw, "--timeout", "9000"]);
    assert_eq!(std::fs::metadata(f.file()).unwrap().permissions().mode() & 0o777, 0o600);
    assert_eq!(names(f.dir.path()), ["client.json", "client.json.lock"], "a temporary was left");
    assert!(f.ok(&["list"]).contains("prod"));
    f.ok(&["use", "prod"]);
    let shown = f.json(&["show", "--json"], &[]);
    assert_eq!(shown["schema_version"], 1);
    let d = &shown["data"];
    assert_eq!(d["profile"], "prod");
    assert_eq!((d["addr"]["value"].as_str(), d["addr"]["source"].as_str()), (Some("10.0.0.5:6379"), Some("profile")));
    assert_eq!((d["user"]["value"].as_str(), d["password_file"]["value"].as_str()), (Some("ops"), Some("set")));
    assert_eq!((d["timeout_ms"]["value"].as_u64(), d["timeout_ms"]["source"].as_str()), (Some(9000), Some("profile")));
    assert_eq!((d["connect_timeout_ms"]["value"].as_u64(), d["connect_timeout_ms"]["source"].as_str()), (Some(5000), Some("default")));
    f.ok(&["remove", "prod"]);
    assert!(!f.ok(&["list"]).contains("prod"));
}

/// Flag, then the client environment, then the profile, then the default;
/// the server's own variables are never read.
#[test]
fn each_field_comes_from_its_first_source() {
    let f = Fx::new();
    f.ok(&["add", "prod", "--addr", "10.0.0.5:6379", "--user", "ops"]);
    f.ok(&["use", "prod"]);
    let env = [("SKEG_CLIENT__ADDR", "10.0.0.6:6379"), ("SKEG_ADDR", "10.9.9.9:1"), ("SKEG_CLIENT__USER", "envuser")];
    let d = &f.json(&["show", "--json"], &env)["data"];
    assert_eq!((d["addr"]["value"].as_str(), d["addr"]["source"].as_str()), (Some("10.0.0.6:6379"), Some("env")));
    assert_eq!(d["user"]["source"], "env");
    let d = &f.json(&["show", "--json", "--addr", "10.0.0.7:6379"], &env)["data"];
    assert_eq!((d["addr"]["value"].as_str(), d["addr"]["source"].as_str()), (Some("10.0.0.7:6379"), Some("flag")));
    let d = &f.json(&["show", "--json", "--profile", "prod"], &[("SKEG_CLIENT__PROFILE", "ghost")])["data"];
    assert_eq!(d["profile"], "prod", "--profile is not the first source");
}

#[test]
fn a_missing_profile_or_address_is_a_usage_error() {
    let f = Fx::new();
    let o = f.run(&["show", "--profile", "ghost"]);
    assert_eq!(o.status.code(), Some(2), "{}", err(&o));
    assert!(err(&o).contains("no profile \"ghost\""), "{}", err(&o));
    let o = f.run_env(&["show"], &[("SKEG_ADDR", "10.9.9.9:1"), ("SKEG_CONFIG", "/nonexistent")]);
    assert_eq!(o.status.code(), Some(2), "{}", err(&o));
    assert!(err(&o).contains("no address"), "{}", err(&o));
    let o = f.run(&["use", "ghost"]);
    assert_eq!(o.status.code(), Some(2), "{}", err(&o));
}

/// A file the CLI cannot trust is refused, and left as it was.
#[test]
fn a_profiles_file_it_cannot_trust_is_refused_unchanged() {
    let f = Fx::new();
    let one = r#"{"schema_version":1,"default":null,"profiles":{"a":{"addr":"10.0.0.5:1","protocol":"resp3"}}}"#;
    for (why, text) in [
        ("malformed", "{".to_owned()),
        ("a name twice", r#"{"schema_version":1,"default":null,"profiles":{"a":{"addr":"10.0.0.5:1","protocol":"resp3"},"a":{"addr":"10.0.0.6:1","protocol":"resp3"}}}"#.to_owned()),
        ("an unknown field", one.replace(r#""protocol":"resp3""#, r#""protocol":"resp3","password":"x""#)),
        ("a host name", one.replace("10.0.0.5:1", "db.example:1")),
        ("a zero timeout", one.replace(r#""protocol":"resp3""#, r#""protocol":"resp3","timeout_ms":0"#)),
        ("another protocol", one.replace("resp3", "native")),
        ("a default that names nothing", one.replace(r#""default":null"#, r#""default":"b""#)),
        ("another schema", one.replace(r#""schema_version":1"#, r#""schema_version":2"#)),
    ] {
        std::fs::write(f.file(), &text).unwrap();
        std::fs::set_permissions(f.file(), std::fs::Permissions::from_mode(0o600)).unwrap();
        for args in [&["list"][..], &["add", "b", "--addr", "10.0.0.8:1"][..]] {
            let o = f.run(args);
            assert_eq!(o.status.code(), Some(2), "{why}, {args:?}: {}", err(&o));
        }
        assert_eq!(std::fs::read_to_string(f.file()).unwrap(), text, "{why}: the file was changed");
    }
    std::fs::write(f.file(), one).unwrap();
    std::fs::set_permissions(f.file(), std::fs::Permissions::from_mode(0o620)).unwrap();
    let o = f.run(&["list"]);
    assert_eq!(o.status.code(), Some(2), "group-writable: {}", err(&o));
    std::fs::set_permissions(f.file(), std::fs::Permissions::from_mode(0o600)).unwrap();
    let real = f.dir.path().join("real.json");
    std::fs::rename(f.file(), &real).unwrap();
    std::os::unix::fs::symlink(&real, f.file()).unwrap();
    let o = f.run(&["add", "b", "--addr", "10.0.0.8:1"]);
    assert_eq!(o.status.code(), Some(2), "a symlink: {}", err(&o));
    assert_eq!(std::fs::read_to_string(&real).unwrap(), one);
}

#[test]
fn a_name_is_added_once() {
    let f = Fx::new();
    f.ok(&["add", "prod", "--addr", "10.0.0.5:6379"]);
    let before = std::fs::read(f.file()).unwrap();
    let o = f.run(&["add", "prod", "--addr", "10.0.0.6:6379"]);
    assert_eq!(o.status.code(), Some(2), "{}", err(&o));
    assert_eq!(std::fs::read(f.file()).unwrap(), before);
}

fn profile_file(fx: &Fx, text: &str) {
    std::fs::write(fx.file(), text).unwrap();
    std::fs::set_permissions(fx.file(), std::fs::Permissions::from_mode(0o600)).unwrap();
}

const ONE: &str = r#"{"schema_version":1,"default":"a","profiles":{"a":{"addr":"10.0.0.5:1","protocol":"resp3","timeout_ms":7000,"connect_timeout_ms":3000}}}"#;

/// A source that loses is never interpreted: a bad environment timeout under
/// a valid flag leaves the flag's value; without the flag it is refused.
#[test]
fn a_shadowed_bad_timeout_does_not_refuse_the_winning_flag() {
    let f = Fx::new();
    profile_file(&f, ONE);
    for (flag, var, field) in [("--timeout", "SKEG_CLIENT__TIMEOUT_MS", "timeout_ms"), ("--connect-timeout", "SKEG_CLIENT__CONNECT_TIMEOUT_MS", "connect_timeout_ms")] {
        for bad in ["bad", "0", "99999999999999999999999"] {
            let d = &f.json(&["show", "--json", flag, "9000"], &[(var, bad)])["data"];
            assert_eq!((d[field]["value"].as_u64(), d[field]["source"].as_str()), (Some(9000), Some("flag")), "{var}={bad}");
            let o = f.run_env(&["show"], &[(var, bad)]);
            assert_eq!(o.status.code(), Some(2), "{var}={bad} with no flag: {}", err(&o));
        }
    }
}

/// A password file's path keeps its bytes from the environment; a text field
/// that is not UTF-8 is refused only where it is the one used.
#[test]
fn environment_paths_keep_their_bytes() {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::OsStr::from_bytes(b"/tmp/skeg-\xff\xfe/pw").to_owned();
    let bad_addr = std::ffi::OsStr::from_bytes(b"10.0.0.\xff:1").to_owned();
    let env = move |k: &str| match k {
        "SKEG_CLIENT__PASSWORD_FILE" => Some(path.clone()),
        "SKEG_CLIENT__ADDR" => Some(bad_addr.clone()),
        _ => None,
    };
    let file = skeg_cli::profile::Profiles { schema_version: 1, ..Default::default() };
    let mut flags = skeg_cli::profile::Flags { addr: Some("10.0.0.9:1".into()), ..Default::default() };
    let e = skeg_cli::profile::resolve(&flags, &env, &file).unwrap();
    assert_eq!(e.password_file.value.as_deref().map(|p| p.as_os_str().as_bytes()), Some(&b"/tmp/skeg-\xff\xfe/pw"[..]));
    assert_eq!(e.addr.value.as_deref(), Some("10.0.0.9:1"));
    flags.addr = None;
    let refused = skeg_cli::profile::resolve(&flags, &env, &file).unwrap_err();
    assert!(refused.message.contains("SKEG_CLIENT__ADDR"), "{}", refused.message);
}

/// Who may have written the file decides where credentials go: only the
/// process's own user, no extended ACL; checked on the descriptor read.
#[test]
fn a_profiles_file_writable_through_an_acl_is_refused() {
    let f = Fx::new();
    profile_file(&f, ONE);
    assert_eq!(f.run(&["list"]).status.code(), Some(0), "the same file without an ACL");
    let grant = if cfg!(target_os = "macos") {
        Command::new("/bin/chmod").args(["+a", "everyone allow write"]).arg(f.file()).status()
    } else {
        Command::new("setfacl").args(["-m", "u:nobody:w"]).arg(f.file()).status()
    };
    assert!(grant.is_ok_and(|s| s.success()), "could not set the test's ACL");
    let before = std::fs::read(f.file()).unwrap();
    let o = f.run(&["list"]);
    assert_eq!(o.status.code(), Some(2), "{}", err(&o));
    assert!(err(&o).contains("ACL"), "{}", err(&o));
    assert_eq!(std::fs::read(f.file()).unwrap(), before);
}

#[test]
fn the_owner_policy_takes_only_the_process_user() {
    use skeg_cli::profile::trust::{Owner, Process, profile_file_policy};
    let me = Process { euid: 501 };
    assert!(profile_file_policy(Owner { mode: 0o100600, uid: 501 }, &me).is_ok());
    assert!(profile_file_policy(Owner { mode: 0o100644, uid: 501 }, &me).is_ok());
    assert!(profile_file_policy(Owner { mode: 0o100600, uid: 502 }, &me).unwrap_err().contains("uid 502"));
    assert!(profile_file_policy(Owner { mode: 0o100620, uid: 501 }, &me).is_err());
    assert!(profile_file_policy(Owner { mode: 0o100602, uid: 501 }, &me).is_err());
    let root = Process { euid: 0 };
    assert!(profile_file_policy(Owner { mode: 0o100600, uid: 501 }, &root).unwrap_err().contains("uid 501"));
    assert!(skeg_cli::profile::trust::acl_verdict(Err(std::io::Error::other("cannot read"))).is_err(), "an ACL that cannot be read is taken for none");
}

/// A FIFO in the file's place does not hang the loader, and what is read is
/// bounded: a document past 1 MiB, or more than 256 profiles, is refused.
#[test]
fn a_fifo_or_an_oversized_file_is_refused_at_once() {
    let f = Fx::new();
    assert!(Command::new("mkfifo").arg(f.file()).status().unwrap().success());
    let t = std::time::Instant::now();
    let o = f.run(&["list"]);
    assert_eq!(o.status.code(), Some(2), "{}", err(&o));
    assert!(t.elapsed() < std::time::Duration::from_secs(5), "the loader waited on a FIFO");
    std::fs::remove_file(f.file()).unwrap();
    profile_file(&f, &format!("{}{}", ONE, " ".repeat(1 << 20)));
    let o = f.run(&["list"]);
    assert_eq!(o.status.code(), Some(2), "{}", err(&o));
    assert!(err(&o).contains("1048576"), "{}", err(&o));
    let many: Vec<String> = (0..257).map(|i| format!(r#""p{i}":{{"addr":"10.0.0.5:1","protocol":"resp3"}}"#)).collect();
    profile_file(&f, &format!(r#"{{"schema_version":1,"default":null,"profiles":{{{}}}}}"#, many.join(",")));
    let o = f.run(&["list"]);
    assert_eq!(o.status.code(), Some(2), "{}", err(&o));
    assert!(err(&o).contains("256"), "{}", err(&o));
}

/// With --json a failure is a JSON v1 error on stderr, stdout empty, the
/// exit code its own.
#[test]
fn json_failures_are_structured() {
    let f = Fx::new();
    let cases: Vec<(&str, Vec<&str>, i32, &str)> = vec![
        ("no such profile", vec!["show", "--json", "--profile", "ghost"], 2, "usage"),
        ("usage", vec!["show", "--json", "--frob"], 2, "usage"),
        ("malformed", vec!["list", "--json"], 2, "usage"),
        ("unreadable", vec!["list", "--json"], 1, "operational"),
    ];
    for (why, args, code, kind) in cases {
        match why {
            "malformed" => profile_file(&f, "{"),
            "unreadable" => {
                profile_file(&f, ONE);
                std::fs::set_permissions(f.file(), std::fs::Permissions::from_mode(0o000)).unwrap();
            }
            _ => {}
        }
        let o = f.run(&args);
        assert_eq!(o.status.code(), Some(code), "{why}: {}", err(&o));
        assert!(o.stdout.is_empty(), "{why}: stdout {}", String::from_utf8_lossy(&o.stdout));
        let e: serde_json::Value = serde_json::from_slice(&o.stderr).unwrap_or_else(|x| panic!("{why}: stderr is not JSON ({x}): {}", err(&o)));
        assert_eq!((e["schema_version"].as_u64(), e["outcome"].as_str(), e["error"]["code"].as_str()), (Some(1), Some("error"), Some(kind)), "{why}: {e}");
        assert!(e["error"]["message"].as_str().is_some_and(|m| !m.is_empty()), "{why}: {e}");
    }
}

//! `skeg-cli auth` argument handling: every operation's flags, and the
//! refusals that keep a password off argv, out of the environment and out
//! of any output.

use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command as Process, Output, Stdio};

use skeg_cli::args::{Argon2Args, AuthCommand, Command, PASSWORD_ENV, parse};
use skeg_cli::auth::secret::{MAX_SECRET_BYTES, SecretSource};

/// A password no output may ever contain.
const SENTINEL: &str = "sentinel-7f3a9c-do-not-print";

fn no_env(_: &str) -> Option<OsString> {
    None
}

fn password_env(k: &str) -> Option<OsString> {
    (k == PASSWORD_ENV).then(|| OsString::from(SENTINEL))
}

fn argv(s: &[&str]) -> Vec<String> {
    s.iter().map(|a| (*a).to_owned()).collect()
}

fn ok(s: &[&str]) -> AuthCommand {
    match parse(&argv(s), &no_env) {
        Ok(Command::Auth(c)) => c,
        other => panic!("{s:?}: {other:?}"),
    }
}

fn refused(s: &[&str]) -> String {
    match parse(&argv(s), &no_env) {
        Err(e) => {
            assert!(!e.contains(SENTINEL), "{s:?} echoed the secret: {e}");
            e
        }
        Ok(c) => panic!("{s:?} was accepted: {c:?}"),
    }
}

fn is_help(s: &[&str]) -> bool {
    matches!(parse(&argv(s), &no_env), Ok(Command::Help(t)) if t.contains("skeg-cli auth"))
}

const STDIN: SecretSource = SecretSource::Stdin;

fn file(p: &str) -> SecretSource {
    SecretSource::File(PathBuf::from(p))
}

// ---- accepted forms ------------------------------------------------------

#[test]
fn init_parses() {
    let c = ok(&[
        "auth",
        "init",
        "--store",
        "a.kdb",
        "--admin-user",
        "root",
        "--admin-tenant",
        "ops",
        "--password-file",
        "pw",
    ]);
    assert_eq!(
        c,
        AuthCommand::Init {
            store: PathBuf::from("a.kdb"),
            admin_user: "root".into(),
            admin_tenant: "ops".into(),
            password: file("pw"),
            argon2: Argon2Args::default(),
        }
    );
}

#[test]
fn flags_may_come_in_any_order() {
    let c = ok(&[
        "auth",
        "init",
        "--password-stdin",
        "--admin-tenant",
        "ops",
        "--store",
        "a.kdb",
        "--admin-user",
        "root",
    ]);
    assert!(matches!(
        c,
        AuthCommand::Init {
            password: STDIN,
            ..
        }
    ));
}

#[test]
fn user_create_parses_with_argon2_cost() {
    let c = ok(&[
        "auth",
        "user",
        "create",
        "--store",
        "a.kdb",
        "--user",
        "alice",
        "--tenant",
        "t1",
        "--password-stdin",
        "--argon2-memory-kib",
        "65536",
        "--argon2-iterations",
        "3",
        "--argon2-parallelism",
        "4",
    ]);
    assert_eq!(
        c,
        AuthCommand::UserCreate {
            store: PathBuf::from("a.kdb"),
            user: "alice".into(),
            tenant: "t1".into(),
            password: SecretSource::Stdin,
            argon2: Argon2Args {
                memory_kib: Some(65536),
                iterations: Some(3),
                parallelism: Some(4),
            },
        }
    );
}

#[test]
fn user_passwd_parses_with_part_of_the_cost() {
    let c = ok(&[
        "auth",
        "user",
        "passwd",
        "--store",
        "a.kdb",
        "--user",
        "alice",
        "--password-file",
        "pw",
        "--argon2-iterations",
        "4",
    ]);
    assert_eq!(
        c,
        AuthCommand::UserPasswd {
            store: PathBuf::from("a.kdb"),
            user: "alice".into(),
            password: file("pw"),
            argon2: Argon2Args {
                iterations: Some(4),
                ..Argon2Args::default()
            },
        }
    );
}

#[test]
fn user_delete_list_and_verify_parse() {
    assert_eq!(
        ok(&[
            "auth", "user", "delete", "--store", "a.kdb", "--user", "bob"
        ]),
        AuthCommand::UserDelete {
            store: PathBuf::from("a.kdb"),
            user: "bob".into()
        }
    );
    assert_eq!(
        ok(&["auth", "user", "list", "--store", "a.kdb"]),
        AuthCommand::UserList {
            store: PathBuf::from("a.kdb"),
            tenant: None,
            json: false
        }
    );
    assert_eq!(
        ok(&[
            "auth", "user", "list", "--json", "--tenant", "t1", "--store", "a.kdb"
        ]),
        AuthCommand::UserList {
            store: PathBuf::from("a.kdb"),
            tenant: Some("t1".into()),
            json: true
        }
    );
    assert_eq!(
        ok(&["auth", "verify", "--store", "a.kdb"]),
        AuthCommand::Verify {
            store: PathBuf::from("a.kdb")
        }
    );
}

#[test]
fn help_is_offered_at_every_level() {
    for s in [
        &["auth"][..],
        &["auth", "--help"],
        &["auth", "-h"],
        &["auth", "user"],
        &["auth", "user", "--help"],
        &["auth", "init", "--help"],
        &["auth", "user", "create", "--store", "a", "-h"],
        &["auth", "verify", "--help"],
    ] {
        assert!(is_help(s), "{s:?}");
    }
}

#[test]
fn the_main_usage_lists_auth() {
    match parse(&argv(&["--help"]), &no_env) {
        Ok(Command::Help(t)) => assert!(t.contains("\n    auth ")),
        other => panic!("{other:?}"),
    }
}

// ---- refusals ------------------------------------------------------------

#[test]
fn a_positional_password_is_refused_anywhere() {
    let base = [
        "auth",
        "user",
        "passwd",
        "--store",
        "a.kdb",
        "--user",
        "alice",
        "--password-stdin",
    ];
    for at in 3..=base.len() {
        let mut s = base.to_vec();
        s.insert(at, SENTINEL);
        let e = refused(&s);
        assert!(e.contains("unexpected argument"), "{s:?}: {e}");
    }
    refused(&["auth", "verify", "--store", "a.kdb", SENTINEL]);
    refused(&["auth", "user", "list", "--store", "a.kdb", SENTINEL]);
}

#[test]
fn a_password_flag_is_refused_without_echoing_its_value() {
    for s in [
        &[
            "auth",
            "user",
            "passwd",
            "--store",
            "a",
            "--user",
            "u",
            "--password",
            SENTINEL,
        ][..],
        &[
            "auth",
            "user",
            "passwd",
            "--store",
            "a",
            "--user",
            "u",
            &format!("--password={SENTINEL}"),
        ],
        &[
            "auth",
            "init",
            "--store",
            "a",
            "--admin-user",
            "u",
            "--admin-tenant",
            "t",
            "-p",
            SENTINEL,
        ],
    ] {
        let e = refused(s);
        assert!(
            e.contains("--password-file") && e.contains("--password-stdin"),
            "{e}"
        );
    }
}

#[test]
fn an_equals_form_is_refused_without_echoing_its_value() {
    let e = refused(&[
        "auth",
        "user",
        "passwd",
        "--store",
        "a",
        "--user",
        "u",
        &format!("--password-file={SENTINEL}"),
    ]);
    assert!(e.contains("--password-file"), "{e}");
}

#[test]
fn an_unknown_flag_is_refused() {
    let e = refused(&["auth", "verify", "--store", "a", "--force"]);
    assert!(e.contains("unknown flag at position 5"), "{e}");
    let e = refused(&["auth", "verify", "--store", "a", &format!("--{SENTINEL}")]);
    assert!(e.contains("unknown flag"), "{e}");
}

#[test]
fn an_unknown_auth_command_is_refused_without_echo() {
    refused(&["auth", SENTINEL]);
    refused(&["auth", "user", SENTINEL]);
    refused(&["auth", "users", "list", "--store", "a"]);
}

#[test]
fn a_repeated_flag_is_refused() {
    for s in [
        &["auth", "verify", "--store", "a", "--store", "b"][..],
        &[
            "auth", "user", "delete", "--store", "a", "--user", "x", "--user", "y",
        ],
        &["auth", "user", "list", "--store", "a", "--json", "--json"],
        &[
            "auth", "user", "list", "--store", "a", "--tenant", "t", "--tenant", "t",
        ],
        &[
            "auth",
            "user",
            "passwd",
            "--store",
            "a",
            "--user",
            "x",
            "--password-stdin",
            "--password-stdin",
        ],
        &[
            "auth",
            "user",
            "passwd",
            "--store",
            "a",
            "--user",
            "x",
            "--password-stdin",
            "--argon2-iterations",
            "2",
            "--argon2-iterations",
            "3",
        ],
    ] {
        let e = refused(s);
        assert!(e.contains("more than once"), "{s:?}: {e}");
    }
}

#[test]
fn a_missing_value_is_refused() {
    for (s, flag) in [
        (&["auth", "verify", "--store"][..], "--store"),
        (
            &["auth", "user", "delete", "--user", "--store", "a"],
            "--user",
        ),
        (
            &[
                "auth",
                "user",
                "passwd",
                "--store",
                "a",
                "--user",
                "x",
                "--password-file",
            ],
            "--password-file",
        ),
        (
            &[
                "auth",
                "user",
                "passwd",
                "--store",
                "a",
                "--user",
                "x",
                "--password-file",
                "-h",
            ],
            "--password-file",
        ),
        (
            &["auth", "user", "list", "--store", "a", "--tenant"],
            "--tenant",
        ),
    ] {
        let e = refused(s);
        assert!(
            e.contains(&format!("missing value for '{flag}'")),
            "{s:?}: {e}"
        );
    }
}

#[test]
fn an_empty_value_is_refused() {
    let e = refused(&["auth", "user", "delete", "--store", "a", "--user", ""]);
    assert!(e.contains("'--user' must not be empty"), "{e}");
    let e = refused(&["auth", "verify", "--store", ""]);
    assert!(e.contains("'--store' must not be empty"), "{e}");
}

#[test]
fn every_required_flag_is_required() {
    let full: &[&[&str]] = &[
        &[
            "auth",
            "init",
            "--store",
            "a",
            "--admin-user",
            "u",
            "--admin-tenant",
            "t",
            "--password-stdin",
        ],
        &[
            "auth",
            "user",
            "create",
            "--store",
            "a",
            "--user",
            "u",
            "--tenant",
            "t",
            "--password-stdin",
        ],
        &[
            "auth",
            "user",
            "passwd",
            "--store",
            "a",
            "--user",
            "u",
            "--password-stdin",
        ],
        &["auth", "user", "delete", "--store", "a", "--user", "u"],
        &["auth", "user", "list", "--store", "a"],
        &["auth", "verify", "--store", "a"],
    ];
    for s in full {
        ok(s);
        let lead = if s[1] == "user" { 3 } else { 2 };
        // Drop each flag in turn, with its value when it has one.
        let mut i = lead;
        while i < s.len() {
            let width = if s.get(i + 1).is_some_and(|v| !v.starts_with("--")) {
                2
            } else {
                1
            };
            let mut cut = s.to_vec();
            cut.drain(i..i + width);
            let e = refused(&cut);
            if s[i].starts_with("--password") {
                assert!(
                    e.contains("--password-file or --password-stdin"),
                    "{cut:?}: {e}"
                );
            } else {
                assert!(e.contains(&format!("requires {}", s[i])), "{cut:?}: {e}");
            }
            i += width;
        }
    }
}

#[test]
fn both_password_sources_are_refused() {
    let e = refused(&[
        "auth",
        "user",
        "passwd",
        "--store",
        "a",
        "--user",
        "u",
        "--password-stdin",
        "--password-file",
        "pw",
    ]);
    assert!(e.contains("not both"), "{e}");
}

#[test]
fn operations_without_a_password_refuse_password_and_cost_flags() {
    for extra in [
        &["--password-stdin"][..],
        &["--password-file", "pw"],
        &["--argon2-iterations", "2"],
    ] {
        for base in [
            &["auth", "user", "delete", "--store", "a", "--user", "u"][..],
            &["auth", "user", "list", "--store", "a"],
            &["auth", "verify", "--store", "a"],
        ] {
            let mut s = base.to_vec();
            s.extend_from_slice(extra);
            let e = refused(&s);
            assert!(e.contains("unknown flag"), "{s:?}: {e}");
        }
    }
}

#[test]
fn json_and_tenant_filter_belong_to_list_only() {
    refused(&["auth", "verify", "--store", "a", "--json"]);
    refused(&[
        "auth", "user", "delete", "--store", "a", "--user", "u", "--tenant", "t",
    ]);
}

#[test]
fn an_argon2_cost_must_be_a_u32() {
    for v in ["x", "-1", "1.5", "4294967296", ""] {
        let s = [
            "auth",
            "user",
            "passwd",
            "--store",
            "a",
            "--user",
            "u",
            "--password-stdin",
            "--argon2-memory-kib",
            v,
        ];
        refused(&s);
    }
    let c = ok(&[
        "auth",
        "user",
        "passwd",
        "--store",
        "a",
        "--user",
        "u",
        "--password-stdin",
        "--argon2-parallelism",
        "4294967295",
    ]);
    assert!(matches!(
        c,
        AuthCommand::UserPasswd {
            argon2: Argon2Args {
                parallelism: Some(u32::MAX),
                ..
            },
            ..
        }
    ));
}

#[test]
fn a_password_in_the_environment_is_refused() {
    for s in [
        &[
            "auth",
            "init",
            "--store",
            "a",
            "--admin-user",
            "u",
            "--admin-tenant",
            "t",
            "--password-stdin",
        ][..],
        &[
            "auth",
            "user",
            "create",
            "--store",
            "a",
            "--user",
            "u",
            "--tenant",
            "t",
            "--password-file",
            "f",
        ],
        &[
            "auth",
            "user",
            "passwd",
            "--store",
            "a",
            "--user",
            "u",
            "--password-stdin",
        ],
    ] {
        match parse(&argv(s), &password_env) {
            Err(e) => {
                assert!(e.contains(PASSWORD_ENV) && !e.contains(SENTINEL), "{e}");
            }
            Ok(c) => panic!("{s:?} accepted with {PASSWORD_ENV} set: {c:?}"),
        }
    }
    // An operation that takes no password is not affected.
    assert!(matches!(
        parse(&argv(&["auth", "verify", "--store", "a"]), &password_env),
        Ok(Command::Auth(AuthCommand::Verify { .. }))
    ));
}

// ---- the binary ----------------------------------------------------------

fn cli(args: &[&str], stdin: Option<&[u8]>, env: &[(&str, &str)]) -> Output {
    let mut cmd = Process::new(env!("CARGO_BIN_EXE_skeg-cli"));
    cmd.args(args)
        .env_remove(PASSWORD_ENV)
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().expect("spawn skeg-cli");
    if let Some(bytes) = stdin {
        let mut pipe = child.stdin.take().unwrap();
        let bytes = bytes.to_vec();
        // The child may refuse before reading everything: a broken pipe is fine.
        std::thread::spawn(move || {
            let _ = pipe.write_all(&bytes);
        });
    }
    child.wait_with_output().unwrap()
}

fn assert_clean(o: &Output) {
    for stream in [&o.stdout, &o.stderr] {
        let text = String::from_utf8_lossy(stream);
        assert!(
            !text.contains(SENTINEL),
            "output carried the secret: {text}"
        );
    }
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

/// The stage after the password: store operations are not part of this
/// build, so reaching it means the password was read and accepted.
const NEXT_STAGE: &str = "auth store operations are not available in this build";

fn passwd_stdin(store: &Path) -> Vec<String> {
    argv(&[
        "auth",
        "user",
        "passwd",
        "--store",
        store.to_str().unwrap(),
        "--user",
        "alice",
        "--password-stdin",
    ])
}

fn run_stdin(store: &Path, bytes: &[u8]) -> Output {
    let a = passwd_stdin(store);
    let a: Vec<&str> = a.iter().map(String::as_str).collect();
    cli(&a, Some(bytes), &[])
}

#[test]
fn stdin_at_the_limit_is_accepted() {
    let d = tempfile::TempDir::new().unwrap();
    let store = d.path().join("auth.kdb");
    let o = run_stdin(&store, &vec![b'a'; MAX_SECRET_BYTES]);
    assert!(stderr(&o).contains(NEXT_STAGE), "{}", stderr(&o));
    assert!(!store.exists());
}

#[test]
fn stdin_over_the_limit_is_refused() {
    let d = tempfile::TempDir::new().unwrap();
    let store = d.path().join("auth.kdb");
    for len in [MAX_SECRET_BYTES + 1, 16 * MAX_SECRET_BYTES] {
        let o = run_stdin(&store, &vec![b'a'; len]);
        assert!(!o.status.success());
        assert!(
            stderr(&o).contains("longer than 64 KiB"),
            "{len}: {}",
            stderr(&o)
        );
        assert!(!stderr(&o).contains(NEXT_STAGE));
    }
    assert!(!store.exists());
}

#[test]
fn stdin_follows_the_newline_and_empty_rules() {
    let d = tempfile::TempDir::new().unwrap();
    let store = d.path().join("auth.kdb");
    for bytes in [&b""[..], b"\n"] {
        let o = run_stdin(&store, bytes);
        assert!(!o.status.success());
        assert!(
            stderr(&o).contains("the password is empty"),
            "{bytes:?}: {}",
            stderr(&o)
        );
    }
    let mut limit_with_newline = vec![b'a'; MAX_SECRET_BYTES];
    limit_with_newline.push(b'\n');
    let o = run_stdin(&store, &limit_with_newline);
    assert!(stderr(&o).contains("longer than 64 KiB"), "{}", stderr(&o));
    let o = run_stdin(&store, format!("{SENTINEL}\n\n").as_bytes());
    assert!(stderr(&o).contains(NEXT_STAGE), "{}", stderr(&o));
    assert_clean(&o);
    assert!(!store.exists());
}

#[test]
fn a_public_password_file_is_refused_before_the_store() {
    use std::os::unix::fs::PermissionsExt;
    let d = tempfile::TempDir::new().unwrap();
    let store = d.path().join("auth.kdb");
    let pw = d.path().join("pw");
    std::fs::write(&pw, SENTINEL).unwrap();
    std::fs::set_permissions(&pw, std::fs::Permissions::from_mode(0o644)).unwrap();
    let o = cli(
        &[
            "auth",
            "user",
            "passwd",
            "--store",
            store.to_str().unwrap(),
            "--user",
            "alice",
            "--password-file",
            pw.to_str().unwrap(),
        ],
        None,
        &[],
    );
    assert!(!o.status.success());
    assert!(stderr(&o).contains("mode 0644"), "{}", stderr(&o));
    assert_clean(&o);
    assert!(!store.exists());

    std::fs::set_permissions(&pw, std::fs::Permissions::from_mode(0o600)).unwrap();
    let o = cli(
        &[
            "auth",
            "user",
            "passwd",
            "--store",
            store.to_str().unwrap(),
            "--user",
            "alice",
            "--password-file",
            pw.to_str().unwrap(),
        ],
        None,
        &[],
    );
    assert!(stderr(&o).contains(NEXT_STAGE), "{}", stderr(&o));
    assert_clean(&o);
    assert!(!store.exists());
}

#[test]
fn no_refusal_prints_the_secret() {
    let pw_flag = format!("--password={SENTINEL}");
    type Case<'a> = (Vec<&'a str>, Vec<(&'a str, &'a str)>);
    let cases: Vec<Case> = vec![
        (
            vec![
                "auth", "user", "passwd", "--store", "a", "--user", "u", SENTINEL,
            ],
            vec![],
        ),
        (
            vec![
                "auth",
                "user",
                "passwd",
                "--store",
                "a",
                "--user",
                "u",
                "--password",
                SENTINEL,
            ],
            vec![],
        ),
        (
            vec![
                "auth", "user", "passwd", "--store", "a", "--user", "u", &pw_flag,
            ],
            vec![],
        ),
        (vec!["auth", SENTINEL], vec![]),
        (
            vec![
                "auth",
                "user",
                "passwd",
                "--store",
                "a",
                "--user",
                "u",
                "--password-stdin",
            ],
            vec![(PASSWORD_ENV, SENTINEL)],
        ),
    ];
    for (a, env) in cases {
        let o = cli(&a, Some(SENTINEL.as_bytes()), &env);
        assert!(!o.status.success(), "{a:?}");
        assert!(
            !stderr(&o).contains(NEXT_STAGE),
            "{a:?} reached the store stage"
        );
        assert_clean(&o);
    }
}

//! Argument parsing on arbitrary argv: it never panics, an auth command
//! refuses a password anywhere but `--password-file`/`--password-stdin`, and
//! no auth error echoes an argument that is not a known flag or command.

mod backup_fixture;
mod prop_support;

use std::ffi::OsString;

use prop_support::{CASES, LONG_CASES};
use proptest::prelude::*;
use proptest::sample::Index;
use proptest::test_runner::Config;
use skeg_cli::args::{AuthCommand, Command, PASSWORD_ENV, parse};

const REGRESSIONS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/proptest-regressions/prop_args.txt"
);

fn cfg(cases: u32) -> Config {
    prop_support::config(cases, REGRESSIONS)
}

const COMMANDS: &[&str] = &[
    "build", "inspect", "stats", "auth", "init", "verify", "user", "create", "passwd", "delete",
    "list",
];
const META: &[&str] = &["-h", "--help", "-V", "--version", "-", "--", "", "="];
const BUILD_FLAGS: &[&str] = &["--input", "--output", "--name", "--kind", "--l", "--server"];
/// Auth flags that take a value.
const AUTH_VALUES: &[&str] = &[
    "--store",
    "--admin-user",
    "--admin-tenant",
    "--user",
    "--tenant",
    "--password-file",
    "--argon2-memory-kib",
    "--argon2-iterations",
    "--argon2-parallelism",
];
const AUTH_SWITCHES: &[&str] = &["--password-stdin", "--json"];
const PASSWORD_LIKE: &[&str] = &["--password", "-p", "--password=", "-p="];
const NUMBERS: &[&str] = &[
    "0",
    "1",
    "64",
    "4294967295",
    "4294967296",
    "-1",
    "1e3",
    " 7",
];

/// A random argument, marked so it cannot occur in any fixed text.
fn random() -> impl Strategy<Value = String> {
    prop_oneof![
        3 => "zq[a-zA-Z0-9]{8,14}",
        1 => "-zq[a-zA-Z0-9=]{6,12}",
        1 => "--zq[a-z-]{4,10}",
        1 => "zq.{4,12}",
    ]
}

fn known() -> impl Strategy<Value = String> {
    let all: Vec<&'static str> = [
        COMMANDS,
        META,
        BUILD_FLAGS,
        AUTH_VALUES,
        AUTH_SWITCHES,
        PASSWORD_LIKE,
        NUMBERS,
    ]
    .concat();
    proptest::sample::select(all).prop_map(str::to_owned)
}

fn arg() -> impl Strategy<Value = String> {
    prop_oneof![4 => known(), 2 => random(), 1 => ".{0,8}"]
}

fn env_value() -> impl Strategy<Value = Option<String>> {
    prop_oneof![3 => Just(None), 1 => random().prop_map(Some)]
}

fn run(args: &[String], env: &Option<String>) -> Result<Command, String> {
    let lookup = |k: &str| {
        if k == PASSWORD_ENV {
            env.as_ref().map(OsString::from)
        } else {
            None
        }
    };
    parse(args, &lookup)
}

/// The argv prefix naming one auth operation, or a malformed one.
fn auth_prefix() -> impl Strategy<Value = Vec<String>> {
    let ops: &[&[&str]] = &[
        &["auth", "init"],
        &["auth", "verify"],
        &["auth", "user", "create"],
        &["auth", "user", "passwd"],
        &["auth", "user", "delete"],
        &["auth", "user", "list"],
        &["auth"],
        &["auth", "user"],
    ];
    proptest::sample::select(ops).prop_map(|p| p.iter().map(|s| (*s).to_owned()).collect())
}

/// Flags and values in a plausible order, with noise.
fn auth_tail() -> impl Strategy<Value = Vec<String>> {
    let item = prop_oneof![
        4 => (proptest::sample::select(AUTH_VALUES), prop_oneof![random(), proptest::sample::select(NUMBERS).prop_map(str::to_owned)])
            .prop_map(|(f, v)| vec![f.to_owned(), v]),
        2 => proptest::sample::select(AUTH_SWITCHES).prop_map(|f| vec![f.to_owned()]),
        1 => arg().prop_map(|a| vec![a]),
    ];
    proptest::collection::vec(item, 0..8).prop_map(|v| v.concat())
}

/// A complete, valid auth command, flags in random order, with an
/// optional cost flag.
fn complete() -> impl Strategy<Value = Vec<String>> {
    type Op = (&'static [&'static str], &'static [&'static str], bool);
    const OPS: &[Op] = &[
        (
            &["auth", "init"],
            &["--store", "--admin-user", "--admin-tenant"],
            true,
        ),
        (
            &["auth", "user", "create"],
            &["--store", "--user", "--tenant"],
            true,
        ),
        (&["auth", "user", "passwd"], &["--store", "--user"], true),
        (&["auth", "user", "delete"], &["--store", "--user"], false),
        (&["auth", "user", "list"], &["--store"], false),
        (&["auth", "verify"], &["--store"], false),
    ];
    (
        proptest::sample::select(OPS),
        any::<bool>(),
        proptest::option::of(proptest::sample::select(&AUTH_VALUES[6..])),
        proptest::collection::vec(random(), 4),
    )
        .prop_flat_map(|((prefix, required, password), stdin, cost, values)| {
            let mut groups: Vec<Vec<String>> = required
                .iter()
                .zip(&values)
                .map(|(f, v)| vec![(*f).to_owned(), v.clone()])
                .collect();
            if password {
                groups.push(if stdin {
                    vec!["--password-stdin".to_owned()]
                } else {
                    vec!["--password-file".to_owned(), "zqpwfile".to_owned()]
                });
                if let Some(c) = cost {
                    groups.push(vec![(*c).to_owned(), "3".to_owned()]);
                }
            }
            let prefix: Vec<String> = prefix.iter().map(|s| (*s).to_owned()).collect();
            Just(groups)
                .prop_shuffle()
                .prop_map(move |g| [prefix.clone(), g.concat()].concat())
        })
}

/// An auth argv: a complete command, or a prefix with arbitrary flags.
fn auth_argv() -> impl Strategy<Value = Vec<String>> {
    prop_oneof![
        1 => complete(),
        1 => (auth_prefix(), auth_tail()).prop_map(|(p, t)| [p, t].concat()),
    ]
}

/// How a password is put on the command line.
#[derive(Clone, Debug)]
enum Leak {
    Bare,
    Flag(&'static str),
    Joined(&'static str),
}

fn leak() -> impl Strategy<Value = Leak> {
    prop_oneof![
        2 => Just(Leak::Bare),
        1 => proptest::sample::select(&["--password", "-p"][..]).prop_map(Leak::Flag),
        2 => proptest::sample::select(&["--password", "-p", "--password-file", "--store", "--user", "--json", "--password-stdin"][..])
            .prop_map(Leak::Joined),
    ]
}

fn secret() -> impl Strategy<Value = String> {
    prop_oneof![
        3 => "pw[A-Za-z0-9]{10,20}",
        1 => "-pw[A-Za-z0-9!@#%^&*_+=]{10,20}",
        1 => "pw.{10,20}",
    ]
}

/// Insert the secret where it cannot be the value of a value flag.
fn place(mut args: Vec<String>, at: &Index, how: &Leak, s: &str) -> Vec<String> {
    let spots: Vec<usize> = (1..=args.len())
        .filter(|&i| !AUTH_VALUES.contains(&args[i - 1].as_str()))
        .collect();
    let i = spots[at.index(spots.len())];
    let insert = match how {
        Leak::Bare => vec![s.to_owned()],
        Leak::Flag(f) => vec![(*f).to_owned(), s.to_owned()],
        Leak::Joined(f) => vec![format!("{f}={s}")],
    };
    args.splice(i..i, insert);
    args
}

fn no_panic(args: &[String], env: &Option<String>) {
    let _ = run(args, env);
}

fn refused(
    args: Vec<String>,
    at: &Index,
    how: &Leak,
    s: &str,
    env: &Option<String>,
) -> Result<(), TestCaseError> {
    let args = place(args, at, how, s);
    match run(&args, env) {
        Err(e) => prop_assert!(!e.contains(s), "{args:?} echoed the secret: {e}"),
        Ok(Command::Help(_)) => {}
        Ok(c) => prop_assert!(false, "{args:?} was accepted: {c:?}"),
    }
    Ok(())
}

/// No auth error carries a random argument or the environment's value; a
/// command needing a password was given a password source and no
/// environment password.
fn no_echo(args: Vec<String>, env: &Option<String>) -> Result<(), TestCaseError> {
    match run(&args, env) {
        Err(e) => {
            for a in args.iter().chain(env).filter(|a| a.contains("zq")) {
                prop_assert!(!e.contains(a.as_str()), "{args:?} echoed {a:?}: {e}");
            }
        }
        Ok(Command::Auth(
            AuthCommand::Init { .. }
            | AuthCommand::UserCreate { .. }
            | AuthCommand::UserPasswd { .. },
        )) => {
            prop_assert!(env.is_none(), "{args:?} ran with {PASSWORD_ENV} set");
            let sources = args
                .iter()
                .filter(|a| *a == "--password-file" || *a == "--password-stdin")
                .count();
            prop_assert_eq!(sources, 1, "{:?}", args);
        }
        Ok(_) => {}
    }
    Ok(())
}

proptest! {
    #![proptest_config(cfg(CASES))]

    #[test]
    fn parse_survives_arbitrary_argv(
        args in proptest::collection::vec(arg(), 0..10),
        env in env_value(),
    ) {
        no_panic(&args, &env);
    }

    #[test]
    fn a_password_on_argv_is_refused_without_echo(
        args in auth_argv(),
        at in any::<Index>(),
        how in leak(),
        s in secret(),
        env in env_value(),
    ) {
        refused(args, &at, &how, &s, &env)?;
    }

    #[test]
    fn auth_errors_never_echo_an_argument(
        args in auth_argv(),
        env in env_value(),
    ) {
        no_echo(args, &env)?;
    }
}

mod long {
    use super::*;

    proptest! {
        #![proptest_config(cfg(LONG_CASES))]

        #[test]
        #[ignore = "long run"]
        fn parse_survives_arbitrary_argv(
            args in proptest::collection::vec(arg(), 0..16),
            env in env_value(),
        ) {
            no_panic(&args, &env);
        }

        #[test]
        #[ignore = "long run"]
        fn a_password_on_argv_is_refused_without_echo(
            args in auth_argv(),
            at in any::<Index>(),
            how in leak(),
            s in secret(),
            env in env_value(),
        ) {
            refused(args, &at, &how, &s, &env)?;
        }

        #[test]
        #[ignore = "long run"]
        fn auth_errors_never_echo_an_argument(
            args in auth_argv(),
            env in env_value(),
        ) {
            no_echo(args, &env)?;
        }
    }
}

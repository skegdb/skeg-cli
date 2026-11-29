//! The command line as an operator sees it: exit status, stdout and stderr
//! of the real binary for the existing commands' argument handling.

use std::process::{Command, Output};

fn cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_skeg-cli"))
        .args(args)
        .output()
        .expect("spawn skeg-cli")
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn no_arguments_prints_the_usage_and_succeeds() {
    let o = cli(&[]);
    assert!(o.status.success());
    assert!(stdout(&o).contains("USAGE:\n    skeg-cli <COMMAND> [OPTIONS]"));
}

#[test]
fn help_and_version_succeed_on_stdout() {
    for flag in ["-h", "--help"] {
        let o = cli(&[flag]);
        assert!(o.status.success());
        assert!(stdout(&o).contains("COMMANDS:"));
    }
    for flag in ["-V", "--version"] {
        let o = cli(&[flag]);
        assert!(o.status.success());
        assert_eq!(
            stdout(&o),
            format!("skeg-cli {}\n", env!("CARGO_PKG_VERSION"))
        );
    }
}

#[test]
fn an_unknown_command_fails_with_the_usage() {
    let o = cli(&["frobnicate"]);
    assert!(!o.status.success());
    let e = stderr(&o);
    assert!(
        e.starts_with("skeg-cli: unknown command 'frobnicate'"),
        "{e}"
    );
    assert!(e.contains("COMMANDS:"));
}

#[test]
fn build_help_is_printed_wherever_it_appears() {
    for args in [
        &["build", "--help"][..],
        &["build", "--input", "x", "-h"][..],
    ] {
        let o = cli(args);
        assert!(o.status.success());
        assert!(
            stdout(&o)
                .starts_with("skeg-cli build - load a vector dataset into a new data directory")
        );
    }
}

#[test]
fn build_argument_errors_keep_their_messages() {
    let cases: [(&[&str], &str); 7] = [
        (
            &["build", "--r", "64"],
            "skeg-cli: '--r' is gone: the server sets the graph degree\n",
        ),
        (
            &["build", "--input"],
            "skeg-cli: missing value for '--input'\n",
        ),
        (
            &["build", "--bogus", "1"],
            "skeg-cli: unknown flag '--bogus'\n\nskeg-cli build",
        ),
        (
            &["build", "--output", "o"],
            "skeg-cli: 'build' requires --input\n",
        ),
        (
            &["build", "--input", "i"],
            "skeg-cli: 'build' requires --output\n",
        ),
        (
            &["build", "--input", "i", "--output", "o", "--name", ""],
            "skeg-cli: --name must not be empty\n",
        ),
        (
            &["build", "--l", "x"],
            "skeg-cli: '--l' expects an integer, got 'x'\n",
        ),
    ];
    for (args, want) in cases {
        let o = cli(args);
        assert!(!o.status.success(), "{args:?}");
        assert!(stderr(&o).starts_with(want), "{args:?}: {}", stderr(&o));
    }
}

#[test]
fn build_takes_the_last_of_a_repeated_flag() {
    // The existing builder's contract: a repeated flag overrides.
    let o = cli(&["build", "--input", "i", "--input", "j"]);
    assert_eq!(stderr(&o), "skeg-cli: 'build' requires --output\n");
}

#[test]
fn inspect_and_stats_require_their_operand() {
    let o = cli(&["inspect"]);
    assert!(!o.status.success());
    assert!(stderr(&o).starts_with("skeg-cli: 'inspect' requires <DATA-DIR>\n\nskeg-cli inspect"));
    let o = cli(&["stats"]);
    assert!(!o.status.success());
    assert!(stderr(&o).starts_with("skeg-cli: 'stats' requires <HOST:PORT>\n\nskeg-cli stats"));
}

#[test]
fn inspect_and_stats_help() {
    let o = cli(&["inspect", "x", "--help"]);
    assert!(o.status.success());
    assert!(stdout(&o).starts_with("skeg-cli inspect"));
    let o = cli(&["stats", "-h"]);
    assert!(o.status.success());
    assert!(stdout(&o).starts_with("skeg-cli stats"));
}

#[test]
fn inspect_of_a_missing_directory_fails() {
    let root = tempfile::TempDir::new().unwrap();
    let missing = root.path().join("absent");
    let o = cli(&["inspect", missing.to_str().unwrap()]);
    assert!(!o.status.success());
    assert!(
        stderr(&o).starts_with("skeg-cli: inspect failed:"),
        "{}",
        stderr(&o)
    );
}

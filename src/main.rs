#![deny(unsafe_code)]

//! `skeg-cli` CLI dispatch. Parsing lives in `args.rs`, the work in the
//! library.

use std::path::Path;
use std::process::ExitCode;

use skeg_cli::args::{self, AuthCommand, BuildArgs, Command, StatsLogin};
use skeg_cli::server::ServerSpec;
use skeg_cli::auth::secret::read_secret;
use skeg_cli::{build_index, inspect, stats};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("skeg-cli: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Result<(), String> {
    match args::parse(args, &|k| std::env::var_os(k))? {
        Command::Help(text) => {
            print!("{text}");
            Ok(())
        }
        Command::Version => {
            println!("skeg-cli {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Command::Build(b) => run_build(&b),
        Command::Inspect { dir, server } => run_inspect(&dir, &server),
        Command::Stats { addr, login } => run_stats(&addr, login.as_ref()),
        Command::Auth(cmd) => run_auth(&cmd),
    }
}

#[allow(clippy::cast_precision_loss)] // byte counts well under 2^53
fn run_build(b: &BuildArgs) -> Result<(), String> {
    let BuildArgs { input, output, name, opts } = b;
    eprintln!("building '{name}' from {} ...", input.display());
    let t0 = std::time::Instant::now();
    let stats = build_index(input, output, name, opts).map_err(|e| format!("build failed: {e}"))?;
    let secs = t0.elapsed().as_secs_f64();
    let mib = stats.bytes_disk as f64 / (1024.0 * 1024.0);
    eprintln!(
        "done in {secs:.1}s - {} vectors, dim {}, kind {}, {mib:.1} MiB on disk",
        stats.n, stats.dim, stats.kind
    );
    eprintln!("serve with: skeg --data-dir {}", output.display());
    Ok(())
}

/// The password is read and checked before anything touches the store.
fn run_auth(cmd: &AuthCommand) -> Result<(), String> {
    let source = match cmd {
        AuthCommand::Init { password, .. }
        | AuthCommand::UserCreate { password, .. }
        | AuthCommand::UserPasswd { password, .. } => Some(password),
        AuthCommand::UserDelete { .. }
        | AuthCommand::UserList { .. }
        | AuthCommand::Verify { .. } => None,
    };
    let password = source
        .map(read_secret)
        .transpose()
        .map_err(|e| format!("auth: {e}"))?;
    drop(password);
    Err("auth store operations are not available in this build".to_owned())
}

fn run_inspect(dir: &Path, server: &ServerSpec) -> Result<(), String> {
    let report = inspect::inspect(dir, server).map_err(|e| format!("inspect failed: {e}"))?;
    print!("{report}");
    Ok(())
}

fn run_stats(addr: &str, login: Option<&StatsLogin>) -> Result<(), String> {
    let password = login
        .map(|l| read_secret(&l.password))
        .transpose()
        .map_err(|e| format!("stats: {e}"))?;
    let creds = login.zip(password.as_deref()).map(|(l, p)| stats::Login { user: &l.user, password: p });
    let s = stats::fetch(addr, creds.as_ref()).map_err(|e| match e.kind() {
        std::io::ErrorKind::PermissionDenied => format!("stats: {e}"),
        _ => format!("stats failed: server at {addr} unavailable or not answering: {e}"),
    })?;
    print!("{s}");
    Ok(())
}

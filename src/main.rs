#![deny(unsafe_code)]

//! `skeg-cli` CLI dispatch. Parsing lives in `args.rs`, the work in the
//! library.

use std::path::Path;
use std::process::ExitCode;

use skeg_cli::args::{self, AuthCommand, BuildArgs, Command};
use skeg_cli::auth::secret::read_secret;
use skeg_cli::{BuildStats, build_index, inspect, stats};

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
        Command::Inspect(dir) => run_inspect(&dir),
        Command::Stats(addr) => run_stats(&addr),
        Command::Auth(cmd) => run_auth(&cmd),
    }
}

#[allow(clippy::cast_precision_loss)] // byte counts well under 2^53
fn run_build(b: &BuildArgs) -> Result<(), String> {
    let BuildArgs {
        input,
        output,
        name,
        config,
    } = b;
    eprintln!("building '{name}' from {} ...", input.display());
    let t0 = std::time::Instant::now();
    let stats: BuildStats =
        build_index(input, output, name, config).map_err(|e| format!("build failed: {e}"))?;
    let secs = t0.elapsed().as_secs_f64();
    let mib = (stats.graph_bytes + stats.vectors_bytes) as f64 / (1024.0 * 1024.0);
    eprintln!(
        "done in {secs:.1}s - {} vectors, dim {}, index {mib:.1} MiB",
        stats.n, stats.dim
    );
    eprintln!(
        "serve with: skeg --mode serve --data-dir {}",
        output.display()
    );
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

fn run_inspect(dir: &Path) -> Result<(), String> {
    let report = inspect::inspect(dir).map_err(|e| format!("inspect failed: {e}"))?;
    print!("{report}");
    Ok(())
}

fn run_stats(addr: &str) -> Result<(), String> {
    let s = stats::fetch(addr).map_err(|e| match e.kind() {
        std::io::ErrorKind::PermissionDenied => format!("stats: {e}"),
        _ => format!("stats failed: server at {addr} unavailable or not answering: {e}"),
    })?;
    print!("{s}");
    Ok(())
}

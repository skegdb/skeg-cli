#![deny(unsafe_code)]

//! `skeg-cli` CLI dispatch. Parsing lives in `args.rs`, the work in the
//! library.

use std::path::Path;
use std::process::ExitCode;

use skeg_cli::args::{self, AuthCommand, BackupCommand, BuildArgs, Command, StatsLogin};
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
        Command::Backup(cmd) => run_backup(&cmd),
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
    use skeg_cli::auth::store;
    let secret = |src| read_secret(src).map_err(|e| format!("auth: {e}"));
    let done = |r: std::io::Result<()>, what: String| {
        r.map_err(|e| format!("auth: {e}"))?;
        eprintln!("{what}; restart the server to apply it");
        Ok(())
    };
    match cmd {
        AuthCommand::Init { store: path, admin_user, admin_tenant, password, argon2 } => {
            let pw = secret(password)?;
            store::init(path, admin_user, admin_tenant, &pw, argon2).map_err(|e| format!("auth: {e}"))?;
            eprintln!(
                "created {} with {admin_user:?} in tenant {admin_tenant:?}; start the server with \
                 --tenant-auth {} --admin-tenant {admin_tenant}",
                path.display(),
                path.display()
            );
            Ok(())
        }
        AuthCommand::UserCreate { store: path, user, tenant, password, argon2 } => {
            let pw = secret(password)?;
            done(store::create(path, user, tenant, &pw, argon2), format!("created {user:?} in tenant {tenant:?}"))
        }
        AuthCommand::UserPasswd { store: path, user, password, argon2 } => {
            let pw = secret(password)?;
            done(store::passwd(path, user, &pw, argon2), format!("password of {user:?} replaced"))
        }
        AuthCommand::UserDelete { store: path, user } => done(store::delete(path, user), format!("deleted {user:?}")),
        AuthCommand::UserList { store: path, tenant, json } => {
            let logins = store::list(path, tenant.as_deref()).map_err(|e| format!("auth: {e}"))?;
            if *json {
                println!("{}", serde_json::to_string(&logins).map_err(|e| format!("auth: {e}"))?);
            } else {
                for l in &logins {
                    println!("{} tenant={}", l.user, l.tenant);
                }
            }
            Ok(())
        }
        AuthCommand::Verify { store: path } => {
            let (users, tenants) = store::verify(path).map_err(|e| format!("auth: {e}"))?;
            println!("ok: {users} users in {tenants} tenants");
            Ok(())
        }
    }
}

fn run_backup(cmd: &BackupCommand) -> Result<(), String> {
    use skeg_cli::backup::{self, Limits, ops};
    let fail = |e: std::io::Error| format!("backup: {e}");
    let report = match cmd {
        BackupCommand::Create(o) => {
            let r = ops::create(o).map_err(fail)?;
            eprintln!("wrote {}", o.output.display());
            r
        }
        BackupCommand::Restore(o) => {
            let r = ops::restore(o).map_err(fail)?;
            eprintln!("restored into {}", o.data_dir.display());
            r
        }
        BackupCommand::Verify(path) => {
            let file = std::fs::File::open(path).map_err(fail)?;
            let v = backup::verify(std::io::BufReader::new(file), &Limits::default()).map_err(|e| format!("backup: {e}"))?;
            println!(
                "ok: {:?} bundle of skeg {} ({} shards), {} files, {} bytes, sha256 {}",
                v.manifest.scope, v.manifest.server.version, v.manifest.shards, v.files_verified, v.data_bytes_verified, v.bundle_sha256
            );
            return Ok(());
        }
    };
    println!(
        "ok: {:?}, {} shards, {} files, {} bytes, bundle sha256 {}",
        report.scope, report.shards, report.files, report.data_bytes, report.bundle_sha256
    );
    Ok(())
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

//! The CLI's dispatch, shared by every binary: argv in, an exit code out.
//! Parsing is `args.rs`'s, the work the library's; this routes one to the
//! other and writes what the user sees through `output.rs`. The legacy
//! commands keep their exit codes: 0, or 1 for any failure.

use std::ffi::OsString;
use std::path::Path;

use crate::args::{self, AuthCommand, BackupCommand, BuildArgs, Command, StatsLogin};
use crate::auth::secret::read_secret;
use crate::error::CliExit;
use crate::server::ServerSpec;
use crate::{build_index, inspect, stats};

/// A line to stderr, through [`crate::output::err`].
macro_rules! e {
    ($($t:tt)*) => { crate::output::err(&format!("{}\n", format_args!($($t)*))) };
}

/// Stdout, a closed reader ending it quietly.
fn w(text: &str) -> Result<(), String> {
    crate::output::out(text).map_err(|e| format!("cannot write the output: {e}"))
}

/// Run the CLI on `args`, the arguments after the program's name.
#[must_use]
pub fn dispatch(args: &[OsString]) -> CliExit {
    let args: Result<Vec<String>, String> = args
        .iter()
        .enumerate()
        .map(|(i, a)| a.to_str().map(str::to_owned).ok_or_else(|| format!("argument {} is not UTF-8", i + 1)))
        .collect();
    match args.and_then(|a| run(&a)) {
        Ok(()) => CliExit { code: 0 },
        Err(e) => {
            e!("skeg-cli: {e}");
            CliExit { code: 1 }
        }
    }
}

fn run(args: &[String]) -> Result<(), String> {
    match args::parse(args, &|k| std::env::var_os(k))? {
        Command::Help(text) => {
            w(text)
        }
        Command::Version => {
            w(&format!("skeg-cli {}\n", env!("CARGO_PKG_VERSION")))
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
    e!("building '{name}' from {} ...", input.display());
    let t0 = std::time::Instant::now();
    let stats = build_index(input, output, name, opts).map_err(|e| format!("build failed: {e}"))?;
    let secs = t0.elapsed().as_secs_f64();
    let mib = stats.bytes_disk as f64 / (1024.0 * 1024.0);
    e!(
        "done in {secs:.1}s - {} vectors, dim {}, kind {}, {mib:.1} MiB on disk",
        stats.n, stats.dim, stats.kind
    );
    e!("serve with: skeg --data-dir {}", output.display());
    Ok(())
}

/// The password is read and checked before anything touches the store.
fn run_auth(cmd: &AuthCommand) -> Result<(), String> {
    use crate::auth::store;
    let secret = |src| read_secret(src).map_err(|e| format!("auth: {e}"));
    let done = |r: std::io::Result<()>, what: String| {
        r.map_err(|e| format!("auth: {e}"))?;
        e!("{what}; restart the server to apply it");
        Ok(())
    };
    match cmd {
        AuthCommand::Init { store: path, admin_user, admin_tenant, password, argon2 } => {
            let pw = secret(password)?;
            store::init(path, admin_user, admin_tenant, &pw, argon2).map_err(|e| format!("auth: {e}"))?;
            e!(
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
                w(&format!("{}\n", serde_json::to_string(&logins).map_err(|e| format!("auth: {e}"))?))?;
            } else {
                for l in &logins {
                    w(&format!("{} tenant={}\n", l.user, l.tenant))?;
                }
            }
            Ok(())
        }
        AuthCommand::Verify { store: path } => {
            let (users, tenants) = store::verify(path).map_err(|e| format!("auth: {e}"))?;
            w(&format!("ok: {users} users in {tenants} tenants\n"))
        }
    }
}

fn run_backup(cmd: &BackupCommand) -> Result<(), String> {
    use crate::backup::{self, Limits, ops};
    let fail = |e: std::io::Error| format!("backup: {e}");
    let report = match cmd {
        BackupCommand::Create(o) => {
            let r = ops::create(o).map_err(fail)?;
            e!("wrote {}", o.output.display());
            r
        }
        BackupCommand::Restore(o) => {
            let r = ops::restore(o).map_err(fail)?;
            e!("restored into {}", o.data_dir.display());
            r
        }
        BackupCommand::Verify(path) => {
            let file = std::fs::File::open(path).map_err(fail)?;
            let v = backup::verify(std::io::BufReader::new(file), &Limits::default()).map_err(|e| format!("backup: {e}"))?;
            return w(&format!(
                "ok: {:?} bundle of skeg {} ({} shards), {} files, {} bytes, sha256 {}\n",
                v.manifest.scope, v.manifest.server.version, v.manifest.shards, v.files_verified, v.data_bytes_verified, v.bundle_sha256
            ));
        }
    };
    w(&format!(
        "ok: {:?}, {} shards, {} files, {} bytes, bundle sha256 {}\n",
        report.scope, report.shards, report.files, report.data_bytes, report.bundle_sha256
    ))
}

fn run_inspect(dir: &Path, server: &ServerSpec) -> Result<(), String> {
    let report = inspect::inspect(dir, server).map_err(|e| format!("inspect failed: {e}"))?;
    w(&report.to_string())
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
    w(&s.to_string())
}

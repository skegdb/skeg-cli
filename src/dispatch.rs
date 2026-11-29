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

/// A command's usage on stdout: exit 0, or 1 when it cannot be written.
pub(crate) fn write_usage(text: &str) -> CliExit {
    w(text).map_or(CliExit { code: 1 }, |()| CliExit { code: 0 })
}

/// A command's result on stdout: exit 0, or 1 when it cannot be written.
pub(crate) fn write_out(text: &str) -> CliExit {
    write_usage(text)
}

/// Bytes as they are on stdout, a closed reader ending it quietly.
pub(crate) fn write_bytes(b: &[u8]) -> CliExit {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    match out.write_all(b).and_then(|()| out.flush()) {
        Ok(()) => CliExit { code: 0 },
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => CliExit { code: 0 },
        Err(e) => {
            e!("skeg-cli: cannot write the output: {e}");
            CliExit { code: 1 }
        }
    }
}

/// Run the CLI on `args`, the arguments after the program's name.
#[must_use]
pub fn dispatch(args: &[OsString]) -> CliExit {
    let args: Result<Vec<String>, String> = args
        .iter()
        .enumerate()
        .map(|(i, a)| {
            a.to_str()
                .map(str::to_owned)
                .ok_or_else(|| format!("argument {} is not UTF-8", i + 1))
        })
        .collect();
    if let Ok(a) = &args
        && a.first().map(String::as_str) == Some("profile")
    {
        return run_profile(&a[1..], &|k| std::env::var_os(k));
    }
    if let Ok(a) = &args
        && a.first().map(String::as_str) == Some("status")
    {
        return run_status(&a[1..], &|k| std::env::var_os(k));
    }
    if let Ok(a) = &args
        && a.first().map(String::as_str) == Some("doctor")
    {
        return run_doctor(&a[1..], &|k| std::env::var_os(k));
    }
    if let Ok(a) = &args
        && a.first().map(String::as_str) == Some("index")
    {
        return run_index(&a[1..], &|k| std::env::var_os(k));
    }
    if let Ok(a) = &args
        && a.first().map(String::as_str) == Some("kv")
    {
        return crate::kv::run(&a[1..], &|k| std::env::var_os(k));
    }
    if let Ok(a) = &args
        && a.first().map(String::as_str) == Some("vector")
    {
        return crate::vector::run(&a[1..], &|k| std::env::var_os(k));
    }
    if let Ok(a) = &args
        && a.first().map(String::as_str) == Some("quota")
    {
        return run_quota(&a[1..], &|k| std::env::var_os(k));
    }
    if let Ok(a) = &args
        && a.first().map(String::as_str) == Some("tenant")
    {
        return run_tenant(&a[1..], &|k| std::env::var_os(k));
    }
    if let Ok(a) = &args
        && a.first().map(String::as_str) == Some("maintenance")
    {
        return run_maintenance(&a[1..], &|k| std::env::var_os(k));
    }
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
        Command::Help(text) => w(text),
        Command::Version => w(&format!("skeg-cli {}\n", env!("CARGO_PKG_VERSION"))),
        Command::Build(b) => run_build(&b),
        Command::Inspect { dir, server } => run_inspect(&dir, &server),
        Command::Stats { addr, login } => run_stats(&addr, login.as_ref()),
        Command::Auth(cmd) => run_auth(&cmd),
        Command::Backup(cmd) => run_backup(&cmd),
    }
}

#[allow(clippy::cast_precision_loss)] // byte counts well under 2^53
fn run_build(b: &BuildArgs) -> Result<(), String> {
    let BuildArgs {
        input,
        output,
        name,
        opts,
    } = b;
    e!("building '{name}' from {} ...", input.display());
    let t0 = std::time::Instant::now();
    let stats = build_index(input, output, name, opts).map_err(|e| format!("build failed: {e}"))?;
    let secs = t0.elapsed().as_secs_f64();
    let mib = stats.bytes_disk as f64 / (1024.0 * 1024.0);
    e!(
        "done in {secs:.1}s - {} vectors, dim {}, kind {}, {mib:.1} MiB on disk",
        stats.n,
        stats.dim,
        stats.kind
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
        AuthCommand::Init {
            store: path,
            admin_user,
            admin_tenant,
            password,
            argon2,
        } => {
            let pw = secret(password)?;
            store::init(path, admin_user, admin_tenant, &pw, argon2)
                .map_err(|e| format!("auth: {e}"))?;
            e!(
                "created {} with {admin_user:?} in tenant {admin_tenant:?}; start the server with \
                 --tenant-auth {} --admin-tenant {admin_tenant}",
                path.display(),
                path.display()
            );
            Ok(())
        }
        AuthCommand::UserCreate {
            store: path,
            user,
            tenant,
            password,
            argon2,
        } => {
            let pw = secret(password)?;
            done(
                store::create(path, user, tenant, &pw, argon2),
                format!("created {user:?} in tenant {tenant:?}"),
            )
        }
        AuthCommand::UserPasswd {
            store: path,
            user,
            password,
            argon2,
        } => {
            let pw = secret(password)?;
            done(
                store::passwd(path, user, &pw, argon2),
                format!("password of {user:?} replaced"),
            )
        }
        AuthCommand::UserDelete { store: path, user } => {
            done(store::delete(path, user), format!("deleted {user:?}"))
        }
        AuthCommand::UserList {
            store: path,
            tenant,
            json,
        } => {
            let logins = store::list(path, tenant.as_deref()).map_err(|e| format!("auth: {e}"))?;
            if *json {
                w(&format!(
                    "{}\n",
                    serde_json::to_string(&logins).map_err(|e| format!("auth: {e}"))?
                ))?;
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
            let v = backup::verify(std::io::BufReader::new(file), &Limits::default())
                .map_err(|e| format!("backup: {e}"))?;
            return w(&format!(
                "ok: {:?} bundle of skeg {} ({} shards), {} files, {} bytes, sha256 {}\n",
                v.manifest.scope,
                v.manifest.server.version,
                v.manifest.shards,
                v.files_verified,
                v.data_bytes_verified,
                v.bundle_sha256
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
    let creds = login.zip(password.as_deref()).map(|(l, p)| stats::Login {
        user: &l.user,
        password: p,
    });
    let s = stats::fetch(addr, creds.as_ref()).map_err(|e| match e.kind() {
        std::io::ErrorKind::PermissionDenied => format!("stats: {e}"),
        _ => format!("stats failed: server at {addr} unavailable or not answering: {e}"),
    })?;
    w(&s.to_string())
}

/// `profile ...`, a new command: exit 0, 1 (operational) or 2 (usage). With
/// `--json` anywhere in its arguments, a failure is a JSON v1 error on
/// stderr, even one the parser met before it could read the rest.
fn run_profile(args: &[String], env: &dyn Fn(&str) -> Option<OsString>) -> CliExit {
    let json = args.iter().any(|a| a == "--json");
    let command = format!("profile {}", args.first().map_or("", String::as_str));
    let fail = |e: crate::error::CliError| {
        if json {
            crate::output::err(&format!(
                "{}\n",
                crate::output::error_envelope(&command, &e)
            ));
        } else {
            e!("skeg-cli: {}", e.message);
        }
        CliExit { code: e.code as u8 }
    };
    let usage = |m: String| crate::error::CliError {
        code: crate::error::ErrorCode::Usage,
        message: m,
        write_outcome: None,
    };
    let cmd = match args::parse_profile(args) {
        Ok(Some(cmd)) => cmd,
        Ok(None) => {
            return w(args::PROFILE_USAGE).map_or(CliExit { code: 1 }, |()| CliExit { code: 0 });
        }
        Err(m) => return fail(usage(m)),
    };
    match profile_command(&cmd, env) {
        Ok(()) => CliExit { code: 0 },
        Err(e) => fail(e),
    }
}

fn profile_command(
    cmd: &args::ProfileCommand,
    env: &dyn Fn(&str) -> Option<OsString>,
) -> Result<(), crate::error::CliError> {
    use crate::error::{CliError, ErrorCode};
    use crate::output::{cell, envelope};
    use crate::profile::{self, Field, Source};
    use args::ProfileAction;
    let usage = |m: String| CliError {
        code: ErrorCode::Usage,
        message: m,
        write_outcome: None,
    };
    let out = |text: &str| {
        crate::output::out(text).map_err(|e| CliError {
            code: ErrorCode::Operational,
            message: e.to_string(),
            write_outcome: None,
        })
    };
    let path = cmd
        .client_config
        .clone()
        .or_else(|| profile::default_path(env))
        .ok_or_else(|| {
            usage(
                "no profiles file: give --client-config, or set SKEG_CLIENT__CONFIG or HOME"
                    .to_owned(),
            )
        })?;
    let set = |p: &Option<std::path::PathBuf>| if p.is_some() { "set" } else { "unset" };
    match &cmd.action {
        ProfileAction::Add(name) => {
            profile::validate_name(name)?;
            let new = profile::from_flags(&cmd.flags)?;
            profile::update(&path, |p| match p.profiles.entry(name.clone()) {
                std::collections::btree_map::Entry::Occupied(_) => {
                    Err(usage(format!("profile {name:?} exists; remove it first")))
                }
                std::collections::btree_map::Entry::Vacant(v) => {
                    v.insert(new);
                    Ok(())
                }
            })
        }
        ProfileAction::Use(name) => profile::update(&path, |p| {
            if !p.profiles.contains_key(name) {
                return Err(usage(format!("no profile {name:?} in the profiles file")));
            }
            p.default = Some(name.clone());
            Ok(())
        }),
        ProfileAction::Remove(name) => profile::update(&path, |p| {
            p.profiles
                .remove(name)
                .ok_or_else(|| usage(format!("no profile {name:?} in the profiles file")))?;
            if p.default.as_deref() == Some(name) {
                p.default = None;
            }
            Ok(())
        }),
        ProfileAction::List => {
            let p = profile::load(&path)?;
            if cmd.json {
                let rows: Vec<_> = p
                    .profiles
                    .iter()
                    .map(|(n, x)| {
                        serde_json::json!({"name": n, "addr": x.addr, "protocol": x.protocol, "user": x.user,
                            "password_file": set(&x.password_file), "connect_timeout_ms": x.connect_timeout_ms, "timeout_ms": x.timeout_ms})
                    })
                    .collect();
                let data = serde_json::json!({"default": p.default, "profiles": rows});
                return out(&format!(
                    "{}\n",
                    envelope("profile list", None, "ok", data, &[])
                ));
            }
            let mut text = String::new();
            for (n, x) in &p.profiles {
                let mark = if p.default.as_deref() == Some(n) {
                    "*"
                } else {
                    " "
                };
                text.push_str(&format!(
                    "{mark} {} {} {}\n",
                    cell(n),
                    cell(&x.addr),
                    cell(x.user.as_deref().unwrap_or("-"))
                ));
            }
            out(&text)
        }
        ProfileAction::Show(name) => {
            let p = profile::load(&path)?;
            let mut flags = cmd.flags.clone();
            if let Some(n) = name
                && flags.profile.replace(n.clone()).is_some()
            {
                return Err(usage(
                    "give the profile as NAME or --profile, not both".to_owned(),
                ));
            }
            let e = profile::resolve(&flags, env, &p)?;
            if e.addr.value.is_none() {
                return Err(usage(
                    "no address: give --addr, set SKEG_CLIENT__ADDR, or select a profile with one"
                        .to_owned(),
                ));
            }
            fn field<T: serde::Serialize>(f: &Field<T>) -> serde_json::Value {
                serde_json::json!({"value": f.value, "source": f.source})
            }
            let pw = Field {
                value: Some(set(&e.password_file.value)),
                source: e.password_file.source,
            };
            if cmd.json {
                let data = serde_json::json!({"profile": e.profile, "addr": field(&e.addr), "user": field(&e.user),
                    "password_file": field(&pw), "connect_timeout_ms": field(&e.connect_timeout_ms), "timeout_ms": field(&e.timeout_ms)});
                return out(&format!(
                    "{}\n",
                    envelope("profile show", e.addr.value.as_deref(), "ok", data, &[])
                ));
            }
            let src = |s: Source| {
                serde_json::to_value(s)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_owned))
                    .unwrap_or_default()
            };
            let line = |k: &str, v: Option<String>, s: Source| {
                format!(
                    "{k}: {} ({})\n",
                    cell(&v.unwrap_or_else(|| "-".to_owned())),
                    src(s)
                )
            };
            let mut text = format!("profile: {}\n", cell(e.profile.as_deref().unwrap_or("-")));
            text += &line("addr", e.addr.value.clone(), e.addr.source);
            text += &line("user", e.user.value.clone(), e.user.source);
            text += &line("password_file", pw.value.map(str::to_owned), pw.source);
            text += &line(
                "connect_timeout_ms",
                e.connect_timeout_ms.value.map(|v| v.to_string()),
                e.connect_timeout_ms.source,
            );
            text += &line(
                "timeout_ms",
                e.timeout_ms.value.map(|v| v.to_string()),
                e.timeout_ms.source,
            );
            out(&text)
        }
    }
}

/// A new command's failure: a JSON v1 error on stderr with `--json` among its
/// arguments, else a line; its exit code.
pub(crate) fn new_failure(args: &[String], command: &str, e: &crate::error::CliError) -> CliExit {
    if args.iter().any(|a| a == "--json") {
        crate::output::err(&format!("{}\n", crate::output::error_envelope(command, e)));
    } else {
        e!("skeg-cli: {}", e.message);
    }
    CliExit { code: e.code as u8 }
}

/// `status`: exit 0 when the server answers, whatever this login may read.
fn run_status(args: &[String], env: &dyn Fn(&str) -> Option<OsString>) -> CliExit {
    use crate::error::{CliError, ErrorCode};
    let usage = |m: String| CliError {
        code: ErrorCode::Usage,
        message: m,
        write_outcome: None,
    };
    let (watch, rest) = match args::take_watch(args) {
        Ok(w) => w,
        Err(m) => return new_failure(args, "status", &usage(m)),
    };
    let (args_all, args) = (args, rest.as_slice());
    let c = match args::parse_client(args, args::STATUS_USAGE) {
        Ok(Some(c)) if c.operands.is_empty() => c,
        Ok(Some(c)) => {
            return new_failure(
                args,
                "status",
                &usage(format!("'status' takes no operand ({:?})", c.operands[0])),
            );
        }
        Ok(None) => {
            return w(args::STATUS_USAGE).map_or(CliExit { code: 1 }, |()| CliExit { code: 0 });
        }
        Err(m) => return new_failure(args, "status", &usage(m)),
    };
    let run = || -> Result<String, CliError> {
        let file = match c
            .client_config
            .clone()
            .or_else(|| crate::profile::default_path(env))
        {
            Some(path) => crate::profile::load(&path)?,
            None => crate::profile::Profiles {
                schema_version: 1,
                ..Default::default()
            },
        };
        let e = crate::profile::resolve(&c.flags, env, &file)?;
        let login = crate::session::credentials(
            &e,
            c.no_input,
            std::io::IsTerminal::is_terminal(&std::io::stdin()),
        )?;
        if let Some(w) = &watch {
            let stop = interrupted();
            let end = crate::status::watch(
                &e,
                login.as_ref(),
                w.interval,
                w.count,
                c.json,
                stop,
                &mut |t| crate::output::out_live(t),
            )?;
            return Ok(if end == crate::status::WatchEnd::Interrupted {
                WATCH_INTERRUPTED.to_owned()
            } else {
                String::new()
            });
        }
        let data = crate::status::status(&e, login.as_ref())?;
        Ok(if c.json {
            format!(
                "{}\n",
                crate::output::envelope("status", e.addr.value.as_deref(), "ok", data, &[])
            )
        } else {
            crate::status::render(&data)
        })
    };
    match run() {
        Ok(t) if t == WATCH_INTERRUPTED => CliExit {
            code: ErrorCode::Interrupted as u8,
        },
        Ok(text) => w(&text).map_or(CliExit { code: 1 }, |()| CliExit { code: 0 }),
        Err(e) => new_failure(args_all, "status", &e),
    }
}

/// What a watch ended by Ctrl-C returns, to exit 130 with nothing more written.
const WATCH_INTERRUPTED: &str = "\0watch interrupted";

/// Ctrl-C, as a flag a watch reads between samples: the first press ends it
/// after the sample in flight.
#[allow(unsafe_code)]
fn interrupted() -> &'static std::sync::atomic::AtomicBool {
    static STOP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    extern "C" fn on_sigint(_: libc::c_int) {
        STOP.store(true, std::sync::atomic::Ordering::SeqCst);
    }
    // SAFETY: the handler only stores to an atomic, which is signal-safe.
    unsafe { libc::signal(libc::SIGINT, on_sigint as *const () as libc::sighandler_t) };
    &STOP
}

/// `doctor`: exit 0 when every section is ok, 3 when one is not.
fn run_doctor(args: &[String], env: &dyn Fn(&str) -> Option<OsString>) -> CliExit {
    use crate::error::{CliError, ErrorCode};
    let usage = |m: String| CliError {
        code: ErrorCode::Usage,
        message: m,
        write_outcome: None,
    };
    let (local, output, rest) = match args::take_doctor(args) {
        Ok(t) => t,
        Err(m) => return new_failure(args, "doctor", &usage(m)),
    };
    let c = match args::parse_client(&rest, args::DOCTOR_USAGE) {
        Ok(Some(c)) if c.operands.is_empty() => c,
        Ok(Some(c)) => {
            return new_failure(
                args,
                "doctor",
                &usage(format!("'doctor' takes no operand ({:?})", c.operands[0])),
            );
        }
        Ok(None) => {
            return w(args::DOCTOR_USAGE).map_or(CliExit { code: 1 }, |()| CliExit { code: 0 });
        }
        Err(m) => return new_failure(args, "doctor", &usage(m)),
    };
    if let Some(o) = &output
        && std::fs::symlink_metadata(o).is_ok()
    {
        return new_failure(
            args,
            "doctor",
            &usage(format!(
                "{} exists: the report is never written over a file",
                o.display()
            )),
        );
    }
    let profiles = c
        .client_config
        .clone()
        .or_else(|| crate::profile::default_path(env));
    let (data, all_ok) = crate::doctor::doctor(profiles.as_deref(), &c.flags, env, local);
    let target = data["sections"]["client"]["details"]["addr"]["value"]
        .as_str()
        .map(str::to_owned);
    let report = format!(
        "{}\n",
        crate::output::envelope(
            "doctor",
            target.as_deref(),
            if all_ok { "ok" } else { "problems" },
            data.clone(),
            &[]
        )
    );
    if let Some(o) = &output
        && let Err(e) = crate::doctor::write_report(o, &report)
    {
        let code = if e.kind() == std::io::ErrorKind::AlreadyExists {
            ErrorCode::Usage
        } else {
            ErrorCode::Operational
        };
        return new_failure(
            args,
            "doctor",
            &CliError {
                code,
                message: format!("{}: {e}", o.display()),
                write_outcome: None,
            },
        );
    }
    let text = if c.json {
        report
    } else {
        crate::doctor::render(&data)
    };
    match w(&text) {
        Ok(()) => CliExit {
            code: if all_ok { 0 } else { ErrorCode::Partial as u8 },
        },
        Err(_) => CliExit { code: 1 },
    }
}

/// The session a client command runs over: its connection resolved, its
/// credentials read before connecting.
pub(crate) fn client_session(
    c: &args::ClientArgs,
    env: &dyn Fn(&str) -> Option<OsString>,
) -> Result<(crate::profile::Effective, crate::session::Session), crate::error::CliError> {
    let e = resolve_client(c, env)?;
    let session = session_for(&e, c)?;
    Ok((e, session))
}

/// The connection a client command resolves to: read once, so whatever is
/// asked of the user and whatever is sent name the same target.
pub(crate) fn resolve_client(
    c: &args::ClientArgs,
    env: &dyn Fn(&str) -> Option<OsString>,
) -> Result<crate::profile::Effective, crate::error::CliError> {
    let file = match c
        .client_config
        .clone()
        .or_else(|| crate::profile::default_path(env))
    {
        Some(path) => crate::profile::load(&path)?,
        None => crate::profile::Profiles {
            schema_version: 1,
            ..Default::default()
        },
    };
    crate::profile::resolve(&c.flags, env, &file)
}

/// A session to the target `e` already names: its credentials read before
/// connecting.
pub(crate) fn session_for(
    e: &crate::profile::Effective,
    c: &args::ClientArgs,
) -> Result<crate::session::Session, crate::error::CliError> {
    let login = crate::session::credentials(
        e,
        c.no_input,
        std::io::IsTerminal::is_terminal(&std::io::stdin()),
    )?;
    crate::session::Session::open(&crate::session::Target::from_effective(e)?, login.as_ref())
}

/// `index list|describe NAME`.
fn run_index(args: &[String], env: &dyn Fn(&str) -> Option<OsString>) -> CliExit {
    use crate::error::{CliError, ErrorCode};
    let usage = |m: String| CliError {
        code: ErrorCode::Usage,
        message: m,
        write_outcome: None,
    };
    let verb = args.first().map(String::as_str);
    let command = format!("index {}", verb.unwrap_or(""));
    let (iw, rest) = match args::take_index_write(&args[1.min(args.len())..]) {
        Ok(t) => t,
        Err(m) => return new_failure(args, &command, &usage(m)),
    };
    let c = match verb {
        None | Some("-h" | "--help") => {
            return w(args::INDEX_USAGE).map_or(CliExit { code: 1 }, |()| CliExit { code: 0 });
        }
        Some("create" | "drop") => match args::parse_client(&rest, args::INDEX_USAGE) {
            Ok(Some(c)) => {
                return run_index_write(args, &command, verb == Some("create"), &c, &iw, env);
            }
            Ok(None) => {
                return w(args::INDEX_USAGE).map_or(CliExit { code: 1 }, |()| CliExit { code: 0 });
            }
            Err(m) => return new_failure(args, &command, &usage(m)),
        },
        Some("list" | "describe") if iw != args::IndexWrite::default() => {
            return new_failure(
                args,
                &command,
                &usage(format!("'{command}' takes no create or drop flag")),
            );
        }
        Some("list" | "describe") => match args::parse_client(&rest, args::INDEX_USAGE) {
            Ok(Some(c)) => c,
            Ok(None) => {
                return w(args::INDEX_USAGE).map_or(CliExit { code: 1 }, |()| CliExit { code: 0 });
            }
            Err(m) => return new_failure(args, &command, &usage(m)),
        },
        Some(other) => {
            return new_failure(
                args,
                &command,
                &usage(format!(
                    "unknown index command '{other}'\n\n{}",
                    args::INDEX_USAGE
                )),
            );
        }
    };
    let name = match (verb, c.operands.as_slice()) {
        (Some("list"), []) => None,
        (Some("describe"), [n]) => Some(n.clone()),
        _ => {
            return new_failure(
                args,
                &command,
                &usage(format!(
                    "'{command}' takes {}",
                    if verb == Some("list") {
                        "no operand"
                    } else {
                        "one index name"
                    }
                )),
            );
        }
    };
    let run = || -> Result<String, CliError> {
        let (e, mut s) = client_session(&c, env)?;
        let target = e.addr.value.clone();
        Ok(match &name {
            None => {
                let rows = crate::index::list(&mut s)?;
                if c.json {
                    format!(
                        "{}\n",
                        crate::output::envelope(
                            &command,
                            target.as_deref(),
                            "ok",
                            serde_json::json!({"indexes": rows}),
                            &[]
                        )
                    )
                } else {
                    crate::index::render_list(&rows)
                }
            }
            Some(n) => {
                let info = crate::index::describe(&mut s, n)?;
                if c.json {
                    format!(
                        "{}\n",
                        crate::output::envelope(
                            &command,
                            target.as_deref(),
                            "ok",
                            serde_json::json!({"index": n, "info": info}),
                            &[]
                        )
                    )
                } else {
                    crate::index::render_info(n, &info)
                }
            }
        })
    };
    match run() {
        Ok(text) => w(&text).map_or(CliExit { code: 1 }, |()| CliExit { code: 0 }),
        Err(e) => new_failure(args, &command, &e),
    }
}

/// Ask on the terminal whether to go on: true only for y or yes.
fn confirm(question: &str) -> Result<bool, crate::error::CliError> {
    use std::io::{BufRead, Write};
    let tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|e| crate::error::CliError {
            code: crate::error::ErrorCode::Usage,
            message: format!("cannot ask on the terminal ({e}); give --yes"),
            write_outcome: None,
        })?;
    let _ = write!(&tty, "{question} [y/N] ");
    let mut line = String::new();
    let _ = std::io::BufReader::new(&tty).read_line(&mut line);
    Ok(matches!(line.trim(), "y" | "Y" | "yes" | "YES"))
}

/// `index create NAME ...` and `index drop NAME`.
fn run_index_write(
    args: &[String],
    command: &str,
    create: bool,
    c: &args::ClientArgs,
    iw: &args::IndexWrite,
    env: &dyn Fn(&str) -> Option<OsString>,
) -> CliExit {
    use crate::error::{CliError, ErrorCode};
    let usage = |m: String| CliError {
        code: ErrorCode::Usage,
        message: m,
        write_outcome: None,
    };
    let fail = |e: CliError| new_failure(args, command, &e);
    let [name] = c.operands.as_slice() else {
        return fail(usage(format!("'{command}' takes one index name")));
    };
    if create {
        if iw.yes {
            return fail(usage("--yes is for drop".to_owned()));
        }
        let number = |what: &str, v: &Option<String>| -> Result<Option<u64>, CliError> {
            v.as_ref()
                .map(|s| {
                    s.parse::<u64>()
                        .ok()
                        .filter(|n| *n > 0)
                        .ok_or_else(|| usage(format!("--{what} {s:?} is not a positive number")))
                })
                .transpose()
        };
        let spec = (|| -> Result<crate::index::Create, CliError> {
            let dim = number("dim", &iw.dim)?
                .ok_or_else(|| usage("'index create' requires --dim".to_owned()))?;
            let backend = iw
                .backend
                .clone()
                .ok_or_else(|| usage("'index create' requires --backend disk|flat".to_owned()))?;
            let persistence = match (backend.as_str(), iw.persistence.as_deref()) {
                ("disk", None | Some("durable")) => "durable",
                ("disk", Some(p)) => return Err(usage(format!("a disk index is its files: --persistence {p} is not offered"))),
                ("flat", Some("ephemeral")) => "ephemeral",
                ("flat", _) => return Err(usage("a flat index holds its data in memory only: say so with --persistence ephemeral (its data is lost at restart)".to_owned())),
                (b, _) => return Err(usage(format!("--backend {b}: disk or flat"))),
            };
            Ok(crate::index::Create {
                name: name.clone(),
                dim,
                kind: iw.kind.clone(),
                backend,
                persistence: persistence.to_owned(),
                l: number("l", &iw.l)?,
                if_not_exists: iw.if_not_exists,
            })
        })();
        let spec = match spec {
            Ok(s) => s,
            Err(e) => return fail(e),
        };
        let (e, mut s) = match client_session(c, env) {
            Ok(t) => t,
            Err(e) => return fail(e),
        };
        let created = match crate::index::create(&mut s, &spec) {
            Ok(c) => c,
            Err(e) => return fail(e),
        };
        let flat_note = (spec.backend == "flat")
            .then_some("flat: its data is held in memory only and lost at restart");
        let (verified, effective, why) = match created.effective {
            Ok(v) => (true, v, None),
            Err(err) => (false, serde_json::Value::Null, Some(err.message)),
        };
        let outcome = if verified { "ok" } else { "created_unverified" };
        let created_flag = if spec.if_not_exists {
            serde_json::Value::Null
        } else {
            serde_json::json!(true)
        };
        let warnings: Vec<String> = flat_note
            .map(str::to_owned)
            .into_iter()
            .chain(why.clone())
            .collect();
        let text = if c.json {
            let data = serde_json::json!({"index": name, "created": created_flag, "verified": verified, "effective": effective, "requested": spec_json(&spec)});
            format!(
                "{}\n",
                crate::output::envelope(command, e.addr.value.as_deref(), outcome, data, &warnings)
            )
        } else {
            let mut t = if spec.if_not_exists {
                format!(
                    "index {} exists with these parameters (created now or before)\n",
                    crate::output::cell(name)
                )
            } else {
                format!("created index {}\n", crate::output::cell(name))
            };
            match &why {
                None => t += &crate::index::render_info(name, &effective),
                Some(w) => {
                    t += &format!(
                        "its parameters could not be read back: {}\n",
                        crate::output::cell(w)
                    )
                }
            }
            if let Some(n) = flat_note {
                t += &format!("note: {n}\n");
            }
            t
        };
        return match w(&text) {
            Ok(()) => CliExit {
                code: if verified {
                    0
                } else {
                    ErrorCode::Partial as u8
                },
            },
            Err(_) => CliExit { code: 1 },
        };
    }
    if iw
        != &(args::IndexWrite {
            yes: iw.yes,
            ..args::IndexWrite::default()
        })
    {
        return fail(usage("'index drop' takes no create flag".to_owned()));
    }
    let effective = match resolve_client(c, env) {
        Ok(e) => e,
        Err(e) => return fail(e),
    };
    let question = format!(
        "drop index {} on {} (profile {}), with all its data?",
        crate::output::cell(name),
        crate::output::cell(effective.addr.value.as_deref().unwrap_or("-")),
        crate::output::cell(effective.profile.as_deref().unwrap_or("-"))
    );
    if let Err(e) = confirmed(c, iw.yes, command, &question) {
        return fail(e);
    }
    // The target asked about is the target sent to: resolved once, above.
    let e = effective;
    let mut s = match session_for(&e, c) {
        Ok(s) => s,
        Err(e) => return fail(e),
    };
    if let Err(err) = crate::index::drop_index(&mut s, name) {
        return fail(err);
    }
    let text = if c.json {
        format!(
            "{}\n",
            crate::output::envelope(
                command,
                e.addr.value.as_deref(),
                "ok",
                serde_json::json!({"index": name, "dropped": true}),
                &[]
            )
        )
    } else {
        format!("dropped index {}\n", crate::output::cell(name))
    };
    w(&text).map_or(CliExit { code: 1 }, |()| CliExit { code: 0 })
}

fn spec_json(s: &crate::index::Create) -> serde_json::Value {
    serde_json::json!({"dim": s.dim, "kind": s.kind, "backend": s.backend, "persistence": s.persistence, "l": s.l, "if_not_exists": s.if_not_exists})
}

/// `quota show TENANT` and `quota set TENANT --max-vectors V --max-disk-bytes V`.
fn run_quota(args: &[String], env: &dyn Fn(&str) -> Option<OsString>) -> CliExit {
    use crate::error::{CliError, ErrorCode};
    use crate::quota::{Limit, limits_json};
    let usage = |m: String| CliError {
        code: ErrorCode::Usage,
        message: m,
        write_outcome: None,
    };
    let verb = args.first().map(String::as_str);
    let command = format!("quota {}", verb.unwrap_or(""));
    let fail = |e: CliError| new_failure(args, &command, &e);
    if matches!(verb, None | Some("-h" | "--help")) {
        return w(args::QUOTA_USAGE).map_or(CliExit { code: 1 }, |()| CliExit { code: 0 });
    }
    let (mut mv, mut md, mut rest) = (None, None, Vec::new());
    let mut it = args[1..].iter();
    while let Some(a) = it.next() {
        let slot = match a.as_str() {
            "--max-vectors" => &mut mv,
            "--max-disk-bytes" => &mut md,
            _ => {
                rest.push(a.clone());
                continue;
            }
        };
        if slot.is_some() {
            return fail(usage(format!("'{a}' is given twice")));
        }
        let Some(v) = it.next() else {
            return fail(usage(format!("missing value for '{a}'")));
        };
        match Limit::parse_arg(v) {
            Ok(l) => *slot = Some(l),
            Err(m) => return fail(usage(format!("{a}: {m}"))),
        }
    }
    let c = match args::parse_client(&rest, args::QUOTA_USAGE) {
        Ok(Some(c)) => c,
        Ok(None) => {
            return w(args::QUOTA_USAGE).map_or(CliExit { code: 1 }, |()| CliExit { code: 0 });
        }
        Err(m) => return fail(usage(m)),
    };
    let [tenant] = c.operands.as_slice() else {
        return fail(usage(format!("'{command}' takes one tenant name")));
    };
    let requested = match (verb, mv, md) {
        (Some("show"), None, None) => None,
        (Some("show"), ..) => return fail(usage("'quota show' takes no limit".to_owned())),
        (Some("set"), Some(v), Some(d)) => Some((v, d)),
        (Some("set"), ..) => {
            return fail(usage(
                "'quota set' takes both --max-vectors and --max-disk-bytes".to_owned(),
            ));
        }
        (Some(other), ..) => {
            return fail(usage(format!(
                "unknown quota command '{other}'\n\n{}",
                args::QUOTA_USAGE
            )));
        }
        (None, ..) => unreachable!("help handled above"),
    };
    let (e, mut s) = match client_session(&c, env) {
        Ok(t) => t,
        Err(e) => return fail(e),
    };
    let target = e.addr.value.clone();
    let (data, outcome, code) = match requested {
        None => match crate::quota::show(&mut s, tenant) {
            Ok(l) => (
                serde_json::json!({"tenant": tenant, "observed": limits_json(l)}),
                "ok",
                0,
            ),
            Err(e) => return fail(e),
        },
        Some((v, d)) => match crate::quota::set(&mut s, tenant, v, d) {
            Ok(set) => {
                let verified = set.observed.is_ok();
                let observed = set
                    .observed
                    .as_ref()
                    .map_or(serde_json::Value::Null, |l| limits_json(*l));
                // Read back is one fact, matching what was asked for another:
                // a difference is named, the set is not sent again, and
                // nothing is guessed about why.
                let mut differs = serde_json::Map::new();
                if let Ok((ov, od)) = &set.observed {
                    for (k, asked, seen) in [("max_vectors", v, *ov), ("max_disk_bytes", d, *od)] {
                        if asked != seen {
                            differs.insert(k.to_owned(), serde_json::json!({"requested": asked.json(), "observed": seen.json()}));
                        }
                    }
                }
                let matches = verified.then_some(differs.is_empty());
                let mut data = serde_json::json!({"tenant": tenant, "requested": limits_json((v, d)), "observed": observed, "durable": set.durable, "verified": verified, "matches_requested": matches});
                if !differs.is_empty() {
                    data["differs"] = serde_json::Value::Object(differs);
                }
                if let Err(err) = &set.observed {
                    data["read_back_error"] = serde_json::json!(err.message);
                }
                let outcome = match (set.durable, verified, matches == Some(true)) {
                    (_, false, _) => "applied_unverified",
                    (true, true, true) => "ok",
                    (true, true, false) => "applied_differs",
                    (false, true, true) => "applied_not_durable",
                    (false, true, false) => "applied_not_durable_differs",
                };
                (
                    data,
                    outcome,
                    if outcome == "ok" {
                        0
                    } else {
                        ErrorCode::Partial as u8
                    },
                )
            }
            Err(e) => return fail(e),
        },
    };
    let text = if c.json {
        format!(
            "{}\n",
            crate::output::envelope(&command, target.as_deref(), outcome, data, &[])
        )
    } else {
        let lim =
            |v: &serde_json::Value, k: &str| crate::output::cell(v[k].as_str().unwrap_or("-"));
        let mut t = format!("tenant {}\n", crate::output::cell(tenant));
        if let Some(r) = data.get("requested") {
            t += &format!(
                "requested: max_vectors {} max_disk_bytes {}\n",
                lim(r, "max_vectors"),
                lim(r, "max_disk_bytes")
            );
        }
        match data.get("observed").filter(|o| !o.is_null()) {
            Some(o) => {
                t += &format!(
                    "observed:  max_vectors {} max_disk_bytes {}\n",
                    lim(o, "max_vectors"),
                    lim(o, "max_disk_bytes")
                )
            }
            None => t += "observed:  not read back (applied, unverified)\n",
        }
        if data["durable"] == false {
            t += "note: applied, not durable yet (NOTDURABLE)\n";
        }
        if data["matches_requested"] == false {
            t += "note: the limits read back are not the limits asked for; the set was not sent again\n";
        }
        t
    };
    w(&text).map_or(CliExit { code: 1 }, |()| CliExit { code })
}

/// A destructive command's confirmation, before anything is connected: --yes,
/// or a yes on the terminal; --no-input or no terminal without --yes refused.
pub(crate) fn confirmed(
    c: &args::ClientArgs,
    yes: bool,
    command: &str,
    question: &str,
) -> Result<(), crate::error::CliError> {
    use crate::error::{CliError, ErrorCode};
    if yes {
        return Ok(());
    }
    let usage = |m: String| CliError {
        code: ErrorCode::Usage,
        message: m,
        write_outcome: None,
    };
    if c.no_input {
        return Err(usage(format!(
            "'{command}' with --no-input needs --yes: no confirmation is asked"
        )));
    }
    if !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        return Err(usage(format!(
            "'{command}' needs --yes when no terminal can confirm it"
        )));
    }
    if confirm(question)? {
        Ok(())
    } else {
        Err(CliError {
            code: ErrorCode::Operational,
            message: "not confirmed: nothing was sent".to_owned(),
            write_outcome: Some(crate::error::WriteOutcome::NotSent),
        })
    }
}

/// `tenant erase|delete TENANT [--yes]`.
fn run_tenant(args: &[String], env: &dyn Fn(&str) -> Option<OsString>) -> CliExit {
    use crate::error::{CliError, ErrorCode};
    let usage = |m: String| CliError {
        code: ErrorCode::Usage,
        message: m,
        write_outcome: None,
    };
    let verb = args.first().map(String::as_str);
    let command = format!("tenant {}", verb.unwrap_or(""));
    let fail = |e: CliError| new_failure(args, &command, &e);
    let delete = match verb {
        None | Some("-h" | "--help") => {
            return w(args::TENANT_USAGE).map_or(CliExit { code: 1 }, |()| CliExit { code: 0 });
        }
        Some("erase") => false,
        Some("delete") => true,
        Some(other) => {
            return fail(usage(format!(
                "unknown tenant command '{other}'\n\n{}",
                args::TENANT_USAGE
            )));
        }
    };
    let mut yes = false;
    let mut rest = Vec::new();
    for a in &args[1..] {
        if a == "--yes" {
            if std::mem::replace(&mut yes, true) {
                return fail(usage("'--yes' is given twice".to_owned()));
            }
        } else {
            rest.push(a.clone());
        }
    }
    let c = match args::parse_client(&rest, args::TENANT_USAGE) {
        Ok(Some(c)) => c,
        Ok(None) => {
            return w(args::TENANT_USAGE).map_or(CliExit { code: 1 }, |()| CliExit { code: 0 });
        }
        Err(m) => return fail(usage(m)),
    };
    let [tenant] = c.operands.as_slice() else {
        return fail(usage(format!("'{command}' takes one tenant name")));
    };
    let e = match resolve_client(&c, env) {
        Ok(e) => e,
        Err(e) => return fail(e),
    };
    let question = crate::tenants::question(
        delete,
        tenant,
        e.addr.value.as_deref().unwrap_or("-"),
        e.profile.as_deref().unwrap_or("-"),
    );
    if let Err(err) = confirmed(&c, yes, &command, &question) {
        return fail(err);
    }
    // The target asked about is the target sent to: resolved once, above.
    let mut s = match session_for(&e, &c) {
        Ok(s) => s,
        Err(e) => return fail(e),
    };
    let data = match crate::tenants::run(&mut s, delete, tenant) {
        Ok(d) => d,
        Err(e) => return fail(e),
    };
    let text = if c.json {
        format!(
            "{}\n",
            crate::output::envelope(&command, e.addr.value.as_deref(), "ok", data, &[])
        )
    } else {
        crate::tenants::render(delete, &data)
    };
    w(&text).map_or(CliExit { code: 1 }, |()| CliExit { code: 0 })
}

/// `maintenance status INDEX [--check]` and `maintenance run JOB [INDEX]`.
fn run_maintenance(args: &[String], env: &dyn Fn(&str) -> Option<OsString>) -> CliExit {
    use crate::error::{CliError, ErrorCode};
    use crate::maintenance::Job;
    let usage = |m: String| CliError {
        code: ErrorCode::Usage,
        message: m,
        write_outcome: None,
    };
    let verb = args.first().map(String::as_str);
    let (job, skip) = match (verb, args.get(1).map(String::as_str)) {
        (None | Some("-h" | "--help"), _) => {
            return w(args::MAINTENANCE_USAGE)
                .map_or(CliExit { code: 1 }, |()| CliExit { code: 0 });
        }
        (Some("status"), _) => (None, 1),
        (Some("run"), Some("consolidate")) => (Some(Job::Consolidate), 2),
        (Some("run"), Some("reshard")) => (Some(Job::Reshard), 2),
        (Some("run"), Some("overlap")) => (Some(Job::Overlap), 2),
        (Some("run"), Some("reclaim")) => (Some(Job::Reclaim), 2),
        _ => {
            return new_failure(
                args,
                "maintenance",
                &usage(format!(
                    "unknown maintenance command\n\n{}",
                    args::MAINTENANCE_USAGE
                )),
            );
        }
    };
    let command = args[..skip].join(" ").replacen("", "maintenance ", 1);
    let fail = |e: CliError| new_failure(args, &command, &e);
    let (mut check, mut yes, mut tau, mut rest) = (false, false, None, Vec::new());
    let mut it = args[skip..].iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--check" if job.is_none() && !check => check = true,
            "--yes" if job == Some(Job::Reclaim) && !yes => yes = true,
            "--tau" if job == Some(Job::Overlap) && tau.is_none() => {
                let Some(v) = it.next() else {
                    return fail(usage("missing value for '--tau'".to_owned()));
                };
                if !v.parse::<f32>().is_ok_and(|t| t.is_finite() && t > 0.0) {
                    return fail(usage(format!("--tau {v:?} is not a positive number")));
                }
                tau = Some(v.clone());
            }
            "--check" | "--yes" | "--tau" => {
                return fail(usage(format!(
                    "'{a}' is given twice or does not go with '{command}'"
                )));
            }
            _ => rest.push(a.clone()),
        }
    }
    let c = match args::parse_client(&rest, args::MAINTENANCE_USAGE) {
        Ok(Some(c)) => c,
        Ok(None) => {
            return w(args::MAINTENANCE_USAGE)
                .map_or(CliExit { code: 1 }, |()| CliExit { code: 0 });
        }
        Err(m) => return fail(usage(m)),
    };
    let index = match (job, c.operands.as_slice()) {
        (Some(Job::Reclaim), []) => None,
        (Some(Job::Reclaim), _) => {
            return fail(usage(
                "'maintenance run reclaim' works on the whole store: it takes no index".to_owned(),
            ));
        }
        (_, [i]) => Some(i.clone()),
        _ => return fail(usage(format!("'{command}' takes one index name"))),
    };
    let e = match resolve_client(&c, env) {
        Ok(e) => e,
        Err(e) => return fail(e),
    };
    if job == Some(Job::Reclaim) {
        let question = format!(
            "reclaim space on the whole store at {} (profile {})? It compacts every shard and can take long.",
            crate::output::cell(e.addr.value.as_deref().unwrap_or("-")),
            crate::output::cell(e.profile.as_deref().unwrap_or("-"))
        );
        if let Err(err) = confirmed(&c, yes, &command, &question) {
            return fail(err);
        }
    }
    let mut s = match session_for(&e, &c) {
        Ok(s) => s,
        Err(e) => return fail(e),
    };
    let (data, code) = match job {
        None => {
            let name = index.as_deref().unwrap_or_default();
            let mut d = match crate::maintenance::health(&mut s, name) {
                Ok(d) => d,
                Err(e) => return fail(e),
            };
            let mut ok = d["healthy"] == true;
            if check {
                match crate::maintenance::check(&mut s, name) {
                    Ok(p) => {
                        ok &= p.is_empty();
                        d["problems"] = serde_json::Value::Array(p);
                    }
                    Err(e) => return fail(e),
                }
            }
            (d, if ok { 0 } else { ErrorCode::Partial as u8 })
        }
        Some(j) => match crate::maintenance::run(&mut s, j, index.as_deref(), tau.as_deref()) {
            Ok(d) => (d, 0),
            Err(e) => return fail(e),
        },
    };
    let text = if c.json {
        format!(
            "{}\n",
            crate::output::envelope(
                &command,
                e.addr.value.as_deref(),
                if code == 0 { "ok" } else { "attention" },
                data,
                &[]
            )
        )
    } else {
        let mut t = String::new();
        if let Some(m) = data.as_object() {
            for (k, v) in m {
                t += &format!(
                    "{}: {}\n",
                    crate::output::cell(k),
                    crate::output::cell(&v.as_str().map_or_else(|| v.to_string(), str::to_owned))
                );
            }
        }
        t
    };
    w(&text).map_or(CliExit { code: 1 }, |()| CliExit { code })
}

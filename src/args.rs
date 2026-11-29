//! Command-line parsing: argv to a [`Command`], or a usage error ready to
//! print. Nothing here touches the filesystem or the network.

use std::ffi::OsString;
use std::path::PathBuf;

use crate::auth::secret::SecretSource;
use crate::build::BuildOptions;
use crate::server::ServerSpec;

pub const USAGE: &str = concat!(
    "skeg-cli ",
    env!("CARGO_PKG_VERSION"),
    " - operator tools for skeg

USAGE:
    skeg-cli <COMMAND> [OPTIONS]

COMMANDS:
    build      Load a vector dataset into a new data directory.
    inspect    Report the indexes and size of a stopped data directory.
    stats      Fetch live counters from a running server.
    auth       Manage the logins of an auth store offline.
    backup     Create, verify or restore a bundle of a stopped store.
    profile    Manage the client's connection profiles.
    status     Whether a server answers, who it says it is, and what this login may read.
    doctor     Read-only checks of the client's setup and of the server's answers.
    index      List, describe, create and drop the indexes this login can see.
    kv         Read or write one key's value: get, set, append, incr, delete.
    vector     One vector by id (get, put, delete), or one search.
    quota      Show and set a tenant's limits (the server's admin).
    tenant     Erase a tenant's data, or delete the tenant (the server's admin).
    maintenance  An index's health and checks; consolidate, reshard, overlap, reclaim.

GLOBAL OPTIONS:
    -h, --help     Print this help.
    -V, --version  Print the version.

Run 'skeg-cli <COMMAND> --help' for command-specific options.
"
);

pub const BUILD_USAGE: &str = "\
skeg-cli build - load a vector dataset into a new data directory

USAGE:
    skeg-cli build --input <FILE> --output <DIR> [OPTIONS]

Starts a private skeg server on <DIR> (absent or empty), creates the
index, loads every row (row i gets id i), folds it into the graph and
stops the server. The store is written by the server itself, so the
same skeg version serves it:

    skeg --data-dir <DIR>

OPTIONS:
    --input  <FILE>   Dataset: .npy (NumPy 1.0, <f4, C order) or .fbin
                      ([u32 n][u32 dim][f32 data])
    --output <DIR>    New data directory (absent or empty)
    --name   <NAME>   Index name, 1-240 bytes of [A-Za-z0-9._-] [default: default]
    --kind   <KIND>   Vector code, e.g. tq2 or int8 [default: the server's]
    --l      <L>      Query-time search-list size [default: the server's]
    --server <PATH>   The skeg 0.8 binary [default: skeg on PATH]
";

pub const INSPECT_USAGE: &str = "\
skeg-cli inspect - offline introspection of a data directory

USAGE:
    skeg-cli inspect <DATA-DIR> [--server <PATH>]

Starts a private read-only skeg (--mode serve) on <DATA-DIR> and prints
its indexes (dim, kind, vectors, size) and the bytes the directory
occupies. The store's files are only read; a store that server cannot
open is reported with its refusal. Stop the store's own server first.

OPTIONS:
    --server <PATH>   The skeg 0.8 binary [default: skeg on PATH]
";

pub const STATS_USAGE: &str = "\
skeg-cli stats - fetch live stats from a running server

USAGE:
    skeg-cli stats <HOST:PORT> [--user <USER> (--password-file <FILE> | --password-stdin)]

Connects over RESP3 to <HOST:PORT> (skeg's default is 127.0.0.1:6379),
runs HELLO 3 (with AUTH when --user is given), SKEG.STATS, SKEG.SHARDS
and SKEG.VINDEX.LIST, and prints the result. Read-only; the connection
is closed before exit. A refused login is an error, never retried
anonymously. The password follows the rules of 'skeg-cli auth --help'.

SKEG.STATS and SKEG.SHARDS are the operator's: a server without
--tenant-auth answers them only when started with --admin-channel
loopback (to a client on a loopback address); one with --tenant-auth only
to its admin tenant. A refusal is reported as admin access required,
apart from a server that cannot be reached.
";

pub const AUTH_USAGE: &str = "\
skeg-cli auth - manage the logins of an auth store offline

USAGE:
    skeg-cli auth init --store <AUTH> --admin-user <USER> --admin-tenant <TENANT> <PASSWORD> [COST]
    skeg-cli auth user create --store <AUTH> --user <USER> --tenant <TENANT> <PASSWORD> [COST]
    skeg-cli auth user passwd --store <AUTH> --user <USER> <PASSWORD> [COST]
    skeg-cli auth user delete --store <AUTH> --user <USER>
    skeg-cli auth user list --store <AUTH> [--tenant <TENANT>] [--json]
    skeg-cli auth verify --store <AUTH>

PASSWORD, exactly one of:
    --password-file <FILE>   A regular file private to its owner (0600), not
                             a symlink; one trailing newline is dropped
    --password-stdin         Piped stdin, same rules
A password is never taken from argv or from the environment; at most
64 KiB, never empty.

COST, each optional (default: the library's Argon2id cost):
    --argon2-memory-kib <KIB>
    --argon2-iterations <N>
    --argon2-parallelism <N>

The server must be stopped; new credentials take effect at its restart.
Flag values cannot start with '-'.
";

pub const BACKUP_USAGE: &str = "\
skeg-cli backup - a verified bundle of a stopped store

USAGE:
    skeg-cli backup create --data-dir <DIR> --output <FILE> (--auth-store <AUTH> | --without-auth) [--server <PATH>]
    skeg-cli backup verify <FILE>
    skeg-cli backup restore <FILE> --data-dir <NEW-DIR> [--auth-store <NEW-AUTH>] [--server <PATH>]

create   Refuses while a server has the store open for writing (it takes
         the shared lock skeg takes on every shard). Copies every file of
         the data directory and, unless --without-auth, the auth store and
         its .quotas file; a file that changes during the copy fails the
         bundle. The output is written privately, verified, then published;
         it is never overwritten.
verify   Checks every entry of the bundle against its manifest. Writes
         nothing.
restore  Into a new data directory (and a new auth store for a full
         bundle), with the same skeg binary the bundle was made with. The
         bundle is verified, extracted beside the target, opened read-only
         by that server, and only then published.

--server <PATH>   The skeg 0.8 binary [default: skeg on PATH]
";

/// What the command line asks for.
#[derive(Debug)]
pub enum Command {
    /// Print this text on stdout and succeed.
    Help(&'static str),
    Version,
    Build(BuildArgs),
    Inspect {
        dir: PathBuf,
        server: ServerSpec,
    },
    Stats {
        addr: String,
        login: Option<StatsLogin>,
    },
    Auth(AuthCommand),
    Backup(BackupCommand),
}

#[derive(Debug)]
pub enum BackupCommand {
    Create(crate::backup::ops::CreateOptions),
    Verify(PathBuf),
    Restore(crate::backup::ops::RestoreOptions),
}

/// The login `stats` runs `HELLO 3 AUTH` with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatsLogin {
    pub user: String,
    pub password: SecretSource,
}

/// An `auth` operation on the store at `store`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthCommand {
    Init {
        store: PathBuf,
        admin_user: String,
        admin_tenant: String,
        password: SecretSource,
        argon2: Argon2Args,
    },
    UserCreate {
        store: PathBuf,
        user: String,
        tenant: String,
        password: SecretSource,
        argon2: Argon2Args,
    },
    UserPasswd {
        store: PathBuf,
        user: String,
        password: SecretSource,
        argon2: Argon2Args,
    },
    UserDelete {
        store: PathBuf,
        user: String,
    },
    UserList {
        store: PathBuf,
        tenant: Option<String>,
        json: bool,
    },
    Verify {
        store: PathBuf,
    },
}

/// Argon2 cost given on the command line; `None` keeps the default.
/// Validated by the hashing library before any write, not here.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Argon2Args {
    pub memory_kib: Option<u32>,
    pub iterations: Option<u32>,
    pub parallelism: Option<u32>,
}

/// The environment variable a password is sometimes expected in. It is
/// never read; an auth command taking a password refuses to run while it
/// is set, so the operator does not believe it was used.
pub const PASSWORD_ENV: &str = "SKEG_PASSWORD";

#[derive(Debug)]
pub struct BuildArgs {
    pub input: PathBuf,
    pub output: PathBuf,
    pub name: String,
    pub opts: BuildOptions,
}

/// Parse argv without the program name; `env` looks up an environment
/// variable.
///
/// # Errors
///
/// A usage error, as the message to print.
pub fn parse(args: &[String], env: &dyn Fn(&str) -> Option<OsString>) -> Result<Command, String> {
    match args.first().map(String::as_str) {
        Some("build") => parse_build(&args[1..]),
        Some("auth") => parse_auth(args, env),
        Some("inspect") => parse_inspect(args),
        Some("stats") => parse_stats(args, env),
        Some("backup") => parse_backup(args),
        None | Some("-h" | "--help") => Ok(Command::Help(USAGE)),
        Some("-V" | "--version") => Ok(Command::Version),
        Some(other) => Err(format!("unknown command '{other}'\n\n{USAGE}")),
    }
}

fn parse_build(args: &[String]) -> Result<Command, String> {
    let mut input: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut name = "default".to_owned();
    let mut opts = BuildOptions::default();

    let mut i = 0;
    while i < args.len() {
        let flag = args[i].as_str();
        if flag == "-h" || flag == "--help" {
            return Ok(Command::Help(BUILD_USAGE));
        }
        let value = args
            .get(i + 1)
            .ok_or_else(|| format!("missing value for '{flag}'"))?;
        match flag {
            "--input" => input = Some(PathBuf::from(value)),
            "--output" => output = Some(PathBuf::from(value)),
            "--name" => name.clone_from(value),
            "--kind" => opts.kind = Some(value.clone()),
            "--l" => opts.l = Some(parse_u32(value, flag)?),
            "--server" => {
                opts.server = ServerSpec {
                    bin: PathBuf::from(value),
                }
            }
            "--r" => return Err("'--r' is gone: the server sets the graph degree".to_owned()),
            other => return Err(format!("unknown flag '{other}'\n\n{BUILD_USAGE}")),
        }
        i += 2;
    }

    let input = input.ok_or("'build' requires --input")?;
    let output = output.ok_or("'build' requires --output")?;
    if name.is_empty() {
        return Err("--name must not be empty".to_owned());
    }
    Ok(Command::Build(BuildArgs {
        input,
        output,
        name,
        opts,
    }))
}

/// `inspect <DATA-DIR> [--server PATH]`.
fn parse_inspect(args: &[String]) -> Result<Command, String> {
    let Some((dir, mut f)) = operand_then_flags(
        args,
        INSPECT_USAGE,
        "'inspect' requires <DATA-DIR>",
        &["--server"],
        &[],
    )?
    else {
        return Ok(Command::Help(INSPECT_USAGE));
    };
    let server = f
        .take("--server")
        .map_or_else(ServerSpec::default, |bin| ServerSpec {
            bin: PathBuf::from(bin),
        });
    Ok(Command::Inspect {
        dir: PathBuf::from(dir),
        server,
    })
}

/// `stats <HOST:PORT> [--user USER (--password-file FILE | --password-stdin)]`.
fn parse_stats(args: &[String], env: &dyn Fn(&str) -> Option<OsString>) -> Result<Command, String> {
    let Some((addr, mut f)) = operand_then_flags(
        args,
        STATS_USAGE,
        "'stats' requires <HOST:PORT>",
        &["--user", "--password-file"],
        &["--password-stdin"],
    )?
    else {
        return Ok(Command::Help(STATS_USAGE));
    };
    let login = match f.take("--user") {
        Some(user) => Some(StatsLogin {
            user,
            password: f.password("stats", env)?,
        }),
        None if f.switch("--password-stdin") || f.take("--password-file").is_some() => {
            return Err("a password needs --user".to_owned());
        }
        None => None,
    };
    Ok(Command::Stats { addr, login })
}

fn parse_backup(args: &[String]) -> Result<Command, String> {
    use crate::backup::ops::{AuthChoice, CreateOptions, RestoreOptions};
    let server = |f: &mut Flags| {
        f.take("--server")
            .map_or_else(ServerSpec::default, |b| ServerSpec {
                bin: PathBuf::from(b),
            })
    };
    let sub = args.get(1).map(String::as_str);
    let rest: Vec<String> = args[1..].to_vec();
    let cmd = match sub {
        None | Some("-h" | "--help") => return Ok(Command::Help(BACKUP_USAGE)),
        Some("create") => {
            let Some(mut f) = Flags::parse(
                args,
                2,
                &["--data-dir", "--output", "--auth-store", "--server"],
                &["--without-auth"],
            )?
            else {
                return Ok(Command::Help(BACKUP_USAGE));
            };
            let mut req = |flag: &str| {
                f.take(flag)
                    .map(PathBuf::from)
                    .ok_or_else(|| format!("'backup create' requires {flag}"))
            };
            let (data_dir, output) = (req("--data-dir")?, req("--output")?);
            let auth =
                match (f.take("--auth-store"), f.switch("--without-auth")) {
                    (Some(a), false) => AuthChoice::Store(PathBuf::from(a)),
                    (None, true) => AuthChoice::Without,
                    _ => return Err(
                        "'backup create' requires exactly one of --auth-store or --without-auth"
                            .to_owned(),
                    ),
                };
            BackupCommand::Create(CreateOptions {
                data_dir,
                output,
                auth,
                server: server(&mut f),
            })
        }
        Some("verify") => {
            let Some((file, _)) = operand_then_flags(
                &rest,
                BACKUP_USAGE,
                "'backup verify' requires <FILE>",
                &[],
                &[],
            )?
            else {
                return Ok(Command::Help(BACKUP_USAGE));
            };
            BackupCommand::Verify(PathBuf::from(file))
        }
        Some("restore") => {
            let Some((file, mut f)) = operand_then_flags(
                &rest,
                BACKUP_USAGE,
                "'backup restore' requires <FILE>",
                &["--data-dir", "--auth-store", "--server"],
                &[],
            )?
            else {
                return Ok(Command::Help(BACKUP_USAGE));
            };
            let data_dir = f
                .take("--data-dir")
                .map(PathBuf::from)
                .ok_or("'backup restore' requires --data-dir")?;
            let auth_store = f.take("--auth-store").map(PathBuf::from);
            BackupCommand::Restore(RestoreOptions {
                bundle: PathBuf::from(file),
                data_dir,
                auth_store,
                server: server(&mut f),
            })
        }
        Some(_) => return Err(format!("unknown backup command\n\n{BACKUP_USAGE}")),
    };
    Ok(Command::Backup(cmd))
}

/// `<command> <OPERAND> [flags]`: `Ok(None)` asks for help.
fn operand_then_flags(
    args: &[String],
    usage: &str,
    missing: &str,
    values: &[&'static str],
    switches: &[&'static str],
) -> Result<Option<(String, Flags)>, String> {
    if args[1..].iter().any(|a| a == "-h" || a == "--help") {
        return Ok(None);
    }
    let operand = match args.get(1) {
        Some(a) if !a.starts_with('-') => a.clone(),
        _ => return Err(format!("{missing}\n\n{usage}")),
    };
    Ok(Flags::parse(args, 2, values, switches)?.map(|f| (operand, f)))
}

fn parse_u32(s: &str, flag: &str) -> Result<u32, String> {
    s.parse()
        .map_err(|_| format!("'{flag}' expects an integer, got '{s}'"))
}

const PASSWORD_ARGV: &str = "a password is never taken from the command line: \
     use --password-file FILE (mode 0600) or --password-stdin";

const PASSWORD_FLAGS: [&str; 2] = ["--password-file", "--password-stdin"];
const COST_FLAGS: [&str; 3] = [
    "--argon2-memory-kib",
    "--argon2-iterations",
    "--argon2-parallelism",
];

/// `auth ...`: `args` is the whole argv, so positions in messages count
/// from the first argument. No message echoes an argument that is not a
/// known flag name: any of them could be a misplaced password.
fn parse_auth(args: &[String], env: &dyn Fn(&str) -> Option<OsString>) -> Result<Command, String> {
    let help = |a: Option<&String>| a.is_none_or(|a| a == "-h" || a == "--help");
    let (op, rest) = match args.get(1).map(String::as_str) {
        _ if help(args.get(1)) => return Ok(Command::Help(AUTH_USAGE)),
        Some("init") => ("init", 2),
        Some("verify") => ("verify", 2),
        Some("user") => match args.get(2).map(String::as_str) {
            _ if help(args.get(2)) => return Ok(Command::Help(AUTH_USAGE)),
            Some(op @ ("create" | "passwd" | "delete" | "list")) => (op, 3),
            _ => return Err(unknown_auth_command(3)),
        },
        _ => return Err(unknown_auth_command(2)),
    };
    let (values, switches): (&[&str], &[&str]) = match op {
        "init" => (
            &[
                "--store",
                "--admin-user",
                "--admin-tenant",
                "--password-file",
                "--argon2-memory-kib",
                "--argon2-iterations",
                "--argon2-parallelism",
            ],
            &["--password-stdin"],
        ),
        "create" => (
            &[
                "--store",
                "--user",
                "--tenant",
                "--password-file",
                "--argon2-memory-kib",
                "--argon2-iterations",
                "--argon2-parallelism",
            ],
            &["--password-stdin"],
        ),
        "passwd" => (
            &[
                "--store",
                "--user",
                "--password-file",
                "--argon2-memory-kib",
                "--argon2-iterations",
                "--argon2-parallelism",
            ],
            &["--password-stdin"],
        ),
        "delete" => (&["--store", "--user"], &[]),
        "list" => (&["--store", "--tenant"], &["--json"]),
        _ => (&["--store"], &[]),
    };
    let Some(mut f) = Flags::parse(args, rest, values, switches)? else {
        return Ok(Command::Help(AUTH_USAGE));
    };
    let name = args[1..rest].join(" ");
    let mut req = |flag: &str| {
        f.take(flag)
            .ok_or_else(|| format!("'auth {name}' requires {flag}"))
    };
    let store = PathBuf::from(req("--store")?);
    let cmd = match op {
        "init" => AuthCommand::Init {
            store,
            admin_user: req("--admin-user")?,
            admin_tenant: req("--admin-tenant")?,
            password: f.password(&format!("auth {name}"), env)?,
            argon2: f.argon2()?,
        },
        "create" => AuthCommand::UserCreate {
            store,
            user: req("--user")?,
            tenant: req("--tenant")?,
            password: f.password(&format!("auth {name}"), env)?,
            argon2: f.argon2()?,
        },
        "passwd" => AuthCommand::UserPasswd {
            store,
            user: req("--user")?,
            password: f.password(&format!("auth {name}"), env)?,
            argon2: f.argon2()?,
        },
        "delete" => AuthCommand::UserDelete {
            store,
            user: req("--user")?,
        },
        "list" => AuthCommand::UserList {
            store,
            tenant: f.take("--tenant"),
            json: f.switch("--json"),
        },
        _ => AuthCommand::Verify { store },
    };
    Ok(Command::Auth(cmd))
}

fn unknown_auth_command(position: usize) -> String {
    format!("unknown auth command at position {position}\n\n{AUTH_USAGE}")
}

/// The flags of one auth operation, each given at most once.
struct Flags {
    values: Vec<(&'static str, String)>,
    switches: Vec<&'static str>,
}

impl Flags {
    /// `Ok(None)` asks for help. Parsing starts at `args[from]`.
    fn parse(
        args: &[String],
        from: usize,
        values: &[&'static str],
        switches: &[&'static str],
    ) -> Result<Option<Self>, String> {
        let mut out = Self {
            values: Vec::new(),
            switches: Vec::new(),
        };
        let mut i = from;
        while i < args.len() {
            let tok = args[i].as_str();
            let position = i + 1;
            if tok == "-h" || tok == "--help" {
                return Ok(None);
            }
            if !tok.starts_with('-') || tok == "-" {
                return Err(format!(
                    "unexpected argument at position {position}: only flags follow here; {PASSWORD_ARGV}"
                ));
            }
            let name = tok.split_once('=').map_or(tok, |(n, _)| n);
            if name == "--password" || name == "-p" {
                return Err(PASSWORD_ARGV.to_owned());
            }
            let known = values.iter().chain(switches).find(|f| **f == name).copied();
            let Some(flag) = known else {
                return Err(format!(
                    "unknown flag at position {position}\n\nRun 'skeg-cli <COMMAND> --help' for its flags."
                ));
            };
            if name.len() != tok.len() {
                return Err(format!(
                    "'{flag}' takes its value as the next argument, not after '='"
                ));
            }
            let seen = out.switches.contains(&flag) || out.values.iter().any(|(f, _)| *f == flag);
            if seen {
                return Err(format!("'{flag}' given more than once"));
            }
            if switches.contains(&flag) {
                out.switches.push(flag);
                i += 1;
                continue;
            }
            let value = match args.get(i + 1) {
                Some(v) if !v.starts_with('-') => v,
                _ => return Err(format!("missing value for '{flag}'")),
            };
            if value.is_empty() {
                return Err(format!("'{flag}' must not be empty"));
            }
            out.values.push((flag, value.clone()));
            i += 2;
        }
        Ok(Some(out))
    }

    fn take(&mut self, flag: &str) -> Option<String> {
        let at = self.values.iter().position(|(f, _)| *f == flag)?;
        Some(self.values.remove(at).1)
    }

    fn switch(&self, flag: &str) -> bool {
        self.switches.contains(&flag)
    }

    fn password(
        &mut self,
        name: &str,
        env: &dyn Fn(&str) -> Option<OsString>,
    ) -> Result<SecretSource, String> {
        let source = match (self.take(PASSWORD_FLAGS[0]), self.switch(PASSWORD_FLAGS[1])) {
            (Some(path), false) => SecretSource::File(PathBuf::from(path)),
            (None, true) => SecretSource::Stdin,
            (Some(_), true) => {
                return Err("give --password-file or --password-stdin, not both".to_owned());
            }
            (None, false) => {
                return Err(format!(
                    "'{name}' requires --password-file or --password-stdin"
                ));
            }
        };
        if env(PASSWORD_ENV).is_some() {
            return Err(format!(
                "{PASSWORD_ENV} is set, and is never read: unset it and use \
                 --password-file or --password-stdin"
            ));
        }
        Ok(source)
    }

    fn argon2(&mut self) -> Result<Argon2Args, String> {
        let mut cost = |flag: &str| {
            self.take(flag)
                .map(|v| {
                    v.parse::<u32>()
                        .map_err(|_| format!("'{flag}' expects an unsigned 32-bit integer"))
                })
                .transpose()
        };
        Ok(Argon2Args {
            memory_kib: cost(COST_FLAGS[0])?,
            iterations: cost(COST_FLAGS[1])?,
            parallelism: cost(COST_FLAGS[2])?,
        })
    }
}

/// What `profile` does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileAction {
    Add(String),
    List,
    Show(Option<String>),
    Use(String),
    Remove(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileCommand {
    pub action: ProfileAction,
    pub flags: crate::profile::Flags,
    pub client_config: Option<PathBuf>,
    pub json: bool,
}

pub const PROFILE_USAGE: &str = "skeg-cli profile - the client's connection profiles

USAGE:
    skeg-cli profile add NAME --addr IP:PORT [--user USER] [--password-file FILE]
                              [--connect-timeout MS] [--timeout MS]
    skeg-cli profile list [--json]
    skeg-cli profile show [NAME] [--json] [--profile NAME] [--addr IP:PORT] [--user USER]
                          [--password-file FILE] [--connect-timeout MS] [--timeout MS]
    skeg-cli profile use NAME
    skeg-cli profile remove NAME

OPTIONS:
    --client-config FILE  The profiles file (default: SKEG_CLIENT__CONFIG, else the
                          user's configuration directory, skeg/client.json).

`show` without NAME prints the connection a command would use, each field with
its source: a flag, SKEG_CLIENT__* in the environment, the profile, a default.
A password file is shown as set or unset, never as a path. `use` changes only
the local choice.
";

/// The arguments of a new client command: operands, the connection flags,
/// and the common switches. A flag given twice is a usage error; `None` for
/// help.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientArgs {
    pub operands: Vec<String>,
    pub flags: crate::profile::Flags,
    pub client_config: Option<PathBuf>,
    pub json: bool,
    pub no_input: bool,
}

/// # Errors
///
/// A usage error, as the message to print.
pub fn parse_client(args: &[String], usage: &str) -> Result<Option<ClientArgs>, String> {
    let mut rest = args.iter().map(String::as_str);
    let mut seen = std::collections::BTreeSet::new();
    let mut c = ClientArgs::default();
    while let Some(a) = rest.next() {
        if a == "-h" || a == "--help" {
            return Ok(None);
        }
        if !a.starts_with("--") {
            c.operands.push(a.to_owned());
            continue;
        }
        if !seen.insert(a.to_owned()) {
            return Err(format!("'{a}' is given twice"));
        }
        match a {
            "--json" => c.json = true,
            "--no-input" => c.no_input = true,
            _ => {
                let value = rest
                    .next()
                    .ok_or_else(|| format!("missing value for '{a}'"))?
                    .to_owned();
                match a {
                    "--client-config" => c.client_config = Some(PathBuf::from(value)),
                    "--profile" => c.flags.profile = Some(value),
                    "--addr" => c.flags.addr = Some(value),
                    "--user" => c.flags.user = Some(value),
                    "--password-file" => c.flags.password_file = Some(PathBuf::from(value)),
                    "--connect-timeout" => c.flags.connect_timeout_ms = Some(value),
                    "--timeout" => c.flags.timeout_ms = Some(value),
                    other => return Err(format!("unknown flag '{other}'\n\n{usage}")),
                }
            }
        }
    }
    Ok(Some(c))
}

/// `profile ...`: `None` for help. A flag given twice is a usage error.
///
/// # Errors
///
/// A usage error, as the message to print.
pub fn parse_profile(args: &[String]) -> Result<Option<ProfileCommand>, String> {
    let verb = match args.first().map(String::as_str) {
        None | Some("-h" | "--help") => return Ok(None),
        Some(v) => v,
    };
    let Some(c) = parse_client(&args[1..], PROFILE_USAGE)? else {
        return Ok(None);
    };
    if c.operands.len() > 1 {
        return Err(format!("one profile name only\n\n{PROFILE_USAGE}"));
    }
    let (name, flags, client_config, json) = (
        c.operands.into_iter().next(),
        c.flags,
        c.client_config,
        c.json,
    );
    let named =
        |name: Option<String>| name.ok_or_else(|| format!("'profile {verb}' requires NAME"));
    let action = match verb {
        "add" => ProfileAction::Add(named(name)?),
        "list" => ProfileAction::List,
        "show" => ProfileAction::Show(name),
        "use" => ProfileAction::Use(named(name)?),
        "remove" => ProfileAction::Remove(named(name)?),
        other => {
            return Err(format!(
                "unknown profile command '{other}'\n\n{PROFILE_USAGE}"
            ));
        }
    };
    Ok(Some(ProfileCommand {
        action,
        flags,
        client_config,
        json,
    }))
}

pub const STATUS_USAGE: &str = "skeg-cli status - whether a server answers, and to whom

USAGE:
    skeg-cli status [--watch [--interval MS] [--count N]]
                    [--json] [--profile NAME] [--addr IP:PORT] [--user USER]
                    [--password-file FILE] [--connect-timeout MS] [--timeout MS]
                    [--client-config FILE] [--no-input]

Connects, says HELLO (with the login, if any), times a PING, and asks for the
operator's figures (SKEG.STATS). A refusal of those figures leaves the server
reachable: the section says unavailable (permission_denied). Exit 0 when the
server answers; 5 when the login is refused; 4 past the deadline; 1 when
nothing answers; 2 for a usage error.

--watch takes a sample every --interval (1000 ms by default), each under its
own --timeout, over one connection kept while it is healthy; a failed sample is
reported and the next one connects again. With --json, one JSON line per sample
and a summary line at the end. It ends after --count samples, at Ctrl-C (exit
130), or when its output is no longer read.
";

/// What `status --watch` was given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Watch {
    pub interval: std::time::Duration,
    pub count: Option<u64>,
}

/// `--watch`, `--interval MS` and `--count N` taken out of a status command's
/// arguments; the rest left for [`parse_client`].
///
/// # Errors
///
/// A flag given twice, a value missing or not a positive number, or
/// `--interval`/`--count` without `--watch`.
pub fn take_watch(args: &[String]) -> Result<(Option<Watch>, Vec<String>), String> {
    let (mut watch, mut interval, mut count, mut rest) = (false, None, None, Vec::new());
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut number = |slot: &mut Option<u64>, max: u64| -> Result<(), String> {
            if slot.is_some() {
                return Err(format!("'{a}' is given twice"));
            }
            let v = it
                .next()
                .ok_or_else(|| format!("missing value for '{a}'"))?;
            *slot = Some(
                v.parse::<u64>()
                    .ok()
                    .filter(|n| (1..=max).contains(n))
                    .ok_or_else(|| format!("{a} {v:?} is not 1-{max}"))?,
            );
            Ok(())
        };
        match a.as_str() {
            "--watch" if watch => return Err("'--watch' is given twice".to_owned()),
            "--watch" => watch = true,
            "--interval" => number(&mut interval, crate::profile::MAX_TIMEOUT_MS)?,
            "--count" => number(&mut count, u64::MAX)?,
            _ => rest.push(a.clone()),
        }
    }
    if !watch && (interval.is_some() || count.is_some()) {
        return Err("--interval and --count go with --watch".to_owned());
    }
    let w = watch.then(|| Watch {
        interval: std::time::Duration::from_millis(interval.unwrap_or(1000)),
        count,
    });
    Ok((w, rest))
}

pub const DOCTOR_USAGE: &str = "skeg-cli doctor - read-only checks of the client and the server

USAGE:
    skeg-cli doctor [--json] [--output FILE] [--local] [--profile NAME] [--addr IP:PORT]
                    [--user USER] [--password-file FILE] [--connect-timeout MS]
                    [--timeout MS] [--client-config FILE]

Sections: client (profiles file, resolved connection, password file by its
metadata), connection, server (its version), authorization (the operator's
figures), and with --local, prerequisites on this machine. Each is ok, a
problem, or unavailable with its reason; one that could not be checked is
never ok. Reads none of the data, prompts for nothing, repairs nothing, sends
nothing anywhere. --output FILE writes the JSON report to a new owner-only
file, never over an existing one. Exit 0 when every section is ok, 3 when one
is not, 2 for a usage error.
";

/// `--local` and `--output FILE` taken out of a doctor command's arguments.
///
/// # Errors
///
/// A flag given twice, or `--output` without a value.
pub fn take_doctor(args: &[String]) -> Result<(bool, Option<PathBuf>, Vec<String>), String> {
    let (mut local, mut output, mut rest) = (false, None, Vec::new());
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--local" if local => return Err("'--local' is given twice".to_owned()),
            "--local" => local = true,
            "--output" if output.is_some() => return Err("'--output' is given twice".to_owned()),
            "--output" => {
                output = Some(PathBuf::from(
                    it.next().ok_or("missing value for '--output'")?,
                ))
            }
            _ => rest.push(a.clone()),
        }
    }
    Ok((local, output, rest))
}

pub const INDEX_USAGE: &str = "skeg-cli index - the indexes this login can see

USAGE:
    skeg-cli index list [--json] [connection flags]
    skeg-cli index describe NAME [--json] [connection flags]
    skeg-cli index create NAME --dim N --backend disk|flat [--kind KIND]
                         [--persistence durable|ephemeral] [--l N] [--if-not-exists]
                         [--json] [connection flags]
    skeg-cli index drop NAME [--yes] [--json] [connection flags]

Connection flags: --profile NAME, --addr IP:PORT, --user USER, --password-file FILE,
--connect-timeout MS, --timeout MS, --client-config FILE, --no-input.

`list` reads SKEG.VINDEX.LIST into rows (name, dim, kind, backend, counts; any
other field under extra); `describe` gives SKEG.VINDEX.INFO's fields. An answer
that cannot be read is an error, never an empty list.

`create` sends the kind as given (or leaves it to the server) and shows the
parameters the server kept, read back from INFO; a read-back that fails leaves
the index created with its parameters unverified (exit 3). With --if-not-exists
the index may have existed already. A disk index is durable; a flat one holds
its data in memory only and needs --persistence ephemeral: its data is lost at
restart. `drop` asks on the terminal first, or needs --yes; its answer lost is
an unknown outcome (exit 6), never sent again.

Exit 0; 5 when the server refuses this login; 1 for an absent index, a refusal
or an unreadable answer; 2 for a usage error; 3 for a creation unverified; 6 for
an outcome unknown.
";

/// What `index create` and `index drop` were given beyond the connection flags.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IndexWrite {
    pub dim: Option<String>,
    pub kind: Option<String>,
    pub backend: Option<String>,
    pub persistence: Option<String>,
    pub l: Option<String>,
    pub if_not_exists: bool,
    pub yes: bool,
}

/// The create/drop flags taken out of an index command's arguments.
///
/// # Errors
///
/// A flag given twice or without its value.
pub fn take_index_write(args: &[String]) -> Result<(IndexWrite, Vec<String>), String> {
    let (mut w, mut rest) = (IndexWrite::default(), Vec::new());
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let slot = match a.as_str() {
            "--dim" => &mut w.dim,
            "--kind" => &mut w.kind,
            "--backend" => &mut w.backend,
            "--persistence" => &mut w.persistence,
            "--l" => &mut w.l,
            "--if-not-exists" | "--yes" => {
                let flag = if a == "--yes" {
                    &mut w.yes
                } else {
                    &mut w.if_not_exists
                };
                if std::mem::replace(flag, true) {
                    return Err(format!("'{a}' is given twice"));
                }
                continue;
            }
            _ => {
                rest.push(a.clone());
                continue;
            }
        };
        if slot.is_some() {
            return Err(format!("'{a}' is given twice"));
        }
        *slot = Some(
            it.next()
                .ok_or_else(|| format!("missing value for '{a}'"))?
                .clone(),
        );
    }
    Ok((w, rest))
}

pub const QUOTA_USAGE: &str = "skeg-cli quota - a tenant's limits, as the server's admin

USAGE:
    skeg-cli quota show TENANT [--json] [connection flags]
    skeg-cli quota set TENANT --max-vectors N|unlimited --max-disk-bytes N|unlimited
                       [--json] [connection flags]

A limit is a whole number up to 18446744073709551615 or `unlimited`; 0 is a
limit of nothing, not unlimited. `set` takes both limits, sends them once and
reads them back: it shows the limits asked for and the limits the server then
holds. Lowering a limit below what a tenant already holds can refuse its next
writes. Needs a server with a tenant backend and its admin login.

Exit 0; 3 when the limits were applied but are not durable yet (NOTDURABLE) or
could not be read back; 5 when the server refuses this login; 6 when the
answer to a set was lost (it is not sent again: check with `quota show`); 1 for
an unknown tenant, a refusal (serve mode among them) or an unreadable answer;
2 for a usage error.
";

pub const TENANT_USAGE: &str = "skeg-cli tenant - erase or delete a tenant, as the server's admin

USAGE:
    skeg-cli tenant erase TENANT [--yes] [--json] [connection flags]
    skeg-cli tenant delete TENANT [--yes] [--json] [connection flags]

erase removes the tenant's indexes and keys; its logins stay and are not
revoked, so a writer may add data again. delete is the offboarding: the
tenant's logins are revoked, its running commands drained (up to 30 s), its
data erased; run it again to finish one that stopped part way.

Both ask on the terminal first, or need --yes (--no-input without --yes is
refused before connecting). The figures are the server's:
vindex_shard_drops counts the index instances dropped on each shard (an index
on eight shards counts eight), keys_erased the keys the sweep removed.

Exit 0; 3 when it stopped part way (run it again); 5 when the server refuses
this login; 6 when its answer was lost or unreadable (not sent again); 1 for a
refusal before anything was applied; 2 for a usage error.
";

pub const MAINTENANCE_USAGE: &str =
    "skeg-cli maintenance - an index's health, and the maintenance jobs

USAGE:
    skeg-cli maintenance status INDEX [--check] [--json] [connection flags]
    skeg-cli maintenance run consolidate INDEX [--json] [connection flags]
    skeg-cli maintenance run reshard INDEX [--json] [connection flags]
    skeg-cli maintenance run overlap INDEX [--tau T] [--json] [connection flags]
    skeg-cli maintenance run reclaim [--yes] [--json] [connection flags]

status reads HEALTH (and with --check, CHECK): only state OK is health;
DEGRADED, CRITICAL, PARTIAL and UNASSESSED exit 3 with their state, and so do
CHECK's problems. The jobs run on the server and are waited for: consolidate,
reshard and overlap work on the login's own index (reshard and overlap take the
store's one placement slot, and cost accordingly); reclaim works on the whole
store, needs the server's admin, and asks first (or needs --yes). A job whose
answer is lost or not its own has an unknown outcome (exit 6): it may still be
running, it is not sent again, and nothing promises it was cancelled. A busy
server (BACKPRESSURE) is not retried.

Exit 0; 3 for a state other than OK or problems found; 5 when the server
refuses this login; 6 for an unknown outcome; 1 for an absent index, a refusal
or an unreadable answer; 2 for a usage error.
";

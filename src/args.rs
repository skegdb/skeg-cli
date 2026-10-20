//! Command-line parsing: argv to a [`Command`], or a usage error ready to
//! print. Nothing here touches the filesystem or the network.

use std::path::PathBuf;

use skeg_vector::VamanaConfig;

pub const USAGE: &str = concat!(
    "skeg-cli ",
    env!("CARGO_PKG_VERSION"),
    " - operator tools for skeg

USAGE:
    skeg-cli <COMMAND> [OPTIONS]

COMMANDS:
    build      Build a Vamana index offline from a vector dataset.
    inspect    Walk a data directory and report VINDEXes and sizes.
    stats      Fetch SKEG.STATS / SKEG.SHARDS / SKEG.VINDEX.LIST from a
               running skeg-resp3 server.

GLOBAL OPTIONS:
    -h, --help     Print this help.
    -V, --version  Print the version.

Run 'skeg-cli <COMMAND> --help' for command-specific options.
"
);

pub const BUILD_USAGE: &str = "\
skeg-cli build - offline Vamana index builder

USAGE:
    skeg-cli build --input <FILE> --output <DIR> [OPTIONS]

Reads a vector dataset, constructs a Vamana graph once, and writes a
ready-to-serve skeg data directory. Serve it with:

    skeg --mode serve --data-dir <DIR>
    skeg-resp3 --mode serve --data-dir <DIR>

OPTIONS:
    --input  <FILE>   Dataset: .npy (NumPy f32) or .fbin ([u32 n][u32 dim][f32])
    --output <DIR>    Output data directory (created if missing)
    --name   <NAME>   VINDEX name [default: default]
    --r      <R>      Max graph out-degree [default: 64]
    --l      <L>      Query-time search-list size [default: 100]
";

pub const INSPECT_USAGE: &str = "\
skeg-cli inspect - offline introspection of a data directory

USAGE:
    skeg-cli inspect <DATA-DIR>

Walks <DATA-DIR>, enumerates every shard-<N>/ subdirectory, lists the
VINDEXes registered in each, and prints their dim, vector count, and
on-disk sizes. The server does not need to be running.
";

pub const STATS_USAGE: &str = "\
skeg-cli stats - fetch live stats from a running server

USAGE:
    skeg-cli stats <HOST:PORT>

Connects over RESP3 to <HOST:PORT> (default skeg-resp3 port is 6379),
runs HELLO 3, SKEG.STATS, SKEG.SHARDS, and SKEG.VINDEX.LIST, and prints
the aggregated result. Read-only; the connection is closed before exit.

SKEG.STATS and SKEG.SHARDS are the operator's: a server without
--tenant-auth answers them only when started with --admin-channel
loopback (to a client on a loopback address); one with --tenant-auth only
to its admin tenant. A refusal is reported as admin access required,
apart from a server that cannot be reached.
";

/// What the command line asks for.
#[derive(Debug)]
pub enum Command {
    /// Print this text on stdout and succeed.
    Help(&'static str),
    Version,
    Build(BuildArgs),
    Inspect(PathBuf),
    Stats(String),
}

#[derive(Debug)]
pub struct BuildArgs {
    pub input: PathBuf,
    pub output: PathBuf,
    pub name: String,
    pub config: VamanaConfig,
}

/// Parse argv without the program name.
///
/// # Errors
///
/// A usage error, as the message to print.
pub fn parse(args: &[String]) -> Result<Command, String> {
    match args.first().map(String::as_str) {
        Some("build") => parse_build(&args[1..]),
        Some("inspect") => {
            match parse_operand(&args[1..], INSPECT_USAGE, "'inspect' requires <DATA-DIR>")? {
                None => Ok(Command::Help(INSPECT_USAGE)),
                Some(dir) => Ok(Command::Inspect(PathBuf::from(dir))),
            }
        }
        Some("stats") => {
            match parse_operand(&args[1..], STATS_USAGE, "'stats' requires <HOST:PORT>")? {
                None => Ok(Command::Help(STATS_USAGE)),
                Some(addr) => Ok(Command::Stats(addr)),
            }
        }
        None | Some("-h" | "--help") => Ok(Command::Help(USAGE)),
        Some("-V" | "--version") => Ok(Command::Version),
        Some(other) => Err(format!("unknown command '{other}'\n\n{USAGE}")),
    }
}

fn parse_build(args: &[String]) -> Result<Command, String> {
    let mut input: Option<PathBuf> = None;
    let mut output: Option<PathBuf> = None;
    let mut name = "default".to_owned();
    let mut config = VamanaConfig::default();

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
            "--r" => config.r = parse_usize(value, flag)?,
            "--l" => config.l_search = parse_usize(value, flag)?,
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
        config,
    }))
}

/// A command taking one operand: `Ok(None)` asks for its help.
fn parse_operand(args: &[String], usage: &str, missing: &str) -> Result<Option<String>, String> {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        return Ok(None);
    }
    args.first()
        .cloned()
        .map(Some)
        .ok_or_else(|| format!("{missing}\n\n{usage}"))
}

fn parse_usize(s: &str, flag: &str) -> Result<usize, String> {
    s.parse()
        .map_err(|_| format!("'{flag}' expects an integer, got '{s}'"))
}

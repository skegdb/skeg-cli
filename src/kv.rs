//! `kv get|set|delete|incr|append`: one key's bytes, read or written once.
//!
//! A value is bytes. Absent (the server's Null) and empty (an empty Bulk) stay
//! apart in every output. Each write is sent once and confirmed only by the
//! answer its own command gives; a lost answer is an unknown outcome and the
//! write is not sent again.

use std::ffi::OsString;
use std::io::Read;

use serde_json::json;
use skeg_resp3::Frame;

use crate::error::{CliError, CliExit, ErrorCode};
use crate::session::{Ack, Session};

pub const KV_USAGE: &str = "skeg-cli kv - one key's value, read or written once

USAGE:
    skeg-cli kv get KEY [--raw] [--json] [connection flags]
    skeg-cli kv set KEY (--value TEXT | --value-file FILE | --stdin) [--json] [connection flags]
    skeg-cli kv append KEY (--value TEXT | --value-file FILE | --stdin) [--json] [connection flags]
    skeg-cli kv incr KEY [--by N] [--json] [connection flags]
    skeg-cli kv delete KEY... [--yes] [--json] [connection flags]
    skeg-cli kv batch --from FILE|- [--yes] [connection flags]

A value is bytes. `get` prints it escaped, \"\" when empty and (absent) when
the key does not exist; --json gives it as base64; --raw writes the bytes alone
and exits 1 for an absent key. A value comes from exactly one of --value,
--value-file or --stdin, at most 64 MiB. `incr` adds --by (a signed 64-bit
number, 1 when not given). A delete of several keys asks for --yes or a
terminal confirmation; it is not atomic.

batch reads JSONL, one operation per line: {\"op\":\"set\"|\"append\",\"key\":K,
\"value\":TEXT} (or \"value_base64\"), {\"op\":\"incr\",\"key\":K,\"by\":\"N\"},
{\"op\":\"delete\",\"key\":K} (needs --yes). Each line is one command, never MSET.
It writes one JSON record per line (applied, refused, unknown or not_sent),
then a summary; it goes on after a refusal and stops after an unknown outcome
or a line that does not parse. Exit 3 when some line was refused, 1 for a line
that does not parse.

Each write is sent once. Exit 0; 1 when the server refuses it (nothing
written) or for an absent key with --raw; 5 when it refuses this login; 6 when
its outcome is unknown (a lost answer, or a delete that failed part way): it
is not sent again; 2 for a usage error.
";

/// The largest value the server takes in one bulk.
pub const MAX_VALUE: u64 = 64 * 1024 * 1024;

/// What a kv command was given beyond the connection flags.
#[derive(Debug, Default, PartialEq, Eq)]
struct KvFlags {
    value: Option<String>,
    value_file: Option<String>,
    stdin: bool,
    raw: bool,
    by: Option<String>,
    yes: bool,
}

fn take_flags(args: &[String]) -> Result<(KvFlags, Vec<String>), String> {
    let (mut f, mut rest) = (KvFlags::default(), Vec::new());
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let slot = match a.as_str() {
            "--value" => &mut f.value,
            "--value-file" => &mut f.value_file,
            "--by" => &mut f.by,
            "--stdin" | "--raw" | "--yes" => {
                let flag = match a.as_str() {
                    "--stdin" => &mut f.stdin,
                    "--raw" => &mut f.raw,
                    _ => &mut f.yes,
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
    Ok((f, rest))
}

fn usage(m: impl Into<String>) -> CliError {
    CliError {
        code: ErrorCode::Usage,
        message: m.into(),
        write_outcome: None,
    }
}

/// The value from its one source, read whole and bounded by [`MAX_VALUE`].
fn value(f: &KvFlags, command: &str) -> Result<Vec<u8>, CliError> {
    let too_big = || {
        usage(format!(
            "the value is over {MAX_VALUE} bytes, the most the server takes"
        ))
    };
    match (&f.value, &f.value_file, f.stdin) {
        (Some(v), None, false) => Ok(v.clone().into_bytes()),
        (None, Some(path), false) => {
            let file = std::fs::File::open(path)
                .map_err(|e| usage(format!("--value-file {path}: {e}")))?;
            let mut out = Vec::new();
            file.take(MAX_VALUE + 1)
                .read_to_end(&mut out)
                .map_err(|e| usage(format!("--value-file {path}: {e}")))?;
            if out.len() as u64 > MAX_VALUE {
                Err(too_big())
            } else {
                Ok(out)
            }
        }
        (None, None, true) => {
            let mut out = Vec::new();
            std::io::stdin()
                .take(MAX_VALUE + 1)
                .read_to_end(&mut out)
                .map_err(|e| usage(format!("--stdin: {e}")))?;
            if out.len() as u64 > MAX_VALUE {
                Err(too_big())
            } else {
                Ok(out)
            }
        }
        (None, None, false) => Err(usage(format!(
            "'{command}' needs a value: --value, --value-file or --stdin"
        ))),
        _ => Err(usage(format!(
            "'{command}' takes one value source, not several"
        ))),
    }
}

/// An Integer answer confirms; an error is judged by `write_error`.
fn ack_integer(f: &Frame) -> Ack {
    match f {
        Frame::Integer(_) => Ack::Confirmed,
        Frame::Error(e) => crate::batch::write_error(e),
        _ => Ack::Unrelated,
    }
}

/// DEL of `n` keys: a count from 0 to `n` confirms. DEL is not atomic, so an
/// error part way leaves earlier keys gone: unknown, unless it is a refusal
/// the server makes before touching any key.
fn ack_delete(n: usize) -> impl Fn(&Frame) -> Ack {
    move |f| match f {
        Frame::Integer(c) if usize::try_from(*c).is_ok_and(|c| c <= n) => Ack::Confirmed,
        Frame::Error(e) if refused_before_any_key(e) => Ack::Rejected(e.clone()),
        Frame::Error(e) => Ack::Uncertain(format!(
            "{e}; DEL is not atomic, so keys before the failing one may be gone"
        )),
        _ => Ack::Unrelated,
    }
}

fn refused_before_any_key(e: &str) -> bool {
    crate::reply_error::refused_before_write(e)
}

/// A value as a text line: quoted and escaped, `""` when empty, `base64:`
/// when not UTF-8.
pub(crate) fn text_value(b: &[u8]) -> String {
    match std::str::from_utf8(b) {
        Ok(s) => format!(
            "\"{}\"",
            crate::output::cell(&s.replace('\\', "\\\\")).replace('"', "\\\"")
        ),
        Err(_) => format!(
            "base64:{}",
            crate::output::bytes(b)["data"].as_str().unwrap_or_default()
        ),
    }
}

/// `kv ...`, from the arguments after `kv`.
pub fn run(args: &[String], env: &dyn Fn(&str) -> Option<OsString>) -> CliExit {
    let verb = args.first().map(String::as_str);
    if verb == Some("batch") {
        return crate::batch::run_kv(&args[1..], env);
    }
    let command = format!("kv {}", verb.unwrap_or(""));
    let fail = |e: CliError| crate::dispatch::new_failure(args, &command, &e);
    let (f, rest) = match take_flags(&args[1.min(args.len())..]) {
        Ok(t) => t,
        Err(m) => return fail(usage(m)),
    };
    match verb {
        None | Some("-h" | "--help") => return crate::dispatch::write_usage(KV_USAGE),
        Some("get" | "set" | "append" | "incr" | "delete") => {}
        Some(other) => return fail(usage(format!("unknown kv command '{other}'\n\n{KV_USAGE}"))),
    }
    let c = match crate::args::parse_client(&rest, KV_USAGE) {
        Ok(Some(c)) => c,
        Ok(None) => return crate::dispatch::write_usage(KV_USAGE),
        Err(m) => return fail(usage(m)),
    };
    match exec(verb.unwrap_or_default(), &command, &f, &c, env) {
        Ok(Done::Text(t)) => crate::dispatch::write_out(&t),
        Ok(Done::Bytes(b)) => crate::dispatch::write_bytes(&b),
        Err(e) => fail(e),
    }
}

enum Done {
    Text(String),
    Bytes(Vec<u8>),
}

fn exec(
    verb: &str,
    command: &str,
    f: &KvFlags,
    c: &crate::args::ClientArgs,
    env: &dyn Fn(&str) -> Option<OsString>,
) -> Result<Done, CliError> {
    let only = |allowed: &[&str]| -> Result<(), CliError> {
        let given = [
            ("--value", f.value.is_some()),
            ("--value-file", f.value_file.is_some()),
            ("--stdin", f.stdin),
            ("--raw", f.raw),
            ("--by", f.by.is_some()),
            ("--yes", f.yes),
        ];
        match given.iter().find(|(n, on)| *on && !allowed.contains(n)) {
            Some((n, _)) => Err(usage(format!("'{command}' takes no {n}"))),
            None => Ok(()),
        }
    };
    let one_key = || -> Result<&str, CliError> {
        match c.operands.as_slice() {
            [k] => Ok(k.as_str()),
            _ => Err(usage(format!("'{command}' takes one key"))),
        }
    };
    let envelope = |target: Option<&str>, data: serde_json::Value| {
        format!(
            "{}\n",
            crate::output::envelope(command, target, "ok", data, &[])
        )
    };
    match verb {
        "get" => {
            only(&["--raw"])?;
            if f.raw && c.json {
                return Err(usage("--raw and --json are two outputs: give one"));
            }
            let key = one_key()?;
            let (e, mut s) = crate::dispatch::client_session(c, env)?;
            let got = get(&mut s, key)?;
            if f.raw {
                return got.map(Done::Bytes).ok_or_else(|| CliError {
                    code: ErrorCode::Operational,
                    message: format!("{}: absent", crate::output::cell(key)),
                    write_outcome: None,
                });
            }
            Ok(Done::Text(if c.json {
                envelope(
                    e.addr.value.as_deref(),
                    json!({"key": key, "found": got.is_some(), "value": got.as_deref().map(crate::output::bytes)}),
                )
            } else {
                format!(
                    "{}\n",
                    got.as_deref()
                        .map_or_else(|| "(absent)".to_owned(), text_value)
                )
            }))
        }
        "set" | "append" => {
            only(&["--value", "--value-file", "--stdin"])?;
            let key = one_key()?;
            let v = value(f, command)?;
            let (e, mut s) = crate::dispatch::client_session(c, env)?;
            if verb == "set" {
                set(&mut s, key, &v)?;
                Ok(Done::Text(if c.json {
                    envelope(
                        e.addr.value.as_deref(),
                        json!({"key": key, "written": true, "bytes": v.len()}),
                    )
                } else {
                    format!("set {} ({} bytes)\n", crate::output::cell(key), v.len())
                }))
            } else {
                let len = append(&mut s, key, &v)?;
                Ok(Done::Text(if c.json {
                    envelope(e.addr.value.as_deref(), json!({"key": key, "length": len}))
                } else {
                    format!("{} is now {len} bytes\n", crate::output::cell(key))
                }))
            }
        }
        "incr" => {
            only(&["--by"])?;
            let key = one_key()?;
            let by =
                f.by.as_ref()
                    .map(|b| {
                        b.parse::<i64>()
                            .map_err(|_| usage(format!("--by {b:?} is not a signed 64-bit number")))
                    })
                    .transpose()?;
            let (e, mut s) = crate::dispatch::client_session(c, env)?;
            let n = incr(&mut s, key, by)?;
            Ok(Done::Text(if c.json {
                envelope(
                    e.addr.value.as_deref(),
                    json!({"key": key, "value": n.to_string()}),
                )
            } else {
                format!("{n}\n")
            }))
        }
        "delete" => {
            only(&["--yes"])?;
            if c.operands.is_empty() {
                return Err(usage("'kv delete' takes one key or more"));
            }
            let e = crate::dispatch::resolve_client(c, env)?;
            if c.operands.len() > 1 {
                let shown: Vec<String> =
                    c.operands.iter().map(|k| crate::output::cell(k)).collect();
                let question = format!(
                    "delete {} keys ({}) on {}?",
                    shown.len(),
                    shown.join(", "),
                    crate::output::cell(e.addr.value.as_deref().unwrap_or("-"))
                );
                crate::dispatch::confirmed(c, f.yes, command, &question)?;
            }
            let mut s = crate::dispatch::session_for(&e, c)?;
            let keys: Vec<&str> = c.operands.iter().map(String::as_str).collect();
            let n = delete(&mut s, &keys)?;
            Ok(Done::Text(if c.json {
                envelope(e.addr.value.as_deref(), json!({"keys": keys, "deleted": n}))
            } else {
                format!("deleted {n} of {}\n", keys.len())
            }))
        }
        _ => unreachable!("verbs are checked before"),
    }
}

/// GET: the value, or None when absent.
///
/// # Errors
///
/// A refusal, an answer that is not a value, the session failing.
pub fn get(s: &mut Session, key: &str) -> Result<Option<Vec<u8>>, CliError> {
    match s.read(&[b"GET".as_slice(), key.as_bytes()])? {
        Frame::Bulk(b) => Ok(Some(b.to_vec())),
        Frame::Null => Ok(None),
        Frame::Error(m) => Err(crate::index::refusal_or_error("GET", &m)),
        other => Err(CliError {
            code: ErrorCode::Operational,
            message: format!(
                "GET: the server's answer cannot be read: a {other:?} frame, not a value"
            ),
            write_outcome: None,
        }),
    }
}

/// SET, confirmed only by `+OK`.
///
/// # Errors
///
/// Refused, unknown outcome, the session failing.
pub fn set(s: &mut Session, key: &str, value: &[u8]) -> Result<(), CliError> {
    s.mutate(
        &[b"SET".as_slice(), key.as_bytes(), value],
        &crate::batch::ack_write_ok,
    )
    .map(|_| ())
}

/// APPEND: the value's new length.
///
/// # Errors
///
/// Refused, unknown outcome, the session failing.
pub fn append(s: &mut Session, key: &str, value: &[u8]) -> Result<u64, CliError> {
    match s.mutate(&[b"APPEND".as_slice(), key.as_bytes(), value], &ack_integer)? {
        (Frame::Integer(n), _) => {
            u64::try_from(n).map_err(|_| unknown(format!("APPEND answered a length of {n}")))
        }
        _ => unreachable!("ack_integer confirms only an Integer"),
    }
}

/// INCR, or INCRBY when `by` is given: the new value.
///
/// # Errors
///
/// Refused (not an integer, an overflow), unknown outcome, the session failing.
pub fn incr(s: &mut Session, key: &str, by: Option<i64>) -> Result<i64, CliError> {
    let by_text = by.map(|b| b.to_string());
    let args: Vec<&[u8]> = match &by_text {
        Some(b) => vec![b"INCRBY", key.as_bytes(), b.as_bytes()],
        None => vec![b"INCR", key.as_bytes()],
    };
    match s.mutate(&args, &ack_integer)? {
        (Frame::Integer(n), _) => Ok(n),
        _ => unreachable!("ack_integer confirms only an Integer"),
    }
}

/// DEL of `keys`: how many were there.
///
/// # Errors
///
/// Refused before any key, unknown outcome (a failure part way), the session failing.
pub fn delete(s: &mut Session, keys: &[&str]) -> Result<u64, CliError> {
    let mut args: Vec<&[u8]> = vec![b"DEL"];
    args.extend(keys.iter().map(|k| k.as_bytes()));
    match s.mutate(&args, &ack_delete(keys.len()))? {
        (Frame::Integer(n), _) => Ok(n.unsigned_abs()),
        _ => unreachable!("ack_delete confirms only an Integer"),
    }
}

fn unknown(m: String) -> CliError {
    CliError {
        code: ErrorCode::WriteUnknown,
        message: m,
        write_outcome: Some(crate::error::WriteOutcome::Unknown),
    }
}

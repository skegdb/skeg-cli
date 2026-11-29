//! `vector get|put|delete|search`: one vector by its id, or one query.
//!
//! An id is a u64 parsed and written as decimal text, never through a float;
//! in JSON it is a decimal string. A vector is checked finite before it is
//! sent, and its dimension is the server's to check. A search keeps the
//! server's order and scores as they came.

use std::ffi::OsString;
use std::path::Path;

use serde_json::{Value, json};
use skeg_resp3::Frame;

use crate::error::{CliError, CliExit, ErrorCode};
use crate::session::{Ack, Session};

pub const VECTOR_USAGE: &str = "skeg-cli vector - one vector by its id, or one query

USAGE:
    skeg-cli vector get INDEX ID [--json] [connection flags]
    skeg-cli vector put INDEX ID --vector V [--payload TEXT | --payload-file FILE]
                        [--json] [connection flags]
    skeg-cli vector delete INDEX ID [--json] [connection flags]
    skeg-cli vector search INDEX --vector V [--k N] [--l N] [--with-payload]
                           [--filter EXPR] [--explain] [--json] [connection flags]
    skeg-cli vector batch INDEX --from FILE|- [connection flags]

ID is a whole number 0-18446744073709551615. V is a JSON array of numbers, or
@FILE: one row of a .npy or .fbin file, or a .f32 file of raw little-endian
floats. Every value must be finite; the dimension is the index's to check.

put sends the vector once (an upsert). Without --payload an overwrite keeps the
id's old payload; --payload \"\" stores an empty one. A payload is at most 1 MiB.
delete removes one id; it is not an error when the id was not there.

search sends k (default 10, at most 4096 by the server) and l (default 0: the
index's own). Hits come in the server's order, each id with the score the
server gave; --with-payload adds each hit's payload, null when it has none.
--filter is the server's filter expression; --explain adds the server's text.

batch reads JSONL put lines, {\"op\":\"put\",\"id\":\"ID\",\"vector\":[...],
\"payload\":TEXT} (or \"payload_base64\"; no empty payload, which VMSET stores as
none), and sends them as VMSET groups of at most 4096 items and 64 MiB. It
writes one JSON record per line, then a summary; it goes on after a refused
item and stops after a group with an item of unknown outcome. Not atomic.

Exit 0; 1 when the server refuses (an absent index, a wrong dimension, a
quota) or its answer cannot be read; 5 when it refuses this login; 6 when a
write's answer was lost (it is not sent again); 2 for a usage error.
";

/// The largest payload the server keeps.
pub const MAX_PAYLOAD: u64 = 1024 * 1024;

#[derive(Debug, Default)]
struct VectorFlags {
    vector: Option<String>,
    payload: Option<String>,
    payload_file: Option<String>,
    k: Option<String>,
    l: Option<String>,
    filter: Option<String>,
    with_payload: bool,
    explain: bool,
}

fn take_flags(args: &[String]) -> Result<(VectorFlags, Vec<String>), String> {
    let (mut f, mut rest) = (VectorFlags::default(), Vec::new());
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let slot = match a.as_str() {
            "--vector" => &mut f.vector,
            "--payload" => &mut f.payload,
            "--payload-file" => &mut f.payload_file,
            "--k" => &mut f.k,
            "--l" => &mut f.l,
            "--filter" => &mut f.filter,
            "--with-payload" | "--explain" => {
                let flag = if a == "--explain" {
                    &mut f.explain
                } else {
                    &mut f.with_payload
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

fn unreadable(what: &str, why: impl std::fmt::Display) -> CliError {
    CliError {
        code: ErrorCode::Operational,
        message: format!("{what}: the server's answer cannot be read: {why}"),
        write_outcome: None,
    }
}

/// A u64 as decimal digits only: no sign, no space, no exponent.
fn parse_id(s: &str) -> Result<u64, CliError> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(usage(format!(
            "id {s:?} is not a whole number 0-{}",
            u64::MAX
        )));
    }
    s.parse()
        .map_err(|_| usage(format!("id {s:?} is over {}", u64::MAX)))
}

fn parse_count(what: &str, s: &str) -> Result<u64, CliError> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(usage(format!("--{what} {s:?} is not a whole number")));
    }
    s.parse()
        .map_err(|_| usage(format!("--{what} {s:?} is too large")))
}

/// The vector given by `--vector`: a JSON array, or `@FILE` holding one row.
fn read_vector(v: &str) -> Result<Vec<f32>, CliError> {
    let values = if let Some(path) = v.strip_prefix('@') {
        let p = Path::new(path);
        if p.extension().and_then(|e| e.to_str()) == Some("f32") {
            let b = std::fs::read(p).map_err(|e| usage(format!("--vector {v}: {e}")))?;
            if b.is_empty() || b.len() % 4 != 0 {
                return Err(usage(format!(
                    "--vector {v}: {} bytes are not whole little-endian floats",
                    b.len()
                )));
            }
            b.as_chunks::<4>()
                .0
                .iter()
                .map(|c| f32::from_le_bytes(*c))
                .collect()
        } else {
            let (data, n, _) =
                crate::read_vectors(p).map_err(|e| usage(format!("--vector {v}: {e}")))?;
            if n != 1 {
                return Err(usage(format!("--vector {v}: {n} rows, not one")));
            }
            data
        }
    } else {
        let parsed: Value = serde_json::from_str(v)
            .map_err(|e| usage(format!("--vector: not a JSON array of numbers ({e})")))?;
        let arr = parsed
            .as_array()
            .ok_or_else(|| usage("--vector: not a JSON array of numbers"))?;
        arr.iter()
            .enumerate()
            .map(|(i, x)| {
                #[allow(clippy::cast_possible_truncation)] // checked finite after the narrowing
                x.as_f64()
                    .map(|f| f as f32)
                    .ok_or_else(|| usage(format!("--vector: item {i} is not a number")))
            })
            .collect::<Result<_, _>>()?
    };
    if values.is_empty() {
        return Err(usage("--vector: no values"));
    }
    if let Some(i) = values.iter().position(|x: &f32| !x.is_finite()) {
        return Err(usage(format!(
            "--vector: value {i} is not a finite 32-bit float"
        )));
    }
    Ok(values)
}

fn le_bytes(v: &[f32]) -> Vec<u8> {
    v.iter().flat_map(|x| x.to_le_bytes()).collect()
}

fn payload(f: &VectorFlags) -> Result<Option<Vec<u8>>, CliError> {
    let p = match (&f.payload, &f.payload_file) {
        (None, None) => return Ok(None),
        (Some(t), None) => t.clone().into_bytes(),
        (None, Some(path)) => {
            std::fs::read(path).map_err(|e| usage(format!("--payload-file {path}: {e}")))?
        }
        _ => return Err(usage("one payload source: --payload or --payload-file")),
    };
    if p.len() as u64 > MAX_PAYLOAD {
        return Err(usage(format!(
            "the payload is {} bytes, over the {MAX_PAYLOAD} the server keeps",
            p.len()
        )));
    }
    Ok(Some(p))
}

/// `vector ...`, from the arguments after `vector`.
pub fn run(args: &[String], env: &dyn Fn(&str) -> Option<OsString>) -> CliExit {
    let verb = args.first().map(String::as_str);
    if verb == Some("batch") {
        return crate::batch::run_vector(&args[1..], env);
    }
    let command = format!("vector {}", verb.unwrap_or(""));
    let fail = |e: CliError| crate::dispatch::new_failure(args, &command, &e);
    let (f, rest) = match take_flags(&args[1.min(args.len())..]) {
        Ok(t) => t,
        Err(m) => return fail(usage(m)),
    };
    match verb {
        None | Some("-h" | "--help") => return crate::dispatch::write_usage(VECTOR_USAGE),
        Some("get" | "put" | "delete" | "search") => {}
        Some(other) => {
            return fail(usage(format!(
                "unknown vector command '{other}'\n\n{VECTOR_USAGE}"
            )));
        }
    }
    let c = match crate::args::parse_client(&rest, VECTOR_USAGE) {
        Ok(Some(c)) => c,
        Ok(None) => return crate::dispatch::write_usage(VECTOR_USAGE),
        Err(m) => return fail(usage(m)),
    };
    match exec(verb.unwrap_or_default(), &command, &f, &c, env) {
        Ok(t) => crate::dispatch::write_out(&t),
        Err(e) => fail(e),
    }
}

fn exec(
    verb: &str,
    command: &str,
    f: &VectorFlags,
    c: &crate::args::ClientArgs,
    env: &dyn Fn(&str) -> Option<OsString>,
) -> Result<String, CliError> {
    let only = |allowed: &[&str]| -> Result<(), CliError> {
        let given = [
            ("--vector", f.vector.is_some()),
            ("--payload", f.payload.is_some()),
            ("--payload-file", f.payload_file.is_some()),
            ("--k", f.k.is_some()),
            ("--l", f.l.is_some()),
            ("--filter", f.filter.is_some()),
            ("--with-payload", f.with_payload),
            ("--explain", f.explain),
        ];
        match given.iter().find(|(n, on)| *on && !allowed.contains(n)) {
            Some((n, _)) => Err(usage(format!("'{command}' takes no {n}"))),
            None => Ok(()),
        }
    };
    let envelope = |target: Option<&str>, data: Value| {
        format!(
            "{}\n",
            crate::output::envelope(command, target, "ok", data, &[])
        )
    };
    let cell = crate::output::cell;
    if verb == "search" {
        only(&[
            "--vector",
            "--k",
            "--l",
            "--filter",
            "--with-payload",
            "--explain",
        ])?;
        let [index] = c.operands.as_slice() else {
            return Err(usage("'vector search' takes one index name"));
        };
        let q = Query {
            vector: read_vector(
                f.vector
                    .as_deref()
                    .ok_or_else(|| usage("'vector search' needs --vector"))?,
            )?,
            k: f.k
                .as_deref()
                .map(|k| parse_count("k", k))
                .transpose()?
                .unwrap_or(10),
            l: f.l
                .as_deref()
                .map(|l| parse_count("l", l))
                .transpose()?
                .unwrap_or(0),
            with_payload: f.with_payload,
            filter: f.filter.clone(),
            explain: f.explain,
        };
        let (e, mut s) = crate::dispatch::client_session(c, env)?;
        let found = search(&mut s, index, &q)?;
        return Ok(if c.json {
            let hits: Vec<Value> = found
                .hits
                .iter()
                .map(|h| {
                    let mut o = json!({"id": crate::output::id(h.id), "score": h.score});
                    if q.with_payload {
                        o["payload"] = h
                            .payload
                            .as_deref()
                            .map_or(Value::Null, crate::output::bytes);
                    }
                    o
                })
                .collect();
            let mut data = json!({"index": index, "hits": hits});
            if let Some(x) = &found.explain {
                data["explain"] = json!(x);
            }
            envelope(e.addr.value.as_deref(), data)
        } else {
            let mut t = String::from(if q.with_payload {
                "ID\tSCORE\tPAYLOAD\n"
            } else {
                "ID\tSCORE\n"
            });
            for h in &found.hits {
                t += &format!("{}\t{}", h.id, h.score);
                if q.with_payload {
                    t += &format!(
                        "\t{}",
                        h.payload
                            .as_deref()
                            .map_or_else(|| "(none)".to_owned(), crate::kv::text_value)
                    );
                }
                t.push('\n');
            }
            if let Some(x) = &found.explain {
                t += &format!("explain: {}\n", cell(x));
            }
            t
        });
    }
    let [index, id] = c.operands.as_slice() else {
        return Err(usage(format!("'{command}' takes an index name and an id")));
    };
    let id = parse_id(id)?;
    match verb {
        "get" => {
            only(&[])?;
            let (e, mut s) = crate::dispatch::client_session(c, env)?;
            let v = get(&mut s, index, id)?;
            Ok(if c.json {
                envelope(
                    e.addr.value.as_deref(),
                    json!({"index": index, "id": crate::output::id(id), "found": v.is_some(), "dim": v.as_ref().map(Vec::len), "vector": v}),
                )
            } else {
                v.map_or_else(
                    || "(absent)\n".to_owned(),
                    |v| format!("{}\n", serde_json::to_string(&v).unwrap_or_default()),
                )
            })
        }
        "put" => {
            only(&["--vector", "--payload", "--payload-file"])?;
            let v = read_vector(
                f.vector
                    .as_deref()
                    .ok_or_else(|| usage("'vector put' needs --vector"))?,
            )?;
            let p = payload(f)?;
            let (e, mut s) = crate::dispatch::client_session(c, env)?;
            put(&mut s, index, id, &v, p.as_deref())?;
            Ok(if c.json {
                envelope(
                    e.addr.value.as_deref(),
                    json!({"index": index, "id": crate::output::id(id), "dim": v.len(), "payload": if p.is_some() { "set" } else { "kept" }}),
                )
            } else {
                format!(
                    "put {} {id} ({} values{})\n",
                    cell(index),
                    v.len(),
                    if p.is_some() {
                        ", payload set"
                    } else {
                        ", payload kept"
                    }
                )
            })
        }
        "delete" => {
            only(&[])?;
            let (e, mut s) = crate::dispatch::client_session(c, env)?;
            let was = delete(&mut s, index, id)?;
            Ok(if c.json {
                envelope(
                    e.addr.value.as_deref(),
                    json!({"index": index, "id": crate::output::id(id), "was_present": was}),
                )
            } else if was {
                format!("deleted {} {id}\n", cell(index))
            } else {
                format!("{} {id} was not there\n", cell(index))
            })
        }
        _ => unreachable!("verbs are checked before"),
    }
}

/// VGET: the vector, or None when the id is absent.
///
/// # Errors
///
/// An absent index or a refusal, bytes that are not whole floats, the session failing.
pub fn get(s: &mut Session, index: &str, id: u64) -> Result<Option<Vec<f32>>, CliError> {
    let id = id.to_string();
    match s.read(&[b"SKEG.VGET".as_slice(), index.as_bytes(), id.as_bytes()])? {
        Frame::Null => Ok(None),
        Frame::Bulk(b) if !b.is_empty() && b.len() % 4 == 0 => Ok(Some(
            b.as_chunks::<4>()
                .0
                .iter()
                .map(|c| f32::from_le_bytes(*c))
                .collect(),
        )),
        Frame::Bulk(b) => Err(unreadable(
            "SKEG.VGET",
            format!("{} bytes are not whole floats", b.len()),
        )),
        Frame::Error(m) => Err(crate::index::refusal_or_error("SKEG.VGET", &m)),
        other => Err(unreadable("SKEG.VGET", format!("a {other:?} frame"))),
    }
}

/// VSET, confirmed only by `+OK`. `payload` None leaves the id's payload.
///
/// # Errors
///
/// Refused (dimension, quota, absent index), unknown outcome, the session failing.
pub fn put(
    s: &mut Session,
    index: &str,
    id: u64,
    vector: &[f32],
    payload: Option<&[u8]>,
) -> Result<(), CliError> {
    let (id, v) = (id.to_string(), le_bytes(vector));
    let mut args: Vec<&[u8]> = vec![b"SKEG.VSET", index.as_bytes(), id.as_bytes(), &v];
    if let Some(p) = payload {
        args.extend([b"PAYLOAD".as_slice(), p]);
    }
    s.mutate(&args, &crate::batch::ack_write_ok).map(|_| ())
}

/// VDEL answers 1 or 0; anything else is not its answer.
fn ack_vdel(f: &Frame) -> Ack {
    match f {
        Frame::Integer(0 | 1) => Ack::Confirmed,
        Frame::Error(e) => crate::batch::write_error(e),
        _ => Ack::Unrelated,
    }
}

/// VDEL: whether the id was there.
///
/// # Errors
///
/// Refused, unknown outcome, the session failing.
pub fn delete(s: &mut Session, index: &str, id: u64) -> Result<bool, CliError> {
    let id = id.to_string();
    match s.mutate(
        &[b"SKEG.VDEL".as_slice(), index.as_bytes(), id.as_bytes()],
        &ack_vdel,
    )? {
        (Frame::Integer(n), _) => Ok(n == 1),
        _ => unreachable!("ack_vdel confirms only 0 or 1"),
    }
}

/// What a search asks for.
pub struct Query {
    pub vector: Vec<f32>,
    pub k: u64,
    pub l: u64,
    pub with_payload: bool,
    pub filter: Option<String>,
    pub explain: bool,
}

pub struct Hit {
    pub id: u64,
    pub score: f64,
    pub payload: Option<Vec<u8>>,
}

pub struct Found {
    pub hits: Vec<Hit>,
    pub explain: Option<String>,
}

/// VSEARCH: the hits in the server's order, their scores as given.
///
/// # Errors
///
/// A refusal, an answer that cannot be read (an id that is not a u64, a hit
/// cut short), the session failing.
pub fn search(s: &mut Session, index: &str, q: &Query) -> Result<Found, CliError> {
    let (k, l, v) = (q.k.to_string(), q.l.to_string(), le_bytes(&q.vector));
    let mut args: Vec<&[u8]> = vec![
        b"SKEG.VSEARCH",
        index.as_bytes(),
        k.as_bytes(),
        l.as_bytes(),
        &v,
    ];
    if q.with_payload {
        args.push(b"WITHPAYLOAD");
    }
    if let Some(f) = &q.filter {
        args.extend([b"FILTER".as_slice(), f.as_bytes()]);
    }
    if q.explain {
        args.push(b"EXPLAIN");
    }
    let what = "SKEG.VSEARCH";
    let reply = match s.read(&args)? {
        Frame::Error(m) => return Err(crate::index::refusal_or_error(what, &m)),
        f => f,
    };
    let (flat, explain) = match (q.explain, reply) {
        (false, Frame::Array(items)) => (items, None),
        (true, Frame::Array(mut items)) if items.len() == 2 => {
            let text = match items.pop() {
                Some(Frame::Bulk(b)) => String::from_utf8_lossy(&b).into_owned(),
                Some(Frame::Simple(t)) => t,
                other => return Err(unreadable(what, format!("EXPLAIN text as {other:?}"))),
            };
            match items.pop() {
                Some(Frame::Array(hits)) => (hits, Some(text)),
                other => return Err(unreadable(what, format!("EXPLAIN hits as {other:?}"))),
            }
        }
        (_, other) => return Err(unreadable(what, format!("a {other:?} frame, not the hits"))),
    };
    let stride = if q.with_payload { 3 } else { 2 };
    if flat.len() % stride != 0 {
        return Err(unreadable(
            what,
            format!("{} items are not whole hits of {stride}", flat.len()),
        ));
    }
    let hits = flat
        .chunks(stride)
        .map(|h| {
            let id = match &h[0] {
                Frame::Bulk(b) if !b.is_empty() && b.iter().all(u8::is_ascii_digit) => {
                    std::str::from_utf8(b)
                        .ok()
                        .and_then(|t| t.parse::<u64>().ok())
                }
                _ => None,
            }
            .ok_or_else(|| unreadable(what, format!("an id {:?} that is not a u64", h[0])))?;
            let score = match &h[1] {
                Frame::Double(d) => *d,
                other => {
                    return Err(unreadable(
                        what,
                        format!("a score {other:?} that is not a double"),
                    ));
                }
            };
            let payload = match h.get(2) {
                None | Some(Frame::Null) => None,
                Some(Frame::Bulk(b)) => Some(b.to_vec()),
                Some(other) => return Err(unreadable(what, format!("a payload {other:?}"))),
            };
            Ok(Hit { id, score, payload })
        })
        .collect::<Result<_, CliError>>()?;
    Ok(Found { hits, explain })
}

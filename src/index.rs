//! `index list` and `index describe`: the server's own answers, read into
//! typed fields. A line or a map that cannot be read is an error, never an
//! empty result; a refusal of authority is its own error.

use serde_json::{Map, Value, json};
use skeg_resp3::Frame;

use crate::error::{CliError, ErrorCode};
use crate::session::Session;

fn invalid(what: &str, why: impl std::fmt::Display) -> CliError {
    CliError { code: ErrorCode::Operational, message: format!("{what}: the server's answer cannot be read: {why}"), write_outcome: None }
}

/// An error reply as a command error: a refusal of authority is denied.
pub(crate) fn refusal_or_error(what: &str, m: &str) -> CliError {
    let code = if crate::status::refused(m) { ErrorCode::Denied } else { ErrorCode::Operational };
    CliError { code, message: format!("{what}: {m}"), write_outcome: None }
}

/// The fields of VINDEX.LIST a row must have, and those read as numbers.
const REQUIRED: [&str; 4] = ["name", "dim", "kind", "backend"];
const NUMBERS: [&str; 7] = ["dim", "n_vectors", "delta", "runs", "run_rows", "tombs", "base"];

/// VINDEX.LIST's text: a row per line, `key=value` tokens; the known fields
/// typed, the others kept under `extra` as text.
///
/// # Errors
///
/// A token without `=`, a row without a required field, a number that is not one.
pub fn parse_list(text: &str) -> Result<Vec<Value>, String> {
    text.lines()
        .filter(|l| !l.is_empty())
        .enumerate()
        .map(|(i, line)| {
            let mut row = Map::new();
            let mut extra = Map::new();
            for token in line.split(' ').filter(|t| !t.is_empty()) {
                let (k, v) = token.split_once('=').ok_or_else(|| format!("line {}: {:?} is not key=value", i + 1, crate::output::cell(token)))?;
                if row.contains_key(k) || extra.contains_key(k) {
                    return Err(format!("line {}: {} given twice", i + 1, crate::output::cell(k)));
                }
                if NUMBERS.contains(&k) {
                    let n: u64 = v.parse().map_err(|_| format!("line {}: {k}={:?} is not a number", i + 1, crate::output::cell(v)))?;
                    row.insert(k.to_owned(), json!(n));
                } else if REQUIRED.contains(&k) || k == "resident" {
                    row.insert(k.to_owned(), json!(v));
                } else {
                    extra.insert(k.to_owned(), json!(v));
                }
            }
            if let Some(missing) = REQUIRED.iter().find(|k| !row.contains_key(**k)) {
                return Err(format!("line {}: no {missing}", i + 1));
            }
            row.insert("extra".into(), Value::Object(extra));
            Ok(Value::Object(row))
        })
        .collect()
}

/// The indexes the session's login can see.
///
/// # Errors
///
/// A refusal (denied), an answer that cannot be read, the session failing.
pub fn list(s: &mut Session) -> Result<Vec<Value>, CliError> {
    match s.read(&[b"SKEG.VINDEX.LIST".as_slice()])? {
        Frame::Bulk(b) => {
            let text = std::str::from_utf8(&b).map_err(|_| invalid("SKEG.VINDEX.LIST", "bytes that are not UTF-8"))?;
            parse_list(text).map_err(|e| invalid("SKEG.VINDEX.LIST", e))
        }
        Frame::Error(m) => Err(refusal_or_error("SKEG.VINDEX.LIST", &m)),
        other => Err(invalid("SKEG.VINDEX.LIST", format!("a {other:?} frame, not its text"))),
    }
}

fn value(f: &Frame) -> Value {
    match f {
        Frame::Simple(s) => json!(s),
        Frame::Bulk(b) => json!(String::from_utf8_lossy(b)),
        Frame::Integer(i) => json!(i),
        Frame::Double(d) => json!(d),
        Frame::Boolean(b) => json!(b),
        Frame::Null => Value::Null,
        Frame::Map(m) => Value::Object(m.iter().map(|(k, v)| (crate::resp::text(k), value(v))).collect()),
        Frame::Array(a) | Frame::Set(a) | Frame::Push(a) => Value::Array(a.iter().map(value).collect()),
        other => json!(format!("{other:?}")),
    }
}

/// VINDEX.INFO's map as an object: each key once, and its core fields
/// present with their types and in range - dim a positive integer, count a
/// non-negative one, kind, backend and persistence text.
fn info(m: &[(Frame, Frame)]) -> Result<Value, String> {
    let mut out = Map::new();
    for (k, v) in m {
        let key = match k {
            Frame::Simple(s) => s.clone(),
            Frame::Bulk(b) => std::str::from_utf8(b).map_err(|_| "a key that is not UTF-8".to_owned())?.to_owned(),
            _ => return Err("a key that is not text".to_owned()),
        };
        if out.insert(key.clone(), value(v)).is_some() {
            return Err(format!("{} given twice", crate::output::cell(&key)));
        }
    }
    let int = |k: &str| out.get(k).and_then(Value::as_i64).ok_or_else(|| format!("no {k} as an integer"));
    if int("dim")? <= 0 {
        return Err("dim is not positive".to_owned());
    }
    if int("count")? < 0 {
        return Err("count is negative".to_owned());
    }
    for k in ["kind", "backend", "persistence"] {
        if out.get(k).is_none_or(|v| v.as_str().is_none_or(str::is_empty)) {
            return Err(format!("no {k} as text"));
        }
    }
    Ok(Value::Object(out))
}

/// What the server says of `name`: VINDEX.INFO's map, its values typed.
///
/// # Errors
///
/// An absent index or a refusal (as the server words it), an answer that is
/// not a map, the session failing.
pub fn describe(s: &mut Session, name: &str) -> Result<Value, CliError> {
    match s.read(&[b"SKEG.VINDEX.INFO".as_slice(), name.as_bytes()])? {
        Frame::Map(m) => info(&m).map_err(|e| invalid("SKEG.VINDEX.INFO", e)),
        Frame::Error(m) => Err(refusal_or_error("SKEG.VINDEX.INFO", &m)),
        _ => Err(invalid("SKEG.VINDEX.INFO", "not a map")),
    }
}

/// The rows as a table, every value escaped.
#[must_use]
pub fn render_list(rows: &[Value]) -> String {
    use crate::output::cell;
    let s = |v: &Value| cell(&v.as_str().map_or_else(|| v.to_string(), str::to_owned));
    let mut out = String::from("NAME\tDIM\tKIND\tBACKEND\tVECTORS\n");
    for r in rows {
        out += &format!("{}\t{}\t{}\t{}\t{}\n", s(&r["name"]), s(&r["dim"]), s(&r["kind"]), s(&r["backend"]), s(&r["n_vectors"]));
    }
    out
}

/// A description as `key: value` lines, every value escaped.
#[must_use]
pub fn render_info(name: &str, info: &Value) -> String {
    use crate::output::cell;
    let mut out = format!("index: {}\n", cell(name));
    if let Some(m) = info.as_object() {
        for (k, v) in m {
            out += &format!("{}: {}\n", cell(k), cell(&v.as_str().map_or_else(|| v.to_string(), str::to_owned)));
        }
    }
    out
}

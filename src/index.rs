//! `index list` and `index describe`: the server's own answers, read into
//! typed fields. A line or a map that cannot be read is an error, never an
//! empty result; a refusal of authority is its own error.

use serde_json::{Map, Value, json};
use skeg_resp3::Frame;

use crate::error::{CliError, ErrorCode};
use crate::session::Session;

fn invalid(what: &str, why: impl std::fmt::Display) -> CliError {
    CliError {
        code: ErrorCode::Operational,
        message: format!("{what}: the server's answer cannot be read: {why}"),
        write_outcome: None,
    }
}

/// An error reply as a command error: a refusal of authority is denied.
pub(crate) fn refusal_or_error(what: &str, m: &str) -> CliError {
    let code = if crate::status::refused(m) {
        ErrorCode::Denied
    } else {
        ErrorCode::Operational
    };
    CliError {
        code,
        message: format!("{what}: {m}"),
        write_outcome: None,
    }
}

/// The largest dimension a server takes (CAPABILITIES' limits.max_dim).
pub const MAX_DIM: u64 = 65_536;

/// The fields of VINDEX.LIST a row must have, and those read as numbers.
const REQUIRED: [&str; 4] = ["name", "dim", "kind", "backend"];
const NUMBERS: [&str; 7] = [
    "dim",
    "n_vectors",
    "delta",
    "runs",
    "run_rows",
    "tombs",
    "base",
];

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
                let (k, v) = token.split_once('=').ok_or_else(|| {
                    format!(
                        "line {}: {:?} is not key=value",
                        i + 1,
                        crate::output::cell(token)
                    )
                })?;
                if row.contains_key(k) || extra.contains_key(k) {
                    return Err(format!(
                        "line {}: {} given twice",
                        i + 1,
                        crate::output::cell(k)
                    ));
                }
                if NUMBERS.contains(&k) {
                    let n: u64 = v.parse().map_err(|_| {
                        format!(
                            "line {}: {k}={:?} is not a number",
                            i + 1,
                            crate::output::cell(v)
                        )
                    })?;
                    row.insert(k.to_owned(), json!(n));
                } else if REQUIRED.contains(&k) || k == "resident" {
                    row.insert(k.to_owned(), json!(v));
                } else {
                    extra.insert(k.to_owned(), json!(v));
                }
            }
            if let Some(missing) = REQUIRED
                .iter()
                .find(|k| row.get(**k).is_none_or(|v| v.as_str() == Some("")))
            {
                return Err(format!("line {}: no {missing}", i + 1));
            }
            if !row["dim"]
                .as_u64()
                .is_some_and(|d| (1..=MAX_DIM).contains(&d))
            {
                return Err(format!(
                    "line {}: dim {} is not 1-{MAX_DIM}",
                    i + 1,
                    row["dim"]
                ));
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
            let text = std::str::from_utf8(&b)
                .map_err(|_| invalid("SKEG.VINDEX.LIST", "bytes that are not UTF-8"))?;
            parse_list(text).map_err(|e| invalid("SKEG.VINDEX.LIST", e))
        }
        Frame::Error(m) => Err(refusal_or_error("SKEG.VINDEX.LIST", &m)),
        other => Err(invalid(
            "SKEG.VINDEX.LIST",
            format!("a {other:?} frame, not its text"),
        )),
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
        Frame::Map(m) => Value::Object(
            m.iter()
                .map(|(k, v)| (crate::resp::text(k), value(v)))
                .collect(),
        ),
        Frame::Array(a) | Frame::Set(a) | Frame::Push(a) => {
            Value::Array(a.iter().map(value).collect())
        }
        other => json!(format!("{other:?}")),
    }
}

/// VINDEX.INFO's map as an object: each key once, and its core fields checked
/// on the wire before anything is converted - dim an integer 1-MAX_DIM, count
/// a non-negative integer, kind, backend and persistence non-empty text in
/// UTF-8 (an error frame is not text).
fn info(m: &[(Frame, Frame)]) -> Result<Value, String> {
    let mut out = Map::new();
    let mut core: std::collections::BTreeMap<String, &Frame> = std::collections::BTreeMap::new();
    for (k, v) in m {
        let key = match k {
            Frame::Simple(s) => s.clone(),
            Frame::Bulk(b) => std::str::from_utf8(b)
                .map_err(|_| "a key that is not UTF-8".to_owned())?
                .to_owned(),
            _ => return Err("a key that is not text".to_owned()),
        };
        if out.insert(key.clone(), value(v)).is_some() {
            return Err(format!("{} given twice", crate::output::cell(&key)));
        }
        core.insert(key, v);
    }
    match core.get("dim") {
        Some(Frame::Integer(d)) if u64::try_from(*d).is_ok_and(|d| (1..=MAX_DIM).contains(&d)) => {}
        _ => return Err(format!("no dim as an integer 1-{MAX_DIM}")),
    }
    match core.get("count") {
        Some(Frame::Integer(c)) if *c >= 0 => {}
        _ => return Err("no count as a non-negative integer".to_owned()),
    }
    for k in ["kind", "backend", "persistence"] {
        let text = match core.get(k) {
            Some(Frame::Simple(s)) => Some(s.as_str()),
            Some(Frame::Bulk(b)) => std::str::from_utf8(b).ok(),
            _ => None,
        };
        if text.is_none_or(str::is_empty) {
            return Err(format!("no {k} as UTF-8 text"));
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
        out += &format!(
            "{}\t{}\t{}\t{}\t{}\n",
            s(&r["name"]),
            s(&r["dim"]),
            s(&r["kind"]),
            s(&r["backend"]),
            s(&r["n_vectors"])
        );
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
            out += &format!(
                "{}: {}\n",
                cell(k),
                cell(&v.as_str().map_or_else(|| v.to_string(), str::to_owned))
            );
        }
    }
    out
}

/// What `index create` asks for. `kind` is sent as given, or left to the
/// server; `persistence` is always sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Create {
    pub name: String,
    pub dim: u64,
    pub kind: Option<String>,
    pub backend: String,
    pub persistence: String,
    pub l: Option<u64>,
    pub if_not_exists: bool,
}

impl Create {
    fn args(&self) -> Vec<String> {
        let mut a = vec![
            "SKEG.VINDEX.CREATE".to_owned(),
            self.name.clone(),
            self.dim.to_string(),
        ];
        if let Some(k) = &self.kind {
            a.extend(["KIND".to_owned(), k.clone()]);
        }
        a.extend([
            "BACKEND".to_owned(),
            self.backend.clone(),
            "PERSISTENCE".to_owned(),
            self.persistence.clone(),
        ]);
        if let Some(l) = self.l {
            a.extend(["L".to_owned(), l.to_string()]);
        }
        if self.if_not_exists {
            a.push("IFNOTEXISTS".to_owned());
        }
        a
    }
}

/// What a create came to: the parameters the server kept, or why they could
/// not be read back. The index exists either way.
pub struct Created {
    pub effective: Result<Value, CliError>,
}

/// Create `c`: sent once, confirmed only by `+OK`; then its parameters read
/// back from INFO.
///
/// # Errors
///
/// The create refused (rejected), its outcome unknown, the session failing.
pub fn create(s: &mut Session, c: &Create) -> Result<Created, CliError> {
    let args = c.args();
    let refs: Vec<&[u8]> = args.iter().map(String::as_bytes).collect();
    s.mutate(&refs, &crate::session::ack_ok)
        .map_err(|e| match e.write_outcome {
            Some(crate::error::WriteOutcome::Rejected) => CliError {
                code: if crate::status::refused(&e.message) {
                    ErrorCode::Denied
                } else {
                    ErrorCode::Operational
                },
                ..e
            },
            _ => e,
        })?;
    Ok(Created {
        effective: describe(s, &c.name),
    })
}

/// Drop `name`: sent once, confirmed only by `+OK`, never sent again.
///
/// # Errors
///
/// The drop refused (an absent index among them), its outcome unknown (exit
/// 6: check with `index list`), the session failing.
pub fn drop_index(s: &mut Session, name: &str) -> Result<(), CliError> {
    s.mutate(&[b"SKEG.VINDEX.DROP".as_slice(), name.as_bytes()], &crate::session::ack_ok).map(|_| ()).map_err(|e| match e.write_outcome {
        Some(crate::error::WriteOutcome::Unknown) => CliError { message: format!("{}; the drop's outcome is unknown and it was not sent again: check with 'index list'", e.message), ..e },
        _ => e,
    })
}

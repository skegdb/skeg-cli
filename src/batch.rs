//! `kv batch` and `vector batch`: JSONL operations, one result record per
//! input line, then a summary.
//!
//! Nothing is retried. A line refused is reported and the batch goes on; a
//! line whose outcome is unknown stops it, and every later line is
//! `not_sent`. A line that does not parse stops the batch before its group is
//! sent. `kv batch` sends one single-key command per line (never MSET, which
//! the server refuses across shards); `vector batch` sends VMSET groups within
//! the server's caps.

use std::ffi::OsString;
use std::io::{BufRead, BufReader, Read};
use std::time::Duration;

use serde_json::{Value, json};
use skeg_resp3::Frame;

use crate::error::{CliError, CliExit, ErrorCode, WriteOutcome};
use crate::session::{Ack, Session};

/// The most items one VMSET takes.
pub const MAX_ITEMS: usize = 4096;
/// The most bytes of vectors and payloads one VMSET group carries.
pub const MAX_GROUP_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Status {
    Applied,
    Refused,
    Unknown,
    NotSent,
}

impl Status {
    fn name(self) -> &'static str {
        match self {
            Self::Applied => "applied",
            Self::Refused => "refused",
            Self::Unknown => "unknown",
            Self::NotSent => "not_sent",
        }
    }
}

/// Counts and the records written so far, each record on stdout as it comes.
#[derive(Default)]
struct Report {
    applied: u64,
    refused: u64,
    unknown: u64,
    not_sent: u64,
    denied: bool,
    resume_at: Option<u64>,
    parse_error: Option<(u64, String)>,
    write_failed: bool,
}

impl Report {
    fn record(&mut self, line: u64, status: Status, extra: Value) {
        match status {
            Status::Applied => self.applied += 1,
            Status::Refused => self.refused += 1,
            Status::Unknown => {
                self.unknown += 1;
                self.resume_at.get_or_insert(line);
            }
            Status::NotSent => {
                self.not_sent += 1;
                self.resume_at.get_or_insert(line);
            }
        }
        let mut r = json!({"type": "result", "line": line, "status": status.name()});
        if let (Some(o), Some(e)) = (r.as_object_mut(), extra.as_object()) {
            o.extend(e.clone());
        }
        self.emit(&r);
    }

    fn emit(&mut self, v: &Value) {
        if crate::output::out(&format!("{v}\n")).is_err() {
            self.write_failed = true;
        }
    }

    fn finish(mut self) -> CliExit {
        let summary = json!({
            "type": "summary",
            "applied": self.applied,
            "refused": self.refused,
            "unknown": self.unknown,
            "not_sent": self.not_sent,
            "resume_at": self.resume_at,
            "parse_error": self.parse_error.as_ref().map(|(l, m)| json!({"line": l, "message": m})),
        });
        self.emit(&summary);
        let code = if self.unknown > 0 {
            ErrorCode::WriteUnknown as u8
        } else if self.parse_error.is_some() || self.write_failed || self.not_sent > 0 {
            ErrorCode::Operational as u8
        } else if self.denied {
            ErrorCode::Denied as u8
        } else if self.refused > 0 {
            ErrorCode::Partial as u8
        } else {
            0
        };
        CliExit { code }
    }
}

/// The input's lines, numbered from 1.
struct Lines {
    inner: Box<dyn BufRead>,
    next: u64,
}

impl Lines {
    fn open(from: &str) -> Result<Self, CliError> {
        let inner: Box<dyn BufRead> = if from == "-" {
            Box::new(BufReader::new(std::io::stdin()))
        } else {
            Box::new(BufReader::new(
                std::fs::File::open(from).map_err(|e| usage(format!("--from {from}: {e}")))?,
            ))
        };
        Ok(Self { inner, next: 1 })
    }

    /// The next non-empty line and its number; an unreadable line is a parse error.
    fn next_line(&mut self) -> Option<(u64, Result<String, String>)> {
        loop {
            let mut buf = Vec::new();
            match self
                .inner
                .by_ref()
                .take(256 * 1024 * 1024)
                .read_until(b'\n', &mut buf)
            {
                Ok(0) => return None,
                Ok(_) => {
                    let n = self.next;
                    self.next += 1;
                    match String::from_utf8(buf) {
                        Ok(s) if s.trim().is_empty() => {}
                        Ok(s) => return Some((n, Ok(s))),
                        Err(_) => return Some((n, Err("not UTF-8".to_owned()))),
                    }
                }
                Err(e) => {
                    let n = self.next;
                    self.next += 1;
                    return Some((n, Err(e.to_string())));
                }
            }
        }
    }

    /// Every line left, reported `not_sent`.
    fn drain(&mut self, r: &mut Report) {
        while let Some((n, _)) = self.next_line() {
            r.record(n, Status::NotSent, json!({}));
        }
    }
}

fn usage(m: impl Into<String>) -> CliError {
    CliError {
        code: ErrorCode::Usage,
        message: m.into(),
        write_outcome: None,
    }
}

/// Standard base64, padding required.
fn unbase64(s: &str) -> Result<Vec<u8>, String> {
    let val = |c: u8| -> Result<u32, String> {
        Ok(u32::from(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return Err(format!("{:?} is not base64", char::from(c))),
        }))
    };
    let b = s.as_bytes();
    if !b.len().is_multiple_of(4) {
        return Err("base64 of a length that is not a multiple of 4".to_owned());
    }
    let mut out = Vec::with_capacity(b.len() / 4 * 3);
    for (i, q) in b.chunks(4).enumerate() {
        let last = i == b.len() / 4 - 1;
        let pad = q.iter().rev().take_while(|c| **c == b'=').count();
        if pad > 2 || (pad > 0 && !last) {
            return Err("base64 padding in the middle".to_owned());
        }
        let mut n = 0u32;
        for &c in &q[..4 - pad] {
            n = (n << 6) | val(c)?;
        }
        n <<= 6 * pad;
        let bytes = n.to_be_bytes();
        out.extend_from_slice(&bytes[1..4 - pad]);
    }
    Ok(out)
}

/// What an error answer to one write says of it. Refused only in the forms
/// the server sends before writing: admission, the request's own mistakes,
/// authority. A fault after the write may have reached a shard (storage, an
/// unavailable shard), and a text not known here, leave it unknown.
pub(crate) fn write_error(e: &str) -> Ack {
    if e.starts_with("NOTDURABLE") {
        Ack::NotDurable(e.to_owned())
    } else if refused_before_write(e) {
        Ack::Rejected(e.to_owned())
    } else {
        Ack::Uncertain(e.to_owned())
    }
}

/// `+OK` confirms a write; an error is judged by `write_error`.
pub(crate) fn ack_write_ok(f: &Frame) -> Ack {
    match f {
        Frame::Simple(s) if s == "OK" => Ack::Confirmed,
        Frame::Error(e) => write_error(e),
        _ => Ack::Unrelated,
    }
}

fn refused_before_write(e: &str) -> bool {
    crate::reply_error::refused_before_write(e)
}

// ── kv batch ─────────────────────────────────────────────────────────

/// One kv line: the command to send, and what an applied answer reports.
fn kv_line(text: &str, yes: bool) -> Result<(Vec<Vec<u8>>, &'static str), String> {
    let v: Value = serde_json::from_str(text).map_err(|e| format!("not JSON: {e}"))?;
    let o = v.as_object().ok_or("not a JSON object")?;
    let key = o
        .get("key")
        .and_then(Value::as_str)
        .ok_or("no \"key\" as a string")?;
    let value = || -> Result<Vec<u8>, String> {
        match (o.get("value"), o.get("value_base64")) {
            (Some(Value::String(t)), None) => Ok(t.clone().into_bytes()),
            (None, Some(Value::String(b))) => unbase64(b),
            (None, None) => Err("no \"value\" or \"value_base64\"".to_owned()),
            _ => Err("one of \"value\" (text) or \"value_base64\"".to_owned()),
        }
    };
    let op = o.get("op").and_then(Value::as_str).ok_or("no \"op\"")?;
    let k = key.as_bytes().to_vec();
    Ok(match op {
        "set" => (vec![b"SET".to_vec(), k, value()?], "ok"),
        "append" => (vec![b"APPEND".to_vec(), k, value()?], "length"),
        "incr" => match o.get("by") {
            None => (vec![b"INCR".to_vec(), k], "value"),
            Some(Value::String(b)) => {
                let by: i64 = b
                    .parse()
                    .map_err(|_| format!("\"by\" {b:?} is not a signed 64-bit number"))?;
                (
                    vec![b"INCRBY".to_vec(), k, by.to_string().into_bytes()],
                    "value",
                )
            }
            Some(_) => return Err("\"by\" as a decimal string".to_owned()),
        },
        "delete" if yes => (vec![b"DEL".to_vec(), k], "deleted"),
        "delete" => return Err("a delete line needs --yes".to_owned()),
        other => return Err(format!("unknown op {other:?}: set, append, incr or delete")),
    })
}

fn kv_ack(what: &'static str) -> impl Fn(&Frame) -> Ack {
    move |f| match (what, f) {
        ("ok", Frame::Simple(s)) if s == "OK" => Ack::Confirmed,
        ("deleted", Frame::Integer(0 | 1)) | ("length" | "value", Frame::Integer(_)) => {
            Ack::Confirmed
        }
        (_, Frame::Error(e)) => write_error(e),
        _ => Ack::Unrelated,
    }
}

fn kv_batch(s: &mut Session, lines: &mut Lines, yes: bool, step: Duration) -> Report {
    let mut r = Report::default();
    while let Some((n, text)) = lines.next_line() {
        let parsed = text.and_then(|t| kv_line(&t, yes));
        let (cmd, what) = match parsed {
            Ok(p) => p,
            Err(m) => {
                r.parse_error = Some((n, m));
                r.record(n, Status::NotSent, json!({}));
                lines.drain(&mut r);
                return r;
            }
        };
        let args: Vec<&[u8]> = cmd.iter().map(Vec::as_slice).collect();
        // Each command has the whole timeout: a batch may outlast it.
        if let Err(e) = s.set_deadline(step) {
            r.record(n, Status::NotSent, json!({"error": e.message}));
            lines.drain(&mut r);
            return r;
        }
        match s.mutate(&args, &kv_ack(what)) {
            Ok((f, _)) => {
                let extra = match (what, f) {
                    ("value", Frame::Integer(i)) => json!({"value": i.to_string()}),
                    (w @ ("length" | "deleted"), Frame::Integer(i)) => json!({ w: i }),
                    _ => json!({}),
                };
                r.record(n, Status::Applied, extra);
            }
            Err(e) if e.write_outcome == Some(WriteOutcome::Rejected) => {
                r.denied |= e.code == ErrorCode::Denied;
                r.record(n, Status::Refused, json!({"error": e.message}));
            }
            Err(e) if e.write_outcome == Some(WriteOutcome::NotSent) => {
                r.record(n, Status::NotSent, json!({"error": e.message}));
                lines.drain(&mut r);
                return r;
            }
            Err(e) => {
                r.record(n, Status::Unknown, json!({"error": e.message}));
                lines.drain(&mut r);
                return r;
            }
        }
    }
    r
}

// ── vector batch ─────────────────────────────────────────────────────

/// One `put` line: its id, its vector as wire bytes, its payload.
#[derive(Debug, PartialEq)]
struct Put {
    line: u64,
    id: u64,
    vector: Vec<u8>,
    payload: Option<Vec<u8>>,
}

impl Put {
    fn size(&self) -> usize {
        self.vector.len() + self.payload.as_ref().map_or(0, Vec::len)
    }
}

fn put_line(line: u64, text: &str) -> Result<Put, String> {
    let v: Value = serde_json::from_str(text).map_err(|e| format!("not JSON: {e}"))?;
    let o = v.as_object().ok_or("not a JSON object")?;
    match o.get("op").and_then(Value::as_str) {
        Some("put") => {}
        other => return Err(format!("op {other:?}: a vector batch takes \"put\" lines")),
    }
    let id = match o.get("id") {
        Some(Value::String(s)) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => s
            .parse::<u64>()
            .map_err(|_| format!("id {s:?} is over {}", u64::MAX))?,
        _ => return Err("\"id\" as a decimal string 0-18446744073709551615".to_owned()),
    };
    let values = o
        .get("vector")
        .and_then(Value::as_array)
        .ok_or("no \"vector\" array")?;
    if values.is_empty() {
        return Err("an empty vector".to_owned());
    }
    let mut vector = Vec::with_capacity(values.len() * 4);
    for (i, x) in values.iter().enumerate() {
        #[allow(clippy::cast_possible_truncation)] // checked finite after the narrowing
        let f = x
            .as_f64()
            .map(|f| f as f32)
            .filter(|f| f.is_finite())
            .ok_or_else(|| format!("vector value {i} is not a finite 32-bit float"))?;
        vector.extend_from_slice(&f.to_le_bytes());
    }
    let payload = match (o.get("payload"), o.get("payload_base64")) {
        (None, None) => None,
        (Some(Value::String(t)), None) => Some(t.clone().into_bytes()),
        (None, Some(Value::String(b))) => Some(unbase64(b)?),
        _ => return Err("one of \"payload\" (text) or \"payload_base64\"".to_owned()),
    };
    if payload.as_ref().is_some_and(Vec::is_empty) {
        return Err(
            "an empty payload: VMSET stores it as none; use 'vector put --payload \"\"'".to_owned(),
        );
    }
    if payload
        .as_ref()
        .is_some_and(|p| p.len() as u64 > crate::vector::MAX_PAYLOAD)
    {
        return Err(format!(
            "a payload over {} bytes",
            crate::vector::MAX_PAYLOAD
        ));
    }
    Ok(Put {
        line,
        id,
        vector,
        payload,
    })
}

/// Whether `next` still fits in a group of `items` holding `bytes`.
fn fits(items: usize, bytes: usize, next: &Put, max_items: usize, max_bytes: usize) -> bool {
    items == 0 || (items < max_items && bytes + next.size() <= max_bytes)
}

/// A VMSET reply of `n` items, each OK or an error: accepted as the
/// command's answer, its items read after.
fn ack_vmset_shape(n: usize) -> impl Fn(&Frame) -> Ack {
    move |f| match f {
        Frame::Array(items)
            if items.len() == n
                && items.iter().all(|i| {
                    matches!(i, Frame::Error(_)) || matches!(i, Frame::Simple(s) if s == "OK")
                }) =>
        {
            Ack::Confirmed
        }
        Frame::Error(e) => write_error(e),
        _ => Ack::Unrelated,
    }
}

/// Send `group`; false when the batch must stop.
fn send_group(s: &mut Session, index: &str, group: &[Put], r: &mut Report, step: Duration) -> bool {
    if let Err(e) = s.set_deadline(step) {
        for p in group {
            r.record(
                p.line,
                Status::NotSent,
                json!({"id": crate::output::id(p.id), "error": e.message}),
            );
        }
        return false;
    }
    let ids: Vec<String> = group.iter().map(|p| p.id.to_string()).collect();
    let mut args: Vec<&[u8]> = vec![b"SKEG.VMSET", index.as_bytes()];
    for (p, id) in group.iter().zip(&ids) {
        args.extend([
            id.as_bytes(),
            p.vector.as_slice(),
            p.payload.as_deref().unwrap_or_default(),
        ]);
    }
    let id = |p: &Put| crate::output::id(p.id);
    match s.mutate(&args, &ack_vmset_shape(group.len())) {
        Ok((Frame::Array(items), _)) => {
            let mut go_on = true;
            for (p, item) in group.iter().zip(items) {
                match item {
                    Frame::Error(e) => match write_error(&e) {
                        Ack::Rejected(_) => {
                            r.record(p.line, Status::Refused, json!({"id": id(p), "error": e}))
                        }
                        Ack::NotDurable(_) => r.record(
                            p.line,
                            Status::Applied,
                            json!({"id": id(p), "not_durable": e}),
                        ),
                        _ => {
                            go_on = false;
                            r.record(p.line, Status::Unknown, json!({"id": id(p), "error": e}));
                        }
                    },
                    _ => r.record(p.line, Status::Applied, json!({"id": id(p)})),
                }
            }
            go_on
        }
        Ok(_) => unreachable!("the shape check confirms only an array"),
        Err(e) => {
            let status = match e.write_outcome {
                Some(WriteOutcome::Rejected) => Status::Refused,
                Some(WriteOutcome::NotSent) => Status::NotSent,
                _ => Status::Unknown,
            };
            r.denied |= e.code == ErrorCode::Denied;
            for p in group {
                r.record(p.line, status, json!({"id": id(p), "error": e.message}));
            }
            status == Status::Refused
        }
    }
}

fn vector_batch(
    s: &mut Session,
    index: &str,
    lines: &mut Lines,
    max_items: usize,
    max_bytes: usize,
    step: Duration,
) -> Report {
    let mut r = Report::default();
    let mut group: Vec<Put> = Vec::new();
    let mut bytes = 0;
    loop {
        let next = lines.next_line();
        let parsed = match next {
            None => None,
            Some((n, text)) => match text.and_then(|t| put_line(n, &t)) {
                Ok(p) => Some(p),
                Err(m) => {
                    // The group being built is not sent: it ends at a line that does not parse.
                    r.parse_error = Some((n, m));
                    for p in &group {
                        r.record(
                            p.line,
                            Status::NotSent,
                            json!({"id": crate::output::id(p.id)}),
                        );
                    }
                    r.record(n, Status::NotSent, json!({}));
                    lines.drain(&mut r);
                    return r;
                }
            },
        };
        let flush = match &parsed {
            None => !group.is_empty(),
            Some(p) => !fits(group.len(), bytes, p, max_items, max_bytes),
        };
        if flush {
            let sent = std::mem::take(&mut group);
            bytes = 0;
            if !send_group(s, index, &sent, &mut r, step) {
                if let Some(p) = &parsed {
                    r.record(
                        p.line,
                        Status::NotSent,
                        json!({"id": crate::output::id(p.id)}),
                    );
                }
                lines.drain(&mut r);
                return r;
            }
        }
        match parsed {
            None => return r,
            Some(p) => {
                bytes += p.size();
                group.push(p);
            }
        }
    }
}

// ── entry points ─────────────────────────────────────────────────────

fn take(args: &[String]) -> Result<(Option<String>, bool, Vec<String>), String> {
    let (mut from, mut yes, mut rest) = (None, false, Vec::new());
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--from" if from.is_some() => return Err("'--from' is given twice".to_owned()),
            "--from" => from = Some(it.next().ok_or("missing value for '--from'")?.clone()),
            "--yes" if yes => return Err("'--yes' is given twice".to_owned()),
            "--yes" => yes = true,
            _ => rest.push(a.clone()),
        }
    }
    Ok((from, yes, rest))
}

/// `kv batch --from FILE|- [--yes]`, from the arguments after `batch`.
pub fn run_kv(args: &[String], env: &dyn Fn(&str) -> Option<OsString>) -> CliExit {
    run(
        args,
        "kv batch",
        env,
        |s, _, lines, yes, step| kv_batch(s, lines, yes, step),
        false,
    )
}

/// `vector batch INDEX --from FILE|-`, from the arguments after `batch`.
pub fn run_vector(args: &[String], env: &dyn Fn(&str) -> Option<OsString>) -> CliExit {
    run(
        args,
        "vector batch",
        env,
        |s, index, lines, _, step| {
            vector_batch(
                s,
                index.unwrap_or_default(),
                lines,
                MAX_ITEMS,
                MAX_GROUP_BYTES,
                step,
            )
        },
        true,
    )
}

fn run(
    args: &[String],
    command: &str,
    env: &dyn Fn(&str) -> Option<OsString>,
    body: impl Fn(&mut Session, Option<&str>, &mut Lines, bool, Duration) -> Report,
    needs_index: bool,
) -> CliExit {
    let fail = |e: CliError| crate::dispatch::new_failure(args, command, &e);
    let (from, yes, rest) = match take(args) {
        Ok(t) => t,
        Err(m) => return fail(usage(m)),
    };
    let usage_text = if needs_index {
        crate::vector::VECTOR_USAGE
    } else {
        crate::kv::KV_USAGE
    };
    let c = match crate::args::parse_client(&rest, usage_text) {
        Ok(Some(c)) => c,
        Ok(None) => return crate::dispatch::write_usage(usage_text),
        Err(m) => return fail(usage(m)),
    };
    let index = match (needs_index, c.operands.as_slice()) {
        (true, [i]) => Some(i.as_str()),
        (false, []) => None,
        (true, _) => return fail(usage("'vector batch' takes one index name")),
        (false, _) => return fail(usage("'kv batch' takes no operand")),
    };
    if needs_index && yes {
        return fail(usage("'vector batch' takes no --yes: it deletes nothing"));
    }
    let Some(from) = from else {
        return fail(usage(format!("'{command}' needs --from FILE or --from -")));
    };
    let mut lines = match Lines::open(&from) {
        Ok(l) => l,
        Err(e) => return fail(e),
    };
    let (step, mut s) = match crate::dispatch::client_session(&c, env)
        .and_then(|(e, s)| Ok((crate::session::Target::from_effective(&e)?.timeout, s)))
    {
        Ok(t) => t,
        Err(e) => return fail(e),
    };
    body(&mut s, index, &mut lines, yes, step).finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put(size: usize) -> Put {
        Put {
            line: 1,
            id: 1,
            vector: vec![0; size],
            payload: None,
        }
    }

    #[test]
    fn a_group_fills_to_each_cap_and_never_starts_empty() {
        assert!(
            fits(0, 0, &put(100), 2, 10),
            "an item over the bytes still makes a group of one"
        );
        assert!(fits(1, 4, &put(6), 2, 10), "exactly at the byte cap");
        assert!(!fits(1, 4, &put(7), 2, 10), "one byte past it");
        assert!(!fits(2, 0, &put(1), 2, 10), "at the item cap");
        assert!(fits(1, 0, &put(1), 2, 10));
    }

    #[test]
    fn base64_round_trips_and_refuses_what_is_not() {
        for b in [&b""[..], b"f", b"fo", b"foo", b"foob", &[0, 0xff, 0x10]] {
            let enc = crate::output::bytes(b)["data"].as_str().unwrap().to_owned();
            assert_eq!(unbase64(&enc).unwrap(), b, "{enc}");
        }
        for bad in ["A", "AB=C", "A===", "AB!=", "AA==AA=="] {
            assert!(unbase64(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn an_error_is_a_refusal_only_by_its_word_or_code() {
        for refused in [
            "ERR [DIM_MISMATCH] vector dim mismatch: index 'x' expects 8, got 4",
            "ERR [QUOTA] tenant vector quota exceeded for tenant 0x01",
            "ERR [NOT_FOUND] vindex 'x' not found; SKEG.VINDEX.LIST lists the indexes you can see",
            "BACKPRESSURE vsearch queue is full",
            "CROSSSLOT Keys in request don't hash to the same slot",
        ] {
            assert!(
                matches!(write_error(refused), Ack::Rejected(_)),
                "{refused}"
            );
        }
        // No code, a fault's code, or a code this build does not know: the
        // reason is not read, so none of these says nothing was written.
        for unknown in [
            "ERR vector dim mismatch: index 'x' expects 8, got 4",
            "ERR vector has 4 dims, index has 8",
            "ERR ERR the key lies in the reserved payload namespace (bytes 16..19 are a payload marker)",
            "ERR storage: I/O error",
            "ERR [STORAGE] shard unavailable",
            "ERR [INDEX_FAULT] storage error: vindex 'payloads' is registered but cannot be opened",
            "ERR [A_FUTURE_CODE] x",
            "ERRvector has 4 dims",
        ] {
            assert!(
                matches!(write_error(unknown), Ack::Uncertain(_)),
                "{unknown}"
            );
        }
        assert!(matches!(
            write_error("NOTDURABLE fsync pending"),
            Ack::NotDurable(_)
        ));
    }

    #[test]
    fn lines_not_sent_are_not_success() {
        let mut r = Report::default();
        r.record(1, Status::Applied, json!({}));
        r.record(2, Status::NotSent, json!({}));
        assert_eq!(r.finish().code, ErrorCode::Operational as u8);
    }
}

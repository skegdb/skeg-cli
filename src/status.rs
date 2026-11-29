//! `status`: whether a server answers, who it says it is, and whether this
//! login may read the operator's figures. A refusal of those figures is a
//! section unavailable for this login, never a server unavailable; nothing is
//! inferred about the data's health from an answer.

use std::time::Instant;

use skeg_resp3::Frame;

use crate::error::{CliError, ErrorCode};
use crate::profile::Effective;
use crate::session::{Login, Session, Target};

/// What `status` found, in the JSON v1 envelope's `data`.
///
/// # Errors
///
/// Nothing answering (operational), the deadline (timeout), the login
/// refused (denied), a reply that is not a server's.
pub fn status(e: &Effective, login: Option<&Login>) -> Result<serde_json::Value, CliError> {
    let mut session = Session::open(&Target::from_effective(e)?, login)?;
    sample(&mut session, login)
}

/// One sample over an open session: its HELLO answer, a timed PING, the
/// operator's figures.
fn sample(session: &mut Session, login: Option<&Login>) -> Result<serde_json::Value, CliError> {
    let hello = session.hello().clone();
    let started = Instant::now();
    match session.read(&[b"PING".as_slice()])? {
        Frame::Simple(p) if p == "PONG" => {}
        other => {
            return Err(CliError {
                code: ErrorCode::Operational,
                message: format!("PING answered {other:?}"),
                write_outcome: None,
            });
        }
    }
    let latency_ms = started.elapsed().as_secs_f64() * 1000.0;
    let stats = match session.read(&[b"SKEG.STATS".as_slice()])? {
        Frame::Error(m) if refused(&m) => {
            serde_json::json!({"status": "unavailable", "reason": "permission_denied"})
        }
        Frame::Error(m) => {
            serde_json::json!({"status": "unavailable", "reason": "error", "message": m})
        }
        f if figures(&f) => serde_json::json!({"status": "available"}),
        f => {
            serde_json::json!({"status": "unavailable", "reason": "invalid_response", "message": format!("SKEG.STATS answered {}", answer_kind(&f))})
        }
    };
    let field = |k: &str| crate::resp::field(&hello, k).map(crate::resp::text);
    let auth_required = crate::resp::field(&hello, "skeg")
        .and_then(|s| crate::resp::field(s, "auth"))
        .and_then(|a| crate::resp::field(a, "required"))
        .and_then(|r| {
            if let Frame::Boolean(b) = r {
                Some(*b)
            } else {
                None
            }
        });
    Ok(serde_json::json!({
        "reachable": true,
        "latency_ms": latency_ms,
        "server": {"name": field("server"), "version": field("version"), "proto": field("proto"), "mode": field("mode"), "role": field("role")},
        "auth": {"required": auth_required, "authenticated": login.is_some(), "user": login.map(|l| l.user.clone())},
        "stats": stats,
    }))
}

/// Whether `f` is the operator's figures: a text whose first line names
/// them (`cache_bytes=… evictions=… n_keys=… budget=…`).
pub(crate) fn figures(f: &Frame) -> bool {
    let text = match f {
        Frame::Bulk(b) => std::str::from_utf8(b).ok(),
        Frame::Simple(s) => Some(s.as_str()),
        _ => None,
    };
    text.and_then(|t| t.lines().next()).is_some_and(|first| {
        let keys: Vec<&str> = first
            .split_whitespace()
            .filter_map(|kv| kv.split_once('=').map(|(k, _)| k))
            .collect();
        ["cache_bytes", "evictions", "n_keys", "budget"]
            .iter()
            .all(|k| keys.contains(k))
    })
}

/// What kind of frame an unexpected answer was, without its content.
fn answer_kind(f: &Frame) -> &'static str {
    match f {
        Frame::Simple(_) => "a simple string",
        Frame::Bulk(_) => "a bulk string",
        Frame::Integer(_) => "an integer",
        Frame::Null => "a null",
        Frame::Array(_) => "an array",
        Frame::Map(_) => "a map",
        Frame::Push(_) => "a push",
        _ => "another frame",
    }
}

/// A refusal of the operator's figures: authority, by word or code.
pub(crate) fn refused(m: &str) -> bool {
    crate::reply_error::denied(m)
}

/// `status`'s data as lines, every value escaped.
#[must_use]
pub fn render(d: &serde_json::Value) -> String {
    use crate::output::cell;
    let s = |v: &serde_json::Value| cell(&v.as_str().map_or_else(|| v.to_string(), str::to_owned));
    let mut out = format!(
        "reachable: yes ({:.1} ms)\n",
        d["latency_ms"].as_f64().unwrap_or_default()
    );
    let srv = &d["server"];
    out += &format!(
        "server: {} {} (proto {}, {})\n",
        s(&srv["name"]),
        s(&srv["version"]),
        s(&srv["proto"]),
        s(&srv["mode"])
    );
    out += &match d["auth"]["user"].as_str() {
        Some(u) => format!("auth: signed in as {}\n", cell(u)),
        None => "auth: anonymous\n".to_owned(),
    };
    out += &match (d["stats"]["status"].as_str(), d["stats"]["reason"].as_str()) {
        (Some("available"), _) => "stats: available\n".to_owned(),
        (_, Some("permission_denied")) => {
            "stats: unavailable (permission denied for this login)\n".to_owned()
        }
        (_, Some("invalid_response")) => {
            "stats: unavailable (the server's answer is not the figures)\n".to_owned()
        }
        (_, r) => format!("stats: unavailable ({})\n", cell(r.unwrap_or("error"))),
    };
    out
}

/// How a watch ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchEnd {
    Count,
    Interrupted,
    ReaderGone,
}

/// `status --watch`: a sample every `interval`, each under its own deadline
/// (the target's timeout), the connection kept while it is healthy and made
/// again after a sample fails; none overlapping, and one late sample does not
/// start a burst to catch up. Each sample is written as it is taken, nothing
/// kept but counters; `write` says whether its reader is still there. Ends at
/// `count` samples, at `stop`, or when the reader has gone.
///
/// # Errors
///
/// A refused login (denied: final), or a usage error in the target.
pub fn watch(
    e: &Effective,
    login: Option<&Login>,
    interval: std::time::Duration,
    count: Option<u64>,
    json: bool,
    stop: &std::sync::atomic::AtomicBool,
    write: &mut dyn FnMut(&str) -> std::io::Result<bool>,
) -> Result<WatchEnd, CliError> {
    use std::sync::atomic::Ordering;
    let target = Target::from_effective(e)?;
    let addr = e.addr.value.clone();
    let mut session: Option<Session> = None;
    let (mut seq, mut up) = (0u64, 0u64);
    let io = |e: std::io::Error| CliError {
        code: ErrorCode::Operational,
        message: format!("cannot write the output: {e}"),
        write_outcome: None,
    };
    let end = loop {
        if stop.load(Ordering::SeqCst) {
            break WatchEnd::Interrupted;
        }
        if count.is_some_and(|c| seq >= c) {
            break WatchEnd::Count;
        }
        let started = Instant::now();
        let at = crate::output::rfc3339(std::time::SystemTime::now());
        let taken = match session.as_mut() {
            Some(s) => s
                .set_deadline(target.timeout)
                .and_then(|()| sample(s, login)),
            None => Session::open(&target, login).and_then(|mut s| {
                let d = sample(&mut s, login);
                session = Some(s);
                d
            }),
        };
        let data = match taken {
            Ok(d) => {
                up += 1;
                d
            }
            Err(err) if err.code == ErrorCode::Denied => return Err(err),
            Err(err) => {
                session = None;
                serde_json::json!({"reachable": false, "error": {"code": err.code.name(), "message": err.message}})
            }
        };
        let line = if json {
            format!(
                "{}\n",
                serde_json::json!({"type": "sample", "schema_version": 1, "command": "status", "seq": seq, "time": at, "target": addr, "data": data})
            )
        } else {
            sample_line(&at, &data)
        };
        if !write(&line).map_err(io)? {
            break WatchEnd::ReaderGone;
        }
        seq += 1;
        // The last sample ends the watch: no interval is waited after it.
        if count.is_some_and(|c| seq >= c) {
            break WatchEnd::Count;
        }
        let next = started + interval;
        while Instant::now() < next && !stop.load(Ordering::SeqCst) {
            std::thread::sleep((next - Instant::now()).min(std::time::Duration::from_millis(20)));
        }
    };
    if end != WatchEnd::ReaderGone {
        let ended = if end == WatchEnd::Count {
            "count"
        } else {
            "interrupted"
        };
        let summary = if json {
            format!(
                "{}\n",
                serde_json::json!({"type": "summary", "schema_version": 1, "command": "status", "samples": seq, "reachable": up, "unreachable": seq - up, "ended": ended})
            )
        } else {
            format!("{seq} samples, {up} reachable, ended: {ended}\n")
        };
        write(&summary).map_err(io)?;
    }
    Ok(end)
}

fn sample_line(at: &str, d: &serde_json::Value) -> String {
    use crate::output::cell;
    if d["reachable"] == true {
        let stats = match (d["stats"]["status"].as_str(), d["stats"]["reason"].as_str()) {
            (Some("available"), _) => "available".to_owned(),
            (_, r) => format!("unavailable ({})", cell(r.unwrap_or("error"))),
        };
        format!(
            "{at} reachable {:.1} ms, stats {stats}\n",
            d["latency_ms"].as_f64().unwrap_or_default()
        )
    } else {
        format!(
            "{at} unreachable: {}\n",
            cell(d["error"]["message"].as_str().unwrap_or(""))
        )
    }
}

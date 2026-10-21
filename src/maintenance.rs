//! `maintenance status` and `maintenance run`: HEALTH's state and CHECK's
//! problems as the server words them - only OK is health - and each job
//! confirmed by its own answer. A job whose answer is lost is unknown: it is
//! not sent again, and closing the connection is no promise it stopped.

use serde_json::{Value, json};
use skeg_resp3::Frame;

use crate::error::{CliError, ErrorCode, WriteOutcome};
use crate::session::{Ack, Session};

const STATES: [&str; 5] = ["OK", "DEGRADED", "CRITICAL", "PARTIAL", "UNASSESSED"];

fn invalid(what: &str, why: impl std::fmt::Display) -> CliError {
    CliError { code: ErrorCode::Operational, message: format!("{what}: the server's answer cannot be read: {why}"), write_outcome: None }
}

fn text<'a>(what: &str, f: &'a Frame) -> Result<&'a str, CliError> {
    match f {
        Frame::Bulk(b) => std::str::from_utf8(b).map_err(|_| invalid(what, "bytes that are not UTF-8")),
        Frame::Error(m) => Err(crate::index::refusal_or_error(what, m)),
        _ => Err(invalid(what, "not a text")),
    }
}

/// HEALTH `index`: its state (one of five), whether that is health (OK only),
/// and its other lines as `[key, rest]`.
///
/// # Errors
///
/// A refusal, an absent index, a state not one of the five, no state line.
pub fn health(s: &mut Session, index: &str) -> Result<Value, CliError> {
    let f = s.read(&[b"SKEG.HEALTH".as_slice(), index.as_bytes()])?;
    let t = text("SKEG.HEALTH", &f)?;
    let mut lines = t.lines();
    let state = lines.next().and_then(|l| l.strip_prefix("state ")).ok_or_else(|| invalid("SKEG.HEALTH", "no state line"))?;
    if !STATES.contains(&state) {
        return Err(invalid("SKEG.HEALTH", format!("state {:?} is not one this CLI knows", crate::output::cell(state))));
    }
    let details: Vec<Value> = lines.filter(|l| !l.is_empty()).map(|l| {
        let (k, v) = l.split_once(' ').unwrap_or((l, ""));
        json!([k, v])
    }).collect();
    Ok(json!({"index": index, "state": state, "healthy": state == "OK", "details": details}))
}

/// CHECK `index`: none, or a `{shard, problem}` per line.
///
/// # Errors
///
/// A refusal, an absent index, a line that is neither OK nor `shard N: ...`.
pub fn check(s: &mut Session, index: &str) -> Result<Vec<Value>, CliError> {
    let f = s.read(&[b"SKEG.CHECK".as_slice(), index.as_bytes()])?;
    let t = text("SKEG.CHECK", &f)?;
    if t == "OK\n" || t == "OK" {
        return Ok(Vec::new());
    }
    // Health is confirmed by the OK marker alone: an answer with no problem
    // line in it is not a clean one.
    if t.lines().all(str::is_empty) {
        return Err(invalid("SKEG.CHECK", "neither OK nor a problem"));
    }
    t.lines()
        .filter(|l| !l.is_empty())
        .map(|l| {
            let (shard, problem) = l
                .strip_prefix("shard ")
                .and_then(|r| r.split_once(": "))
                .and_then(|(n, p)| n.parse::<u64>().ok().map(|n| (n, p)))
                .ok_or_else(|| invalid("SKEG.CHECK", format!("{:?} is neither OK nor 'shard N: problem'", crate::output::cell(l))))?;
            Ok(json!({"shard": shard, "problem": problem}))
        })
        .collect()
}

/// The error answers sure to come before a job changes anything: a refusal
/// of authority, an absent index, serve mode, a job that cannot start, a
/// placement permit or a maintenance budget not granted.
const BEFORE_ANY_EFFECT: [&str; 9] = [
    "ERR admin privileges required",
    "NOAUTH",
    "ERR vindex '",
    "ERR storage error: server is in serve mode",
    "ERR storage error: not enough live vectors to train a router",
    "ERR tau must be",
    "ERR wrong number of arguments",
    "BACKPRESSURE another placement job is running",
    "BACKPRESSURE maintenance memory budget is busy",
];

/// A job's error answer: a refusal only when it is sure to come before any
/// effect; NOTDURABLE as it says; any other error does not show that nothing
/// changed - unknown, to be checked by hand.
fn job_error(e: &str) -> Ack {
    if e.starts_with("NOTDURABLE") {
        return Ack::NotDurable(e.to_owned());
    }
    if BEFORE_ANY_EFFECT.iter().any(|p| e.starts_with(p)) || e.contains("has no semantic router; reshard first") {
        return Ack::Rejected(e.to_owned());
    }
    Ack::Uncertain(format!("{e}; the job may have changed the store before it stopped: check with 'maintenance status' or 'index describe'"))
}

fn ack_count(f: &Frame) -> Ack {
    match f {
        Frame::Integer(n) if *n >= 0 => Ack::Confirmed,
        Frame::Error(e) => job_error(e),
        _ => Ack::Unrelated,
    }
}

fn ack_done(f: &Frame) -> Ack {
    match f {
        Frame::Simple(s) if s == "OK" => Ack::Confirmed,
        Frame::Error(e) => job_error(e),
        _ => Ack::Unrelated,
    }
}

/// A job, sent once, confirmed only by its own answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Job {
    Consolidate,
    Reshard,
    Overlap,
    Reclaim,
}

/// Run `job` (on `index`, but RECLAIM on the whole store).
///
/// # Errors
///
/// A refusal (busy among them: not retried), an answer lost or not the job's
/// (unknown: it may still run; not sent again, no cancel promised).
pub fn run(s: &mut Session, job: Job, index: Option<&str>, tau: Option<&str>) -> Result<Value, CliError> {
    let mut args: Vec<&[u8]> = vec![match job {
        Job::Consolidate => b"SKEG.VINDEX.CONSOLIDATE",
        Job::Reshard => b"SKEG.VINDEX.RESHARD",
        Job::Overlap => b"SKEG.VINDEX.OVERLAP",
        Job::Reclaim => b"SKEG.RECLAIM",
    }];
    args.extend(index.map(str::as_bytes));
    args.extend(tau.map(str::as_bytes));
    let ack: &dyn Fn(&Frame) -> Ack = if job == Job::Consolidate { &ack_done } else { &ack_count };
    let (frame, _) = s.mutate(&args, ack).map_err(|e| match e.write_outcome {
        Some(WriteOutcome::Rejected) if crate::status::refused(&e.message) => CliError { code: ErrorCode::Denied, ..e },
        Some(WriteOutcome::Unknown) => CliError { message: format!("{}; the job's outcome is unknown and it may still be running: it was not sent again", e.message), ..e },
        _ => e,
    })?;
    let n = if let Frame::Integer(n) = frame { u64::try_from(n).ok() } else { None };
    Ok(match job {
        Job::Consolidate => json!({"index": index, "consolidated": true}),
        Job::Reshard => json!({"index": index, "rows_moved": n}),
        Job::Overlap => json!({"index": index, "replicas_written": n}),
        Job::Reclaim => json!({"scope": "store", "bytes_freed": n}),
    })
}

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
    let target = Target::from_effective(e)?;
    let mut session = Session::open(&target, login)?;
    let hello = session.hello().clone();
    let started = Instant::now();
    match session.read(&[b"PING".as_slice()])? {
        Frame::Simple(p) if p == "PONG" => {}
        other => return Err(CliError { code: ErrorCode::Operational, message: format!("PING answered {other:?}"), write_outcome: None }),
    }
    let latency_ms = started.elapsed().as_secs_f64() * 1000.0;
    let stats = match session.read(&[b"SKEG.STATS".as_slice()])? {
        Frame::Error(m) if refused(&m) => serde_json::json!({"status": "unavailable", "reason": "permission_denied"}),
        Frame::Error(m) => serde_json::json!({"status": "unavailable", "reason": "error", "message": m}),
        _ => serde_json::json!({"status": "available"}),
    };
    let field = |k: &str| crate::resp::field(&hello, k).map(crate::resp::text);
    let auth_required = crate::resp::field(&hello, "skeg")
        .and_then(|s| crate::resp::field(s, "auth"))
        .and_then(|a| crate::resp::field(a, "required"))
        .and_then(|r| if let Frame::Boolean(b) = r { Some(*b) } else { None });
    Ok(serde_json::json!({
        "reachable": true,
        "latency_ms": latency_ms,
        "server": {"name": field("server"), "version": field("version"), "proto": field("proto"), "mode": field("mode"), "role": field("role")},
        "auth": {"required": auth_required, "authenticated": login.is_some(), "user": login.map(|l| l.user.clone())},
        "stats": stats,
    }))
}

/// A refusal of the operator's figures, as the server words it.
fn refused(m: &str) -> bool {
    m.starts_with("ERR admin privileges required") || m.starts_with("NOAUTH") || m.starts_with("NOPERM")
}

/// `status`'s data as lines, every value escaped.
#[must_use]
pub fn render(d: &serde_json::Value) -> String {
    use crate::output::cell;
    let s = |v: &serde_json::Value| cell(&v.as_str().map_or_else(|| v.to_string(), str::to_owned));
    let mut out = format!("reachable: yes ({:.1} ms)\n", d["latency_ms"].as_f64().unwrap_or_default());
    let srv = &d["server"];
    out += &format!("server: {} {} (proto {}, {})\n", s(&srv["name"]), s(&srv["version"]), s(&srv["proto"]), s(&srv["mode"]));
    out += &match d["auth"]["user"].as_str() {
        Some(u) => format!("auth: signed in as {}\n", cell(u)),
        None => "auth: anonymous\n".to_owned(),
    };
    out += &match (d["stats"]["status"].as_str(), d["stats"]["reason"].as_str()) {
        (Some("available"), _) => "stats: available\n".to_owned(),
        (_, Some("permission_denied")) => "stats: unavailable (permission denied for this login)\n".to_owned(),
        (_, r) => format!("stats: unavailable ({})\n", cell(r.unwrap_or("error"))),
    };
    out
}

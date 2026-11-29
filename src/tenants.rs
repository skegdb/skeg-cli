//! `tenant erase` and `tenant delete`, as the server's admin. ERASE removes a
//! tenant's data and revokes nothing; DELETE is the offboarding: logins
//! revoked, running commands drained, data erased, repeatable to finish. The
//! wire's figures are named for what they count. A delete that stops after its
//! revocation is applied in part, never "nothing applied".

use serde_json::{Value, json};
use skeg_resp3::Frame;

use crate::error::{CliError, ErrorCode};
use crate::session::{Ack, Session};

/// An error answer to ERASE or DELETE: a refusal before anything was applied,
/// by its word or code (`reply_error`), or a stop part way (run it again to
/// finish). An error without a code is a stop part way: it is repeatable.
fn judge_error(e: &str) -> Ack {
    if e.starts_with("NOTDURABLE") {
        return Ack::Partial(format!("{e}; run it again to finish"));
    }
    if crate::reply_error::refused_before_write(e) {
        return Ack::Rejected(e.to_owned());
    }
    Ack::Partial(format!(
        "{e}; part of it may be applied: run it again to finish (it is repeatable)"
    ))
}

fn counts(n: usize) -> impl Fn(&Frame) -> Ack {
    move |f| match f {
        Frame::Array(items)
            if items.len() == n
                && items
                    .iter()
                    .all(|i| matches!(i, Frame::Integer(v) if *v >= 0)) =>
        {
            Ack::Confirmed
        }
        Frame::Error(e) => judge_error(e),
        _ => Ack::Unrelated,
    }
}

fn figures(f: &Frame) -> Vec<u64> {
    match f {
        Frame::Array(items) => items
            .iter()
            .filter_map(|i| {
                if let Frame::Integer(v) = i {
                    u64::try_from(*v).ok()
                } else {
                    None
                }
            })
            .collect(),
        _ => Vec::new(),
    }
}

/// ERASE or DELETE of `tenant`, sent once.
///
/// # Errors
///
/// A refusal (rejected; denied for authority), a stop part way (partial, run
/// it again), an answer lost or unreadable (unknown, not resent).
pub fn run(s: &mut Session, delete: bool, tenant: &str) -> Result<Value, CliError> {
    let (name, n): (&[u8], usize) = if delete {
        (b"SKEG.TENANT.DELETE", 3)
    } else {
        (b"SKEG.TENANT.ERASE", 2)
    };
    let (frame, _) = s
        .mutate(&[name, tenant.as_bytes()], &counts(n))
        .map_err(|e| match e.write_outcome {
            Some(crate::error::WriteOutcome::Rejected) if crate::status::refused(&e.message) => {
                CliError {
                    code: ErrorCode::Denied,
                    ..e
                }
            }
            _ => e,
        })?;
    let f = figures(&frame);
    let mut data = json!({"tenant": tenant, "vindex_shard_drops": f[0], "keys_erased": f[1]});
    if delete {
        data["logins_removed"] = json!(f[2]);
    }
    Ok(data)
}

/// What each command does, said before it is confirmed.
#[must_use]
pub fn question(delete: bool, tenant: &str, target: &str, profile: &str) -> String {
    use crate::output::cell;
    if delete {
        format!(
            "delete tenant {} on {} (profile {})? Its logins are revoked, its running commands drained (up to 30 s), its data erased; it can be run again to finish.",
            cell(tenant),
            cell(target),
            cell(profile)
        )
    } else {
        format!(
            "erase the data of tenant {} on {} (profile {})? Its indexes and keys are removed; its logins stay and are not revoked, so a writer may add data again.",
            cell(tenant),
            cell(target),
            cell(profile)
        )
    }
}

/// The result as lines.
#[must_use]
pub fn render(delete: bool, d: &Value) -> String {
    let mut t = format!(
        "{} tenant {}\nindex instances dropped across shards: {}\nkeys erased: {}\n",
        if delete {
            "deleted"
        } else {
            "erased the data of"
        },
        crate::output::cell(d["tenant"].as_str().unwrap_or("")),
        d["vindex_shard_drops"],
        d["keys_erased"]
    );
    if delete {
        t += &format!("logins removed: {}\n", d["logins_removed"]);
    }
    t
}

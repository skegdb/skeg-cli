//! `quota show` and `quota set`: a tenant's two limits as the server holds
//! them. A limit is an exact u64 or unlimited, never a float and never 0 for
//! unlimited; what was asked for and what is seen are kept apart.

use serde_json::{Value, json};
use skeg_resp3::Frame;

use crate::error::{CliError, ErrorCode, WriteOutcome};
use crate::session::Session;

/// One limit: `*` on the wire is unlimited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Limit {
    Unlimited,
    At(u64),
}

impl Limit {
    /// A limit as the user writes it: a u64 or `unlimited`.
    ///
    /// # Errors
    ///
    /// Anything else.
    pub fn parse_arg(s: &str) -> Result<Self, String> {
        match s {
            "unlimited" => Ok(Limit::Unlimited),
            _ => s.parse::<u64>().map(Limit::At).map_err(|_| {
                format!("{s:?} is not a whole number up to 18446744073709551615, or unlimited")
            }),
        }
    }

    fn wire(self) -> String {
        match self {
            Limit::Unlimited => "*".to_owned(),
            Limit::At(n) => n.to_string(),
        }
    }

    /// The limit in the JSON schema: a decimal string, or "unlimited".
    #[must_use]
    pub fn json(self) -> Value {
        match self {
            Limit::Unlimited => json!("unlimited"),
            Limit::At(n) => json!(n.to_string()),
        }
    }
}

fn invalid(why: impl std::fmt::Display) -> CliError {
    CliError {
        code: ErrorCode::Operational,
        message: format!("SKEG.QUOTA.GET: the server's answer cannot be read: {why}"),
        write_outcome: None,
    }
}

/// QUOTA.GET's answer: exactly two bulks, each `*` or a u64.
fn limits(f: &Frame) -> Result<(Limit, Limit), CliError> {
    let Frame::Array(items) = f else {
        return Err(invalid("not an array"));
    };
    let [a, b] = items.as_slice() else {
        return Err(invalid(format!("{} values, not 2", items.len())));
    };
    let one = |f: &Frame| -> Result<Limit, CliError> {
        let Frame::Bulk(b) = f else {
            return Err(invalid("a limit that is not text"));
        };
        match std::str::from_utf8(b).map_err(|_| invalid("a limit that is not UTF-8"))? {
            "*" => Ok(Limit::Unlimited),
            s => s
                .parse::<u64>()
                .map(Limit::At)
                .map_err(|_| invalid(format!("{:?} is not a limit", crate::output::cell(s)))),
        }
    };
    Ok((one(a)?, one(b)?))
}

#[must_use]
pub fn limits_json(l: (Limit, Limit)) -> Value {
    json!({"max_vectors": l.0.json(), "max_disk_bytes": l.1.json()})
}

/// The limits the server holds for `tenant`.
///
/// # Errors
///
/// A refusal (denied), an unknown tenant, no backend, an unreadable answer.
pub fn show(s: &mut Session, tenant: &str) -> Result<(Limit, Limit), CliError> {
    match s.read(&[b"SKEG.QUOTA.GET".as_slice(), tenant.as_bytes()])? {
        Frame::Error(m) => Err(crate::index::refusal_or_error("SKEG.QUOTA.GET", &m)),
        f => limits(&f),
    }
}

/// What a set came to: whether the server said it is durable, and the limits
/// read back (or why they could not be).
pub struct Set {
    pub durable: bool,
    pub observed: Result<(Limit, Limit), CliError>,
}

/// Set `tenant`'s limits: sent once, applied on `+OK` (durable) or on
/// `NOTDURABLE` (applied, not durable); then read back.
///
/// # Errors
///
/// The set refused (rejected; denied for authority), its outcome unknown
/// (exit 6, not resent), the session failing.
pub fn set(
    s: &mut Session,
    tenant: &str,
    max_vectors: Limit,
    max_disk_bytes: Limit,
) -> Result<Set, CliError> {
    let (v, d) = (max_vectors.wire(), max_disk_bytes.wire());
    let durable = match s.mutate(
        &[
            b"SKEG.QUOTA.SET".as_slice(),
            tenant.as_bytes(),
            v.as_bytes(),
            d.as_bytes(),
        ],
        &crate::session::ack_ok,
    ) {
        Ok(_) => true,
        Err(e)
            if e.code == ErrorCode::Partial && e.write_outcome == Some(WriteOutcome::Confirmed) =>
        {
            false
        }
        Err(e) if e.write_outcome == Some(WriteOutcome::Rejected) => {
            return Err(CliError {
                code: if crate::status::refused(&e.message) {
                    ErrorCode::Denied
                } else {
                    ErrorCode::Operational
                },
                ..e
            });
        }
        Err(e) => return Err(e),
    };
    Ok(Set {
        durable,
        observed: show(s, tenant),
    })
}

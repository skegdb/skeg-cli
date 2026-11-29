//! `doctor`: read-only checks of the client's setup and of what a server
//! answers, each section ok, a problem, or unavailable with its reason. A
//! section that could not be checked is never ok. It reads none of the data
//! (no KV, no vectors), dumps no environment, prompts for nothing, repairs
//! nothing and sends its report nowhere; a password file is judged by its
//! metadata, and a password is read only to log in.

use std::path::Path;

use serde_json::{Value, json};
use skeg_resp3::Frame;

use crate::profile::{Effective, Flags, Profiles};
use crate::session::{Login, Secret, Session, Target};

fn ok(details: Value) -> Value {
    json!({"status": "ok", "details": details})
}

fn problem(reason: &str, message: impl Into<String>) -> Value {
    json!({"status": "problem", "reason": reason, "message": message.into()})
}

fn unavailable(reason: &str) -> Value {
    json!({"status": "unavailable", "reason": reason})
}

/// The report's sections, and whether every one of them is ok.
#[must_use]
pub fn doctor(
    profiles: Option<&Path>,
    flags: &Flags,
    env: &dyn Fn(&str) -> Option<std::ffi::OsString>,
    local: bool,
) -> (Value, bool) {
    let mut sections = serde_json::Map::new();
    let (client, effective) = client(profiles, flags, env);
    let credential = effective.as_ref().map(credential);
    let client = match &credential {
        Some(Credential::Refused(reason, message)) if client["status"] == "ok" => {
            problem(reason, *message)
        }
        _ => client,
    };
    sections.insert("client".into(), client);
    let mut session = None;
    let connection = match (&effective, credential) {
        (None, _) | (_, None) => unavailable("no_client_setup"),
        (Some(e), _) if e.addr.value.is_none() => unavailable("no_address"),
        // A user whose password cannot be used: the connection is not
        // checked at all, never with an anonymous login in its place.
        (Some(_), Some(Credential::Refused(..))) => unavailable("credentials_unusable"),
        (Some(e), Some(c)) => {
            let login = match c {
                Credential::Available(l) => Some(l),
                _ => None,
            };
            match Target::from_effective(e).and_then(|t| Session::open(&t, login.as_ref())) {
                Ok(s) => {
                    session = Some(s);
                    ok(json!({"signed_in": login.is_some()}))
                }
                Err(err) if err.code == crate::error::ErrorCode::Denied => {
                    problem("login_refused", err.message)
                }
                Err(err) => problem(err.code.name(), err.message),
            }
        }
    };
    sections.insert("connection".into(), connection);
    match session.as_mut() {
        None => {
            sections.insert("server".into(), unavailable("not_connected"));
            sections.insert("authorization".into(), unavailable("not_connected"));
        }
        Some(s) => {
            sections.insert("server".into(), server(s.hello()));
            sections.insert("authorization".into(), authorization(s));
        }
    }
    if local {
        sections.insert(
            "local".into(),
            match crate::server::resolve(Path::new("skeg")) {
                Ok(p) => ok(json!({"skeg_on_path": p.display().to_string()})),
                Err(_) => problem("skeg_not_on_path", "no `skeg` server binary on PATH"),
            },
        );
    }
    let all_ok = sections.values().all(|s| s["status"] == "ok");
    (json!({"sections": sections}), all_ok)
}

/// The profiles file, the resolved connection and the password file, by
/// metadata alone.
fn client(
    profiles: Option<&Path>,
    flags: &Flags,
    env: &dyn Fn(&str) -> Option<std::ffi::OsString>,
) -> (Value, Option<Effective>) {
    let file = match profiles {
        Some(p) => match crate::profile::load(p) {
            Ok(f) => f,
            Err(e) => return (problem("profiles_refused", e.message), None),
        },
        None => Profiles {
            schema_version: 1,
            ..Profiles::default()
        },
    };
    let e = match crate::profile::resolve(flags, env, &file) {
        Ok(e) => e,
        Err(err) => return (problem("resolution", err.message), None),
    };
    let details = json!({
        "profile": e.profile,
        "addr": {"value": e.addr.value, "source": e.addr.source},
        "user": {"set": e.user.value.is_some(), "source": e.user.source},
        "password_file": {"set": e.password_file.value.is_some(), "source": e.password_file.source},
    });
    let verdict = if e.addr.value.is_none() {
        problem(
            "no_address",
            "no address: give --addr, set SKEG_CLIENT__ADDR, or select a profile with one",
        )
    } else {
        match e.password_file.value.as_deref().map(password_file_state) {
            Some(Err((reason, message))) => problem(reason, message),
            _ if e.user.value.is_some() && e.password_file.value.is_none() => problem(
                "no_password_source",
                "a user with no password file: doctor does not prompt",
            ),
            _ => ok(details),
        }
    };
    (verdict, Some(e))
}

/// A password file's state from its metadata: never its content, never its path.
fn password_file_state(p: &Path) -> Result<(), (&'static str, &'static str)> {
    use std::os::unix::fs::PermissionsExt;
    let m = std::fs::symlink_metadata(p)
        .map_err(|_| ("password_file_missing", "the password file cannot be found"))?;
    if !m.is_file() {
        return Err((
            "password_file_not_regular",
            "the password file is not a regular file",
        ));
    }
    if m.permissions().mode() & 0o077 != 0 {
        return Err((
            "password_file_not_private",
            "the password file can be read by others than its owner",
        ));
    }
    Ok(())
}

/// The login a resolved connection asks for.
enum Credential {
    /// No user: an anonymous connection is what was asked.
    NotRequired,
    Available(Login),
    /// A user whose password cannot be used: why, never the password or its path.
    Refused(&'static str, &'static str),
}

/// The credential of `e`: its password read only from a password file that
/// passes, and any failure to read it a refusal, not an absent login.
fn credential(e: &Effective) -> Credential {
    let Some(user) = e.user.value.clone() else {
        return Credential::NotRequired;
    };
    let Some(p) = e.password_file.value.clone() else {
        return Credential::Refused(
            "no_password_source",
            "a user with no password file: doctor does not prompt",
        );
    };
    if let Err((reason, message)) = password_file_state(&p) {
        return Credential::Refused(reason, message);
    }
    use crate::auth::secret::{SecretError, SecretSource, read_secret};
    match read_secret(&SecretSource::File(p)) {
        Ok(pw) => Credential::Available(Login {
            user,
            password: Secret::new(pw),
        }),
        Err(SecretError::Empty) => Credential::Refused(
            "password_empty",
            "the password file holds an empty password",
        ),
        Err(SecretError::TooLarge) => Credential::Refused(
            "password_too_large",
            "the password file is larger than a password may be",
        ),
        Err(_) => Credential::Refused(
            "password_unreadable",
            "the password file cannot be read as a password",
        ),
    }
}

/// What the server says it is: a 0.8 server, its version named.
fn server(hello: &Frame) -> Value {
    let field = |k: &str| crate::resp::field(hello, k).map(crate::resp::text);
    match field("version") {
        None => problem("missing_version", "the server's HELLO names no version"),
        Some(v) if !crate::server::supported(&v) => problem(
            "unsupported_version",
            format!(
                "version {:?} is not one this CLI drives (0.8.x)",
                crate::output::cell(&v)
            ),
        ),
        Some(v) => ok(json!({"name": field("server"), "version": v, "proto": field("proto")})),
    }
}

/// Whether this login may read the operator's figures.
fn authorization(s: &mut Session) -> Value {
    match s.read(&[b"SKEG.STATS".as_slice()]) {
        Err(e) => problem(e.code.name(), e.message),
        Ok(Frame::Error(m)) if crate::status::refused(&m) => unavailable("permission_denied"),
        Ok(Frame::Error(m)) if crate::reply_error::unknown_command(&m) => {
            unavailable("unsupported")
        }
        Ok(Frame::Error(_)) => unavailable("error"),
        Ok(f) if crate::status::figures(&f) => ok(json!({"operator_figures": true})),
        Ok(_) => unavailable("invalid_response"),
    }
}

/// The report as lines, every value escaped.
#[must_use]
pub fn render(data: &Value) -> String {
    use crate::output::cell;
    let mut out = String::new();
    if let Some(sections) = data["sections"].as_object() {
        for (name, s) in sections {
            let status = s["status"].as_str().unwrap_or("?");
            out += &match s["reason"].as_str() {
                Some(r) => format!("{name}: {status} ({})", cell(r)),
                None => format!("{name}: {status}"),
            };
            if let Some(m) = s["message"].as_str() {
                out += &format!(" - {}", cell(m));
            }
            if let Some(d) = s.get("details") {
                out += &format!(" {}", cell(&d.to_string()));
            }
            out.push('\n');
        }
    }
    out
}

/// Write `report` to `path`: a new file, owner-only, never through a link,
/// never over a file that exists.
///
/// # Errors
///
/// The file exists, or cannot be written.
pub fn write_report(path: &Path, report: &str) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    f.write_all(report.as_bytes())?;
    f.sync_all()
}

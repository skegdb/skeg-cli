//! What the CLI writes. Stdout carries results only, stderr diagnoses. A
//! reader that went away ends the writing, not the process: no panic, and
//! the command's own outcome stands. New commands render through the JSON v1
//! envelope below; the legacy commands keep their own output.

use std::io::{self, Write};

/// Write `text` to stdout. A closed reader is not an error of the command:
/// the rest of its output is dropped and its outcome stands.
///
/// # Errors
///
/// Any other write error.
pub fn out(text: &str) -> io::Result<()> {
    ignore_closed_reader(
        io::stdout()
            .lock()
            .write_all(text.as_bytes())
            .and_then(|()| io::stdout().flush()),
    )
}

/// Write `text` to stdout: `Ok(false)` once its reader has gone, so a
/// command that keeps writing can stop.
///
/// # Errors
///
/// Any other write error.
pub fn out_live(text: &str) -> io::Result<bool> {
    match io::stdout()
        .lock()
        .write_all(text.as_bytes())
        .and_then(|()| io::stdout().flush())
    {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(false),
        Err(e) => Err(e),
    }
}

/// `t` as an RFC 3339 UTC timestamp, to the millisecond.
#[must_use]
pub fn rfc3339(t: std::time::SystemTime) -> String {
    let d = t.duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    let (secs, ms) = (d.as_secs(), d.subsec_millis());
    let (days, rest) = (secs / 86_400, secs % 86_400);
    // Days to a civil date (Howard Hinnant's algorithm), from 1970-01-01.
    let z = days.cast_signed() + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{ms:03}Z",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

/// Write `text` to stderr, best effort: a diagnosis that cannot be written
/// changes nothing.
pub fn err(text: &str) {
    let _ = io::stderr().lock().write_all(text.as_bytes());
}

fn ignore_closed_reader(r: io::Result<()>) -> io::Result<()> {
    match r {
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        other => other,
    }
}

/// The JSON v1 envelope of a new command's result. `target` is the
/// redacted address it ran against; fields not available are absent from
/// `data`, never zeros.
#[must_use]
pub fn envelope(
    command: &str,
    target: Option<&str>,
    outcome: &str,
    data: serde_json::Value,
    warnings: &[String],
) -> serde_json::Value {
    serde_json::json!({
        "schema_version": 1,
        "command": command,
        "target": target,
        "outcome": outcome,
        "data": data,
        "warnings": warnings,
    })
}

/// A new command's failure in the JSON v1 schema, for stderr: the stdout of
/// a failed command stays empty.
#[must_use]
pub fn error_envelope(command: &str, e: &crate::error::CliError) -> serde_json::Value {
    let write = e.write_outcome.map(|w| format!("{w:?}").to_lowercase());
    serde_json::json!({
        "schema_version": 1,
        "command": command,
        "target": null,
        "outcome": "error",
        "error": {"code": e.code.name(), "message": e.message, "details": null, "write_outcome": write},
    })
}

/// An id in the JSON v1 schema: a canonical decimal string, so a reader
/// whose numbers are doubles keeps the whole u64 range.
#[must_use]
pub fn id(n: u64) -> serde_json::Value {
    serde_json::Value::String(n.to_string())
}

/// Bytes in the JSON v1 schema: standard base64, with its encoding named.
#[must_use]
pub fn bytes(b: &[u8]) -> serde_json::Value {
    serde_json::json!({ "encoding": "base64", "data": base64(b) })
}

fn base64(b: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::with_capacity(b.len().div_ceil(3) * 4);
    for c in b.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for (i, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            s.push(if i <= c.len() {
                char::from(T[(n >> shift) as usize & 63])
            } else {
                '='
            });
        }
    }
    s
}

/// `s` as a table cell: every control character, ESC and newline among
/// them, written as a visible escape, so data cannot drive the terminal.
#[must_use]
pub fn cell(s: &str) -> String {
    s.chars()
        .flat_map(|c| {
            if c.is_control() {
                c.escape_default().collect::<Vec<_>>()
            } else {
                vec![c]
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_bytes_and_cells_lose_nothing_and_drive_no_terminal() {
        assert_eq!(id(u64::MAX), serde_json::json!("18446744073709551615"));
        assert_eq!(
            bytes(&[0x00, 0xff]),
            serde_json::json!({"encoding": "base64", "data": "AP8="})
        );
        for (raw, b64) in [
            (&b""[..], ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
        ] {
            assert_eq!(base64(raw), b64, "{raw:?}");
        }
        let hostile = "a\u{1b}]0;owned\u{7}b\nc\u{9b}d";
        let shown = cell(hostile);
        assert!(!shown.chars().any(char::is_control), "{shown:?}");
        assert_eq!(shown, "a\\u{1b}]0;owned\\u{7}b\\nc\\u{9b}d");
    }

    #[test]
    fn timestamps_are_rfc3339_utc() {
        let at = |s: u64| rfc3339(std::time::UNIX_EPOCH + std::time::Duration::from_millis(s));
        assert_eq!(at(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(at(951_782_400_123), "2000-02-29T00:00:00.123Z");
        assert_eq!(at(1_792_540_800_000), "2026-10-21T00:00:00.000Z");
    }

    #[test]
    fn the_envelope_holds_only_its_fields() {
        let e = envelope(
            "status",
            Some("127.0.0.1:6379"),
            "ok",
            serde_json::json!({"id": id(7)}),
            &[],
        );
        let keys: Vec<&str> = e.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            [
                "command",
                "data",
                "outcome",
                "schema_version",
                "target",
                "warnings"
            ]
        );
        assert_eq!(e["data"]["id"], serde_json::json!("7"));
    }
}

//! A server error line, `WORD [CODE] reason`, read by its first word and its
//! bracketed code. The reason is for people: nothing here reads it.
//!
//! A line without a code, or with one this build does not know, is never
//! taken for a refusal made before a write: it may have been applied.

/// The first word and the code of `line`.
#[must_use]
pub fn parse(line: &str) -> (&str, Option<&str>) {
    let (word, rest) = line.split_once(' ').unwrap_or((line, ""));
    let code = rest
        .strip_prefix('[')
        .and_then(|r| r.split_once("] "))
        .map(|(c, _)| c)
        .filter(|c| {
            let mut chars = c.chars();
            c.len() <= 32
                && chars.next().is_some_and(|f| f.is_ascii_uppercase())
                && chars.all(|ch| ch.is_ascii_uppercase() || ch.is_ascii_digit() || ch == '_')
        });
    (word, code)
}

/// A refusal of authority: no login, wrong credentials, no permission, or an
/// operator command for a caller that is not the operator.
#[must_use]
pub fn denied(line: &str) -> bool {
    matches!(
        parse(line),
        ("NOAUTH" | "WRONGPASS" | "NOPERM", _) | ("ERR", Some("DENIED"))
    )
}

/// Words whose refusal comes before anything is applied: admission, routing,
/// type, authority.
const REFUSING_WORDS: [&str; 7] = [
    "BACKPRESSURE",
    "RATELIMITED",
    "CROSSSLOT",
    "WRONGTYPE",
    "NOAUTH",
    "WRONGPASS",
    "NOPERM",
];

/// Codes the server decides before a write.
const REFUSING_CODES: [&str; 12] = [
    "NOT_FOUND",
    "EXISTS",
    "DIM_MISMATCH",
    "TOO_LARGE",
    "QUOTA",
    "SYNTAX",
    "INTEGER_OVERFLOW",
    "NOT_INTEGER",
    "MEMORY",
    "BUSY",
    "DENIED",
    "UNKNOWN_COMMAND",
];

/// The write did not happen: refused before it, by its word or its code.
#[must_use]
pub fn refused_before_write(line: &str) -> bool {
    match parse(line) {
        (w, _) if REFUSING_WORDS.contains(&w) => true,
        ("ERR", Some(code)) => REFUSING_CODES.contains(&code),
        _ => false,
    }
}

/// The command does not exist on this server.
#[must_use]
pub fn unknown_command(line: &str) -> bool {
    parse(line) == ("ERR", Some("UNKNOWN_COMMAND"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn word_and_code() {
        assert_eq!(
            parse("ERR [NOT_FOUND] vindex 'x' not found"),
            ("ERR", Some("NOT_FOUND"))
        );
        assert_eq!(
            parse("BACKPRESSURE [BUSY] queue"),
            ("BACKPRESSURE", Some("BUSY"))
        );
        assert_eq!(parse("ERR wrong number of arguments"), ("ERR", None));
        assert_eq!(parse("ERR [lower] x"), ("ERR", None));
        assert_eq!(parse("ERR [NOT_FOUND]x"), ("ERR", None));
        assert_eq!(parse("ERR x [NOT_FOUND] y"), ("ERR", None));
        assert_eq!(parse("NOAUTH"), ("NOAUTH", None));
    }

    #[test]
    fn only_words_and_codes_make_a_refusal() {
        for refused in [
            "BACKPRESSURE out of budget",
            "ERR [NOT_FOUND] vindex 'idx' not found",
            "ERR [QUOTA] tenant disk quota exceeded",
            "ERR [TOO_LARGE] payload bytes",
            "ERR [INTEGER_OVERFLOW] increment or decrement would overflow",
            "ERR [DENIED] admin privileges required",
            "NOAUTH authentication required",
        ] {
            assert!(refused_before_write(refused), "{refused}");
        }
        for unknown in [
            "ERR vindex 'idx' not found; SKEG.VINDEX.LIST lists the indexes you can see",
            "ERR increment or decrement would overflow",
            "ERR [STORAGE] storage error: write failed",
            "ERR [INDEX_FAULT] storage error",
            "ERR [A_FUTURE_CODE] x",
            "NOTDURABLE applied, fsync failed",
        ] {
            assert!(!refused_before_write(unknown), "{unknown}");
        }
        assert!(
            denied("ERR [DENIED] admin privileges required")
                && denied("WRONGPASS x")
                && !denied("ERR admin privileges required")
        );
        assert!(
            unknown_command("ERR [UNKNOWN_COMMAND] unknown command 'X'")
                && !unknown_command("ERR unknown command 'X'")
        );
    }
}

//! The errors and exit codes of the new commands. The legacy commands
//! (build, inspect, stats, auth, backup) keep theirs: 0 or 1.

use std::io;

/// Why a command did not complete, as its exit code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    Operational = 1,
    Usage = 2,
    Partial = 3,
    Timeout = 4,
    Denied = 5,
    WriteUnknown = 6,
    Interrupted = 130,
}

impl ErrorCode {
    /// The code's name in a JSON error.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            ErrorCode::Operational => "operational",
            ErrorCode::Usage => "usage",
            ErrorCode::Partial => "partial",
            ErrorCode::Timeout => "timeout",
            ErrorCode::Denied => "denied",
            ErrorCode::WriteUnknown => "write_unknown",
            ErrorCode::Interrupted => "interrupted",
        }
    }
}

/// What became of a write the command sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteOutcome {
    NotSent,
    Confirmed,
    Rejected,
    /// Sent, and no answer came: it may or may not have applied.
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliError {
    pub code: ErrorCode,
    pub message: String,
    pub write_outcome: Option<WriteOutcome>,
}

impl CliError {
    /// An IO error as a command error: a refusal of authority is its own
    /// code, never folded into a generic failure.
    #[must_use]
    pub fn from_io(e: &io::Error, write_outcome: Option<WriteOutcome>) -> Self {
        let code = match e.kind() {
            io::ErrorKind::PermissionDenied => ErrorCode::Denied,
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => ErrorCode::Timeout,
            io::ErrorKind::Interrupted => ErrorCode::Interrupted,
            _ => ErrorCode::Operational,
        };
        let code = if write_outcome == Some(WriteOutcome::Unknown) {
            ErrorCode::WriteUnknown
        } else {
            code
        };
        Self {
            code,
            message: e.to_string(),
            write_outcome,
        }
    }
}

/// The exit code of a command that met every one of `causes`: an unknown
/// write first, then an interruption, a timeout, a partial result, a refusal
/// of authority, an operational failure, a usage error. 0 when none.
#[must_use]
pub fn exit_code(causes: &[ErrorCode]) -> u8 {
    use ErrorCode::*;
    [
        WriteUnknown,
        Interrupted,
        Timeout,
        Partial,
        Denied,
        Operational,
        Usage,
    ]
    .into_iter()
    .find(|c| causes.contains(c))
    .map_or(0, |c| c as u8)
}

/// What a dispatch ends with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CliExit {
    pub code: u8,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_worst_cause_names_the_exit() {
        use ErrorCode::*;
        assert_eq!(exit_code(&[]), 0);
        assert_eq!(exit_code(&[Partial, Timeout]), 4);
        assert_eq!(exit_code(&[Timeout, Interrupted]), 130);
        assert_eq!(exit_code(&[Interrupted, WriteUnknown, Partial]), 6);
        assert_eq!(exit_code(&[Operational, Denied]), 5);
    }

    #[test]
    fn a_refused_login_is_not_a_generic_failure() {
        let denied = io::Error::new(io::ErrorKind::PermissionDenied, "WRONGPASS");
        assert_eq!(CliError::from_io(&denied, None).code, ErrorCode::Denied);
        let lost = io::Error::new(io::ErrorKind::TimedOut, "no reply");
        let e = CliError::from_io(&lost, Some(WriteOutcome::Unknown));
        assert_eq!(
            (e.code, e.write_outcome),
            (ErrorCode::WriteUnknown, Some(WriteOutcome::Unknown))
        );
    }
}

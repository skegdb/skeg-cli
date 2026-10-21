//! A client session: one connection, `HELLO 3` with an optional login, then
//! requests, all under one absolute deadline from the session's start. A
//! refused login is final, never retried nor downgraded to anonymous; a
//! mutation is sent once, and its outcome is what the server said, or
//! unknown when the answer was lost. See the UX02 contract.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use bytes::BytesMut;
use skeg_resp3::{Frame, ProtoVersion, encode_frame, parse_frame};

use crate::auth::secret::{SecretError, SecretSource, read_secret};
use crate::error::{CliError, ErrorCode, WriteOutcome};
use crate::profile::Effective;

/// The largest reply a session buffers.
pub const MAX_REPLY_BYTES: usize = 64 << 20;

fn fail(code: ErrorCode, message: impl Into<String>, write_outcome: Option<WriteOutcome>) -> CliError {
    CliError { code, message: message.into(), write_outcome }
}

/// Where a session connects, and its two bounds: the connect, and the whole
/// session, which the connect counts against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Target {
    pub addr: SocketAddr,
    pub connect_timeout: Duration,
    pub timeout: Duration,
}

impl Target {
    /// The target a resolved connection names.
    ///
    /// # Errors
    ///
    /// No address (usage).
    pub fn from_effective(e: &Effective) -> Result<Self, CliError> {
        let addr = e.addr.value.as_deref().ok_or_else(|| fail(ErrorCode::Usage, "no address: give --addr, set SKEG_CLIENT__ADDR, or select a profile with one", None))?;
        let ms = |v: Option<u64>| Duration::from_millis(v.unwrap_or(1));
        Ok(Self {
            addr: addr.parse().map_err(|_| fail(ErrorCode::Usage, format!("address {addr:?} is not IP:PORT"), None))?,
            connect_timeout: ms(e.connect_timeout_ms.value),
            timeout: ms(e.timeout_ms.value),
        })
    }
}

/// A password: its bytes never in `Debug`.
pub struct Secret(Vec<u8>);

impl Secret {
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

#[derive(Debug)]
pub struct Login {
    pub user: String,
    pub password: Secret,
}

/// The login a resolved connection asks for: none without a user; with one,
/// the password from its file, or typed at a terminal without echo. With no
/// file, `no_input` or a stdin that is not a terminal refuses before any
/// connection is made.
///
/// # Errors
///
/// No password source (usage), a password file refused (usage) or unreadable
/// (operational), a prompt ended without a password.
pub fn credentials(e: &Effective, no_input: bool, stdin_is_tty: bool) -> Result<Option<Login>, CliError> {
    let Some(user) = e.user.value.clone() else { return Ok(None) };
    let password = match &e.password_file.value {
        Some(path) => read_secret(&SecretSource::File(path.clone())).map_err(|err| {
            let code = if matches!(err, SecretError::Io(_)) { ErrorCode::Operational } else { ErrorCode::Usage };
            fail(code, err.to_string(), None)
        })?,
        None if no_input => return Err(fail(ErrorCode::Usage, format!("login {user:?} has no password file, and --no-input forbids a prompt"), None)),
        None if !stdin_is_tty => return Err(fail(ErrorCode::Usage, format!("login {user:?} has no password file, and stdin is not a terminal to type one"), None)),
        None => prompt(&user)?,
    };
    Ok(Some(Login { user, password: Secret::new(password) }))
}

/// Read a password from the terminal with echo and signal keys off, so an
/// interrupt is a cancelled prompt and the terminal is put back either way.
// ponytail: no PTY test here; the shell's PTY harness (UX08) is where one belongs.
#[allow(unsafe_code)]
fn prompt(user: &str) -> Result<Vec<u8>, CliError> {
    use std::os::fd::AsRawFd;
    let tty = std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty").map_err(|e| fail(ErrorCode::Operational, format!("cannot open the terminal: {e}"), None))?;
    let fd = tty.as_raw_fd();
    // SAFETY: termios is plain data; tcgetattr fills it for an open descriptor.
    let mut saved: libc::termios = unsafe { std::mem::zeroed() };
    if unsafe { libc::tcgetattr(fd, &raw mut saved) } != 0 {
        return Err(fail(ErrorCode::Operational, format!("cannot read the terminal's mode: {}", io::Error::last_os_error()), None));
    }
    struct Restore(i32, libc::termios);
    impl Drop for Restore {
        fn drop(&mut self) {
            // SAFETY: the descriptor is open for the guard's life; the mode is the one read.
            unsafe { libc::tcsetattr(self.0, libc::TCSANOW, &raw const self.1) };
        }
    }
    let _restore = Restore(fd, saved);
    let mut quiet = saved;
    quiet.c_lflag &= !(libc::ECHO | libc::ISIG);
    // SAFETY: as above, a mode derived from the one read.
    unsafe { libc::tcsetattr(fd, libc::TCSANOW, &raw const quiet) };
    let mut out = &tty;
    let _ = write!(out, "password for {user}: ");
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    let mut input = &tty;
    loop {
        match input.read(&mut byte) {
            Ok(0) => return Err(fail(ErrorCode::Usage, "no password typed (end of input)", None)),
            Ok(_) if byte[0] == 0x03 => return Err(fail(ErrorCode::Interrupted, "password prompt cancelled", None)),
            Ok(_) if byte[0] == b'\n' => break,
            Ok(_) if line.len() >= crate::auth::secret::MAX_SECRET_BYTES => return Err(fail(ErrorCode::Usage, "the password is too long", None)),
            Ok(_) => line.push(byte[0]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(fail(ErrorCode::Operational, format!("cannot read the terminal: {e}"), None)),
        }
    }
    let _ = writeln!(out);
    if line.is_empty() {
        return Err(fail(ErrorCode::Usage, "the password is empty", None));
    }
    Ok(line)
}

/// One connection under one deadline.
#[derive(Debug)]
pub struct Session {
    sock: TcpStream,
    buf: BytesMut,
    deadline: Instant,
}

fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "the operation's deadline passed")
}

impl Session {
    /// Connect to `target`, send `HELLO 3` with `login`, and read its answer,
    /// all within `target.timeout`.
    ///
    /// # Errors
    ///
    /// A refused login (denied, sent once), the deadline (timeout), a reply
    /// that is cut short or not a `HELLO` answer, or the connection failing.
    pub fn open(target: &Target, login: Option<&Login>) -> Result<Self, CliError> {
        let deadline = Instant::now()
            .checked_add(target.timeout)
            .ok_or_else(|| fail(ErrorCode::Usage, "the timeout is too long for this clock", None))?;
        let sock = TcpStream::connect_timeout(&target.addr, target.connect_timeout.min(target.timeout))
            .map_err(|e| CliError::from_io(&io::Error::new(e.kind(), format!("cannot connect to {}: {e}", target.addr)), None))?;
        let _ = sock.set_nodelay(true);
        let mut session = Self { sock, buf: BytesMut::new(), deadline };
        let mut args: Vec<&[u8]> = vec![b"HELLO", b"3"];
        if let Some(l) = login {
            args.extend([b"AUTH".as_slice(), l.user.as_bytes(), l.password.expose()]);
        }
        session.send(&args).map_err(|(e, _)| CliError::from_io(&e, None))?;
        match session.receive().map_err(|e| CliError::from_io(&e, None))? {
            Frame::Map(_) => Ok(session),
            Frame::Error(e) if refusal(&e) => Err(fail(ErrorCode::Denied, e, None)),
            Frame::Error(e) => Err(fail(ErrorCode::Operational, format!("HELLO: {e}"), None)),
            other => Err(fail(ErrorCode::Operational, format!("HELLO answered with a {} frame, not a map", kind(&other)), None)),
        }
    }

    fn left(&self) -> io::Result<Duration> {
        self.deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()).ok_or_else(timed_out)
    }

    /// Send `args` as one request: on an error, whether any byte of it went.
    fn send(&mut self, args: &[&[u8]]) -> Result<(), (io::Error, bool)> {
        let req = Frame::Array(args.iter().map(|a| Frame::Bulk(a.to_vec().into())).collect());
        let mut out = BytesMut::new();
        encode_frame(&req, ProtoVersion::Resp3, &mut out);
        let mut sent = 0;
        while sent < out.len() {
            let left = self.left().map_err(|e| (e, sent > 0))?;
            self.sock.set_write_timeout(Some(left)).map_err(|e| (e, sent > 0))?;
            match self.sock.write(&out[sent..]) {
                Ok(0) => return Err((io::Error::new(io::ErrorKind::WriteZero, "the server closed the connection"), sent > 0)),
                Ok(n) => sent += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err((e, sent > 0)),
            }
        }
        Ok(())
    }

    /// The next whole reply, read within what is left of the deadline.
    fn receive(&mut self) -> io::Result<Frame> {
        let mut tmp = [0u8; 64 * 1024];
        loop {
            match parse_frame(&self.buf) {
                Ok(Some((frame, used))) => {
                    let _ = self.buf.split_to(used);
                    return Ok(frame);
                }
                Ok(None) => {}
                Err(e) => return Err(io::Error::new(io::ErrorKind::InvalidData, format!("the reply does not parse: {e:?}"))),
            }
            if self.buf.len() > MAX_REPLY_BYTES {
                return Err(io::Error::new(io::ErrorKind::InvalidData, format!("a reply larger than {MAX_REPLY_BYTES} bytes")));
            }
            self.sock.set_read_timeout(Some(self.left()?))?;
            match self.sock.read(&mut tmp) {
                Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the server closed the connection mid-reply")),
                Ok(n) => self.buf.extend_from_slice(&tmp[..n]),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => return Err(timed_out()),
                Err(e) => return Err(e),
            }
        }
    }

    /// A request that changes nothing: its reply, an error reply included.
    ///
    /// # Errors
    ///
    /// The deadline, or the connection failing.
    pub fn read(&mut self, args: &[&[u8]]) -> Result<Frame, CliError> {
        self.send(args).map_err(|(e, _)| CliError::from_io(&e, None))?;
        self.receive().map_err(|e| CliError::from_io(&e, None))
    }

    /// A request that may change something, sent once and never again: its
    /// reply when the server applied it; refused, or not sent, or unknown
    /// when no answer came after any byte of it went.
    ///
    /// # Errors
    ///
    /// The outcome when it is not a confirmation, in `write_outcome`.
    pub fn mutate(&mut self, args: &[&[u8]]) -> Result<(Frame, WriteOutcome), CliError> {
        if let Err((e, sent)) = self.send(args) {
            return Err(CliError::from_io(&e, Some(if sent { WriteOutcome::Unknown } else { WriteOutcome::NotSent })));
        }
        match self.receive() {
            Err(e) => Err(CliError::from_io(&e, Some(WriteOutcome::Unknown))),
            Ok(Frame::Error(e)) => {
                let code = if refusal(&e) { ErrorCode::Denied } else { ErrorCode::Operational };
                Err(fail(code, e, Some(WriteOutcome::Rejected)))
            }
            Ok(f) => Ok((f, WriteOutcome::Confirmed)),
        }
    }
}

/// An error reply that refuses authority rather than reports a failure.
fn refusal(e: &str) -> bool {
    e.starts_with("WRONGPASS") || e.starts_with("NOAUTH") || e.starts_with("NOPERM") || e.starts_with("ERR admin privileges required")
}

fn kind(f: &Frame) -> &'static str {
    match f {
        Frame::Simple(_) => "simple string",
        Frame::Error(_) => "error",
        Frame::Integer(_) => "integer",
        Frame::Bulk(_) => "bulk string",
        Frame::Array(_) => "array",
        Frame::Map(_) => "map",
        _ => "other",
    }
}

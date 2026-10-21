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

/// How deep a reply's aggregates may nest: the codec's own limit.
const MAX_DEPTH: usize = 128;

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

/// Where a RESP3 frame ends in a buffer that grows, found in one pass over
/// its bytes however they arrive: the position, the open aggregates and a
/// bulk's end are kept between reads, and a bulk's payload is skipped, not
/// scanned. Bounded by a frame's wire size, checked before any byte past it
/// is waited for.
#[derive(Debug, Default)]
struct Scan {
    pos: usize,
    line_from: usize,
    bulk_end: Option<usize>,
    open: Vec<i64>,
    started: bool,
    /// Bytes examined, all frames together.
    work: u64,
}

fn bad(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

impl Scan {
    /// `Some(end)` once a whole frame is `buf[..end]`, `None` until more bytes
    /// come.
    fn next(&mut self, buf: &[u8], cap: usize) -> io::Result<Option<usize>> {
        let past = |n: usize| bad(format!("a reply larger than {cap} bytes (at least {n})"));
        if !self.started {
            self.open.push(1);
            self.started = true;
        }
        loop {
            if let Some(end) = self.bulk_end {
                if end > cap {
                    return Err(past(end));
                }
                if buf.len() < end {
                    return Ok(None);
                }
                if &buf[end - 2..end] != b"\r\n" {
                    return Err(bad("a bulk string not ended by CRLF"));
                }
                self.bulk_end = None;
                self.pos = end;
                self.line_from = end;
                if self.element_done() {
                    return Ok(Some(end));
                }
                continue;
            }
            let from = self.line_from.max(self.pos);
            let Some(cr) = buf[from..].windows(2).position(|w| w == b"\r\n").map(|i| from + i) else {
                self.work += (buf.len() - from) as u64;
                self.line_from = buf.len().saturating_sub(1).max(self.pos);
                if buf.len() > cap {
                    return Err(past(buf.len()));
                }
                return Ok(None);
            };
            self.work += (cr + 2 - from) as u64;
            let next = cr + 2;
            if next > cap {
                return Err(past(next));
            }
            let body = std::str::from_utf8(&buf[self.pos + 1..cr]).map_err(|_| bad("a header that is not text"))?;
            let len = || body.parse::<i64>().map_err(|_| bad(format!("a length {body:?}")));
            let ty = buf[self.pos];
            self.pos = next;
            self.line_from = next;
            match ty {
                b'+' | b'-' | b':' | b'_' | b'#' | b',' | b'(' => {}
                b'$' | b'!' | b'=' => {
                    let n = len()?;
                    if n >= 0 {
                        let n = usize::try_from(n).map_err(|_| past(usize::MAX))?;
                        self.bulk_end = Some(next.checked_add(n).and_then(|e| e.checked_add(2)).ok_or_else(|| past(usize::MAX))?);
                        continue;
                    }
                }
                b'*' | b'~' | b'>' | b'%' => {
                    let n = len()?;
                    let n = if ty == b'%' { n.checked_mul(2).ok_or_else(|| bad("a map too large"))? } else { n };
                    if n > 0 {
                        if self.open.len() > MAX_DEPTH {
                            return Err(bad("a reply nested too deep"));
                        }
                        self.open.push(n);
                        continue;
                    }
                }
                other => return Err(bad(format!("a reply of unknown type {:?}", char::from(other)))),
            }
            if self.element_done() {
                return Ok(Some(next));
            }
        }
    }

    /// One element ended: true once no aggregate is left open.
    fn element_done(&mut self) -> bool {
        while let Some(top) = self.open.last_mut() {
            *top -= 1;
            if *top > 0 {
                return false;
            }
            self.open.pop();
        }
        true
    }
}

/// What a command's answer says of the write it was given for: a validator
/// per command, so only the answer that command gives confirms it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ack {
    Confirmed,
    /// Applied, and the server says it is not durable yet.
    NotDurable(String),
    /// Some parts applied, some refused.
    Partial(String),
    /// Refused: nothing applied.
    Rejected(String),
    /// Not an answer this command gives: the stream cannot be trusted.
    Unrelated,
}

/// A command answered `+OK` on success: SET and its kin.
#[must_use]
pub fn ack_ok(f: &Frame) -> Ack {
    match f {
        Frame::Simple(s) if s == "OK" => Ack::Confirmed,
        Frame::Error(e) => error_ack(e),
        _ => Ack::Unrelated,
    }
}

fn error_ack(e: &str) -> Ack {
    if e.starts_with("NOTDURABLE") { Ack::NotDurable(e.to_owned()) } else { Ack::Rejected(e.to_owned()) }
}

/// A batch of `n` writes answered by an array of `n` per-item answers, each
/// judged by `item`.
pub fn ack_batch(n: usize, item: fn(&Frame) -> Ack) -> impl Fn(&Frame) -> Ack {
    move |f| match f {
        Frame::Array(items) if items.len() == n => {
            let acks: Vec<Ack> = items.iter().map(item).collect();
            if acks.contains(&Ack::Unrelated) {
                return Ack::Unrelated;
            }
            let failed: Vec<String> = acks
                .iter()
                .enumerate()
                .filter(|(_, a)| **a != Ack::Confirmed)
                .map(|(i, a)| format!("[{i}] {a:?}"))
                .collect();
            match failed.len() {
                0 => Ack::Confirmed,
                k if k == n => Ack::Rejected(failed.join("; ")),
                k => Ack::Partial(format!("{} of {n} not applied: {}", k, failed.join("; "))),
            }
        }
        Frame::Error(e) => error_ack(e),
        _ => Ack::Unrelated,
    }
}

/// One connection under one deadline. Once its stream cannot be trusted -
/// a request cut short, an answer lost or out of shape - it sends nothing
/// more.
#[derive(Debug)]
pub struct Session {
    sock: TcpStream,
    buf: BytesMut,
    deadline: Instant,
    max_reply: usize,
    scan: Scan,
    broken: Option<String>,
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
        Self::open_bounded(target, login, MAX_REPLY_BYTES)
    }

    /// [`Session::open`] with replies bounded at `max_reply` wire bytes.
    ///
    /// # Errors
    ///
    /// As [`Session::open`].
    pub fn open_bounded(target: &Target, login: Option<&Login>, max_reply: usize) -> Result<Self, CliError> {
        let deadline = Instant::now()
            .checked_add(target.timeout)
            .ok_or_else(|| fail(ErrorCode::Usage, "the timeout is too long for this clock", None))?;
        let sock = TcpStream::connect_timeout(&target.addr, target.connect_timeout.min(target.timeout))
            .map_err(|e| CliError::from_io(&io::Error::new(e.kind(), format!("cannot connect to {}: {e}", target.addr)), None))?;
        let _ = sock.set_nodelay(true);
        let mut session = Self { sock, buf: BytesMut::new(), deadline, max_reply, scan: Scan::default(), broken: None };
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

    /// The next whole reply, read within what is left of the deadline and
    /// at most `max_reply` bytes on the wire: the scan finds its end, and only
    /// a frame within the bound is built.
    fn receive(&mut self) -> io::Result<Frame> {
        let mut tmp = vec![0u8; 64 * 1024];
        loop {
            if let Some(end) = self.scan.next(&self.buf, self.max_reply)? {
                let work = self.scan.work;
                self.scan = Scan { work, ..Scan::default() };
                let frame = match parse_frame(&self.buf[..end]) {
                    Ok(Some((frame, used))) if used == end => frame,
                    Ok(_) => return Err(bad("the reply's end was misread")),
                    Err(e) => return Err(bad(format!("the reply does not parse: {e:?}"))),
                };
                let _ = self.buf.split_to(end);
                self.left()?;
                return Ok(frame);
            }
            let room = (self.max_reply + 1).saturating_sub(self.buf.len()).clamp(1, tmp.len());
            self.sock.set_read_timeout(Some(self.left()?))?;
            match self.sock.read(&mut tmp[..room]) {
                Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the server closed the connection mid-reply")),
                Ok(n) => self.buf.extend_from_slice(&tmp[..n]),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => return Err(timed_out()),
                Err(e) => return Err(e),
            }
        }
    }

    /// Bytes the reply scan examined so far: what a test reads to see that
    /// replies arriving in pieces cost their size, not its square.
    #[must_use]
    pub fn scan_work(&self) -> u64 {
        self.scan.work
    }

    /// Whether the session may still send: false once its stream cannot be
    /// trusted.
    #[must_use]
    pub fn usable(&self) -> bool {
        self.broken.is_none()
    }

    fn check_usable(&self) -> Result<(), CliError> {
        match &self.broken {
            Some(why) => Err(fail(ErrorCode::Operational, format!("the session is no longer usable: {why}"), Some(WriteOutcome::NotSent))),
            None => Ok(()),
        }
    }

    fn poison(&mut self, why: &str) {
        self.broken.get_or_insert_with(|| why.to_owned());
    }

    /// A request that changes nothing: its reply, an error reply included.
    ///
    /// # Errors
    ///
    /// The session no longer usable, the deadline, or the connection failing;
    /// any of the last two leaves it unusable.
    pub fn read(&mut self, args: &[&[u8]]) -> Result<Frame, CliError> {
        self.check_usable()?;
        if let Err((e, _)) = self.send(args) {
            self.poison(&e.to_string());
            return Err(CliError::from_io(&e, None));
        }
        self.receive().map_err(|e| {
            self.poison(&e.to_string());
            CliError::from_io(&e, None)
        })
    }

    /// A request that may change something, sent once and never again,
    /// confirmed only by the answer `ack` accepts for its command. Refused,
    /// applied but not durable, partly applied, or - when the request went
    /// in part or whole and no answer of its command came - unknown; then
    /// the session sends nothing more.
    ///
    /// # Errors
    ///
    /// The outcome when it is not a confirmation, in `write_outcome`.
    pub fn mutate(&mut self, args: &[&[u8]], ack: &dyn Fn(&Frame) -> Ack) -> Result<(Frame, WriteOutcome), CliError> {
        self.check_usable()?;
        if let Err((e, sent)) = self.send(args) {
            if sent {
                self.poison("a write was cut short");
            }
            return Err(CliError::from_io(&e, Some(if sent { WriteOutcome::Unknown } else { WriteOutcome::NotSent })));
        }
        let frame = match self.receive() {
            Ok(f) => f,
            Err(e) => {
                self.poison(&e.to_string());
                return Err(CliError::from_io(&e, Some(WriteOutcome::Unknown)));
            }
        };
        match ack(&frame) {
            Ack::Confirmed => Ok((frame, WriteOutcome::Confirmed)),
            Ack::NotDurable(m) => Err(fail(ErrorCode::Partial, format!("applied, not durable yet: {m}"), Some(WriteOutcome::Confirmed))),
            Ack::Partial(m) => Err(fail(ErrorCode::Partial, m, None)),
            Ack::Rejected(m) => {
                let code = if refusal(&m) { ErrorCode::Denied } else { ErrorCode::Operational };
                Err(fail(code, m, Some(WriteOutcome::Rejected)))
            }
            Ack::Unrelated => {
                self.poison("an answer its command does not give");
                Err(fail(ErrorCode::WriteUnknown, format!("the write was answered with a {} frame, not its command's answer", kind(&frame)), Some(WriteOutcome::Unknown)))
            }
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

//! The client session against peers that misbehave on purpose: one absolute
//! deadline, a refused login neither retried nor downgraded, a mutation sent
//! once and its outcome told as it is. Each peer is a thread on a loopback
//! listener that counts the frames it was sent.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use skeg_cli::error::{ErrorCode, WriteOutcome};
use skeg_cli::session::{Login, Secret, Session, Target, credentials};

const HELLO_MAP: &[u8] = b"%2\r\n$6\r\nserver\r\n$4\r\nskeg\r\n$7\r\nversion\r\n$5\r\n0.8.0\r\n";
const SENTINEL: &[u8] = b"pw-SENTINEL-3c9e";

/// A peer: `script` gets the accepted stream and the count of whole frames
/// read so far (it reads with `next_frame`).
fn peer(script: impl FnOnce(&mut TcpStream, &Frames) + Send + 'static) -> (Target, Arc<AtomicUsize>, std::thread::JoinHandle<()>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let frames = Frames(Arc::new(AtomicUsize::new(0)));
    let count = Arc::clone(&frames.0);
    let t = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        script(&mut s, &frames);
    });
    (Target { addr, connect_timeout: Duration::from_secs(2), timeout: Duration::from_millis(600) }, count, t)
}

struct Frames(Arc<AtomicUsize>);

impl Frames {
    /// Read one whole RESP frame from `s`, counting it; false once `s` closes.
    fn next_frame(&self, s: &mut TcpStream, buf: &mut Vec<u8>) -> bool {
        loop {
            if let Ok(Some((_, used))) = skeg_resp3::parse_frame(buf) {
                buf.drain(..used);
                self.0.fetch_add(1, Ordering::SeqCst);
                return true;
            }
            let mut b = [0u8; 4096];
            match s.read(&mut b) {
                Ok(0) | Err(_) => return false,
                Ok(n) => buf.extend_from_slice(&b[..n]),
            }
        }
    }
}

fn login() -> Login {
    Login { user: "ops".into(), password: Secret::new(SENTINEL.to_vec()) }
}

#[test]
fn a_refused_login_is_denied_once_and_never_retried_anonymously() {
    let (target, count, t) = peer(|s, f| {
        let mut buf = Vec::new();
        f.next_frame(s, &mut buf);
        s.write_all(b"-WRONGPASS invalid username-password pair\r\n").unwrap();
        while f.next_frame(s, &mut buf) {}
    });
    let e = Session::open(&target, Some(&login())).err().expect("a refused login opened a session");
    assert_eq!(e.code, ErrorCode::Denied, "{}", e.message);
    t.join().unwrap();
    assert_eq!(count.load(Ordering::SeqCst), 1, "the session sent more after a refused login");
}

#[test]
fn a_truncated_or_misshapen_reply_is_an_error() {
    let (target, _, t) = peer(|s, f| {
        f.next_frame(s, &mut Vec::new());
        s.write_all(&HELLO_MAP[..20]).unwrap();
    });
    let e = Session::open(&target, None).err().expect("a truncated reply opened a session");
    assert_eq!(e.code, ErrorCode::Operational, "{}", e.message);
    t.join().unwrap();
    let (target, _, t) = peer(|s, f| {
        f.next_frame(s, &mut Vec::new());
        s.write_all(b"+OK\r\n").unwrap();
    });
    let e = Session::open(&target, None).err().expect("a HELLO answered +OK opened a session");
    assert_eq!(e.code, ErrorCode::Operational, "{}", e.message);
    t.join().unwrap();
}

/// A reply dribbled a byte at a time finishes after the deadline: the session
/// gives up at the deadline, not a timeout past each byte.
#[test]
fn the_deadline_is_one_for_the_whole_operation() {
    let (target, _, t) = peer(|s, f| {
        f.next_frame(s, &mut Vec::new());
        for b in HELLO_MAP {
            if s.write_all(&[*b]).is_err() {
                return;
            }
            std::thread::sleep(Duration::from_millis(40));
        }
    });
    let start = Instant::now();
    let e = Session::open(&target, None).err().expect("a reply past the deadline opened a session");
    assert_eq!(e.code, ErrorCode::Timeout, "{}", e.message);
    assert!(start.elapsed() < target.timeout + Duration::from_millis(300), "{:?}", start.elapsed());
    t.join().unwrap();
}

/// A mutation sent and never answered: its outcome is unknown, exit 6, and
/// it is not sent again.
#[test]
fn a_lost_ack_is_unknown_and_the_write_is_sent_once() {
    let (target, count, t) = peer(|s, f| {
        let mut buf = Vec::new();
        f.next_frame(s, &mut buf);
        s.write_all(HELLO_MAP).unwrap();
        f.next_frame(s, &mut buf);
        while f.next_frame(s, &mut buf) {}
    });
    let mut session = Session::open(&target, None).unwrap();
    let e = session.mutate(&[b"SET".as_slice(), b"k", b"v"]).err().expect("an unanswered write was confirmed");
    assert_eq!((e.code, e.write_outcome), (ErrorCode::WriteUnknown, Some(WriteOutcome::Unknown)), "{}", e.message);
    drop(session);
    t.join().unwrap();
    assert_eq!(count.load(Ordering::SeqCst), 2, "HELLO and one SET: the write was sent again");
}

/// What each answer to a write says about it: applied, refused, or - when
/// the deadline passed before anything was sent - not sent at all.
#[test]
fn a_write_s_outcome_is_the_one_the_server_gave() {
    let (target, count, t) = peer(|s, f| {
        let mut buf = Vec::new();
        f.next_frame(s, &mut buf);
        s.write_all(HELLO_MAP).unwrap();
        f.next_frame(s, &mut buf);
        s.write_all(b"+OK\r\n").unwrap();
        f.next_frame(s, &mut buf);
        s.write_all(b"-ERR wrong kind\r\n").unwrap();
        while f.next_frame(s, &mut buf) {}
    });
    let mut session = Session::open(&target, None).unwrap();
    assert_eq!(session.mutate(&[b"SET".as_slice(), b"k", b"v"]).unwrap().1, WriteOutcome::Confirmed);
    let e = session.mutate(&[b"SET".as_slice(), b"k", b"v"]).err().expect("a refused write was confirmed");
    assert_eq!(e.write_outcome, Some(WriteOutcome::Rejected), "{}", e.message);
    std::thread::sleep(target.timeout);
    let e = session.mutate(&[b"SET".as_slice(), b"k", b"v"]).err().expect("a write past the deadline was sent");
    assert_eq!((e.code, e.write_outcome), (ErrorCode::Timeout, Some(WriteOutcome::NotSent)), "{}", e.message);
    drop(session);
    t.join().unwrap();
    assert_eq!(count.load(Ordering::SeqCst), 3, "HELLO and two SETs");
}

#[test]
fn a_password_is_never_in_debug() {
    let l = login();
    for shown in [format!("{l:?}"), format!("{:?}", l.password)] {
        assert!(!shown.contains(std::str::from_utf8(SENTINEL).unwrap()), "{shown}");
    }
}

/// A login with no password source fails before any connection when input
/// is off or stdin is not a terminal.
#[test]
fn no_password_source_fails_before_connecting() {
    let file = skeg_cli::profile::Profiles { schema_version: 1, ..Default::default() };
    let flags = skeg_cli::profile::Flags { addr: Some("127.0.0.1:1".into()), user: Some("ops".into()), ..Default::default() };
    let e = skeg_cli::profile::resolve(&flags, &|_| None, &file).unwrap();
    for (no_input, tty) in [(true, true), (true, false), (false, false)] {
        let refused = credentials(&e, no_input, tty).err().expect("a login with no password source went ahead");
        assert_eq!(refused.code, ErrorCode::Usage, "no_input={no_input} tty={tty}: {}", refused.message);
    }
    let anonymous = skeg_cli::profile::Flags { addr: Some("127.0.0.1:1".into()), ..Default::default() };
    let e = skeg_cli::profile::resolve(&anonymous, &|_| None, &file).unwrap();
    assert!(credentials(&e, true, false).unwrap().is_none(), "no user, no login");
}

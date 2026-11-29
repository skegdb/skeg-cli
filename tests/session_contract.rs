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
use skeg_cli::session::{Ack, Login, Secret, Session, Target, ack_batch, ack_ok, credentials};

const HELLO_MAP: &[u8] = b"%2\r\n$6\r\nserver\r\n$4\r\nskeg\r\n$7\r\nversion\r\n$5\r\n0.8.0\r\n";
const SENTINEL: &[u8] = b"pw-SENTINEL-3c9e";

/// A peer: `script` gets the accepted stream and the count of whole frames
/// read so far (it reads with `next_frame`).
fn peer(
    script: impl FnOnce(&mut TcpStream, &Frames) + Send + 'static,
) -> (Target, Arc<AtomicUsize>, std::thread::JoinHandle<()>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let frames = Frames(Arc::new(AtomicUsize::new(0)));
    let count = Arc::clone(&frames.0);
    let t = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        script(&mut s, &frames);
    });
    (
        Target {
            addr,
            connect_timeout: Duration::from_secs(2),
            timeout: Duration::from_millis(600),
        },
        count,
        t,
    )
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
    Login {
        user: "ops".into(),
        password: Secret::new(SENTINEL.to_vec()),
    }
}

#[test]
fn a_refused_login_is_denied_once_and_never_retried_anonymously() {
    let (target, count, t) = peer(|s, f| {
        let mut buf = Vec::new();
        f.next_frame(s, &mut buf);
        s.write_all(b"-WRONGPASS invalid username-password pair\r\n")
            .unwrap();
        while f.next_frame(s, &mut buf) {}
    });
    let e = Session::open(&target, Some(&login())).expect_err("a refused login opened a session");
    assert_eq!(e.code, ErrorCode::Denied, "{}", e.message);
    t.join().unwrap();
    assert_eq!(
        count.load(Ordering::SeqCst),
        1,
        "the session sent more after a refused login"
    );
}

#[test]
fn a_truncated_or_misshapen_reply_is_an_error() {
    let (target, _, t) = peer(|s, f| {
        f.next_frame(s, &mut Vec::new());
        s.write_all(&HELLO_MAP[..20]).unwrap();
    });
    let e = Session::open(&target, None).expect_err("a truncated reply opened a session");
    assert_eq!(e.code, ErrorCode::Operational, "{}", e.message);
    t.join().unwrap();
    let (target, _, t) = peer(|s, f| {
        f.next_frame(s, &mut Vec::new());
        s.write_all(b"+OK\r\n").unwrap();
    });
    let e = Session::open(&target, None).expect_err("a HELLO answered +OK opened a session");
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
    let e = Session::open(&target, None).expect_err("a reply past the deadline opened a session");
    assert_eq!(e.code, ErrorCode::Timeout, "{}", e.message);
    assert!(
        start.elapsed() < target.timeout + Duration::from_millis(300),
        "{:?}",
        start.elapsed()
    );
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
    let e = session
        .mutate(&[b"SET".as_slice(), b"k", b"v"], &ack_ok)
        .expect_err("an unanswered write was confirmed");
    assert_eq!(
        (e.code, e.write_outcome),
        (ErrorCode::WriteUnknown, Some(WriteOutcome::Unknown)),
        "{}",
        e.message
    );
    drop(session);
    t.join().unwrap();
    assert_eq!(
        count.load(Ordering::SeqCst),
        2,
        "HELLO and one SET: the write was sent again"
    );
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
    assert_eq!(
        session
            .mutate(&[b"SET".as_slice(), b"k", b"v"], &ack_ok)
            .unwrap()
            .1,
        WriteOutcome::Confirmed
    );
    let e = session
        .mutate(&[b"SET".as_slice(), b"k", b"v"], &ack_ok)
        .expect_err("a refused write was confirmed");
    assert_eq!(
        e.write_outcome,
        Some(WriteOutcome::Rejected),
        "{}",
        e.message
    );
    std::thread::sleep(target.timeout);
    let e = session
        .mutate(&[b"SET".as_slice(), b"k", b"v"], &ack_ok)
        .expect_err("a write past the deadline was sent");
    assert_eq!(
        (e.code, e.write_outcome),
        (ErrorCode::Timeout, Some(WriteOutcome::NotSent)),
        "{}",
        e.message
    );
    drop(session);
    t.join().unwrap();
    assert_eq!(count.load(Ordering::SeqCst), 3, "HELLO and two SETs");
}

#[test]
fn a_password_is_never_in_debug() {
    let l = login();
    for shown in [format!("{l:?}"), format!("{:?}", l.password)] {
        assert!(
            !shown.contains(std::str::from_utf8(SENTINEL).unwrap()),
            "{shown}"
        );
    }
}

/// A login with no password source fails before any connection when input
/// is off or stdin is not a terminal.
#[test]
fn no_password_source_fails_before_connecting() {
    let file = skeg_cli::profile::Profiles {
        schema_version: 1,
        ..Default::default()
    };
    let flags = skeg_cli::profile::Flags {
        addr: Some("127.0.0.1:1".into()),
        user: Some("ops".into()),
        ..Default::default()
    };
    let e = skeg_cli::profile::resolve(&flags, &|_| None, &file).unwrap();
    for (no_input, tty) in [(true, true), (true, false), (false, false)] {
        let refused =
            credentials(&e, no_input, tty).expect_err("a login with no password source went ahead");
        assert_eq!(
            refused.code,
            ErrorCode::Usage,
            "no_input={no_input} tty={tty}: {}",
            refused.message
        );
    }
    let anonymous = skeg_cli::profile::Flags {
        addr: Some("127.0.0.1:1".into()),
        ..Default::default()
    };
    let e = skeg_cli::profile::resolve(&anonymous, &|_| None, &file).unwrap();
    assert!(
        credentials(&e, true, false).unwrap().is_none(),
        "no user, no login"
    );
}

/// Read frames until `want` have come or `limit` passes; the count seen.
fn frames_within(
    f: &Frames,
    s: &mut TcpStream,
    buf: &mut Vec<u8>,
    want: usize,
    limit: Duration,
) -> usize {
    // A client that has gone leaves a socket whose options may not be set.
    let _ = s.set_read_timeout(Some(limit));
    let deadline = Instant::now() + limit;
    while f.0.load(Ordering::SeqCst) < want && Instant::now() < deadline && f.next_frame(s, buf) {}
    f.0.load(Ordering::SeqCst)
}

/// The answer to a write lost to an EOF well before the deadline: unknown,
/// and the peer, still reading, sees the write once.
#[test]
fn a_write_whose_answer_ends_in_eof_is_unknown_and_sent_once() {
    let (target, count, t) = peer(|s, f| {
        let mut buf = Vec::new();
        f.next_frame(s, &mut buf);
        s.write_all(HELLO_MAP).unwrap();
        f.next_frame(s, &mut buf);
        s.shutdown(std::net::Shutdown::Write).unwrap();
        frames_within(f, s, &mut buf, 3, Duration::from_millis(500));
    });
    let target = Target {
        timeout: Duration::from_secs(5),
        ..target
    };
    let mut session = Session::open(&target, None).unwrap();
    let start = Instant::now();
    let e = session
        .mutate(&[b"SET".as_slice(), b"k", b"v"], &ack_ok)
        .expect_err("a write answered by EOF was confirmed");
    assert_eq!(
        (e.code, e.write_outcome),
        (ErrorCode::WriteUnknown, Some(WriteOutcome::Unknown)),
        "{}",
        e.message
    );
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "the EOF was not seen before the deadline"
    );
    t.join().unwrap();
    assert_eq!(
        count.load(Ordering::SeqCst),
        2,
        "HELLO and one SET: the write was sent again"
    );
}

/// A reply past the bound is refused, not returned: a bulk of exactly the
/// codec's largest payload, whose frame with its header and CRLF is past it.
#[test]
fn a_reply_past_the_bound_is_refused() {
    let payload = 64usize << 20;
    let (target, _, t) = peer(move |s, f| {
        let mut buf = Vec::new();
        f.next_frame(s, &mut buf);
        s.write_all(HELLO_MAP).unwrap();
        f.next_frame(s, &mut buf);
        let mut reply = format!("${payload}\r\n").into_bytes();
        reply.resize(reply.len() + payload, b'x');
        reply.extend_from_slice(b"\r\n");
        let _ = s.write_all(&reply);
        frames_within(f, s, &mut buf, 3, Duration::from_millis(500));
    });
    let target = Target {
        timeout: Duration::from_secs(20),
        ..target
    };
    let mut session = Session::open(&target, None).unwrap();
    let r = session.read(&[b"GET".as_slice(), b"k"]);
    assert!(
        r.is_err(),
        "a reply of {} bytes on the wire was returned",
        payload + 12
    );
    drop(session);
    t.join().unwrap();
}

/// A write is confirmed by the answer its command gives, nothing else: a
/// SET answered with a null, an integer or a push is unknown, and the
/// session is not used again.
#[test]
fn a_set_answered_with_anything_but_ok_is_not_confirmed() {
    for reply in [
        &b"_\r\n"[..],
        b":1\r\n",
        b">2\r\n$7\r\nmessage\r\n$1\r\nx\r\n",
    ] {
        let (target, count, t) = peer(move |s, f| {
            let mut buf = Vec::new();
            f.next_frame(s, &mut buf);
            s.write_all(HELLO_MAP).unwrap();
            f.next_frame(s, &mut buf);
            s.write_all(reply).unwrap();
            frames_within(f, s, &mut buf, 3, Duration::from_millis(500));
        });
        let mut session = Session::open(&target, None).unwrap();
        let e = session
            .mutate(&[b"SET".as_slice(), b"k", b"v"], &ack_ok)
            .expect_err("a SET answered out of shape was confirmed");
        assert_eq!(
            e.write_outcome,
            Some(WriteOutcome::Unknown),
            "{:?}: {}",
            String::from_utf8_lossy(reply),
            e.message
        );
        assert!(
            session.read(&[b"PING".as_slice()]).is_err(),
            "a desynchronized session sent again"
        );
        drop(session);
        t.join().unwrap();
        assert_eq!(
            count.load(Ordering::SeqCst),
            2,
            "{:?}: the session sent after an unrelated answer",
            String::from_utf8_lossy(reply)
        );
    }
}

/// A peer that answers HELLO, then each request with the next of `replies`
/// (raw bytes, possibly in pieces of `piece` bytes), then reads until closed.
fn answering(
    replies: Vec<Vec<u8>>,
    piece: usize,
) -> (Target, Arc<AtomicUsize>, std::thread::JoinHandle<()>) {
    peer(move |s, f| {
        let mut buf = Vec::new();
        f.next_frame(s, &mut buf);
        s.write_all(HELLO_MAP).unwrap();
        for r in replies {
            if !f.next_frame(s, &mut buf) {
                return;
            }
            for chunk in r.chunks(piece.max(1)) {
                if s.write_all(chunk).and_then(|()| s.flush()).is_err() {
                    return;
                }
            }
        }
        frames_within(f, s, &mut buf, usize::MAX, Duration::from_millis(500));
    })
}

fn bulk(n: usize) -> Vec<u8> {
    let mut b = format!("${n}\r\n").into_bytes();
    b.resize(b.len() + n, b'x');
    b.extend_from_slice(b"\r\n");
    b
}

/// The bound is on a frame's wire bytes: exactly the bound is returned, one
/// byte more is refused without a frame, for a bulk and for an aggregate,
/// and a header that names a length past it is refused before its payload.
#[test]
fn the_reply_bound_holds_to_the_byte() {
    const CAP: usize = 1024;
    let exact = bulk(CAP - "$1013\r\n\r\n".len());
    assert_eq!(exact.len(), CAP);
    let mut over = exact.clone();
    over.insert(exact.len() - 2, b'x');
    over.splice(1..5, *b"1014");
    let mut agg = b"*2\r\n".to_vec();
    agg.extend(bulk(500));
    agg.extend(bulk(CAP - agg.len() - "$000\r\n\r\n".len()));
    assert_eq!(agg.len(), CAP);
    let mut agg_over = agg.clone();
    agg_over.insert(agg.len() - 2, b'x');
    let at = agg_over.len() - 2 - 505 - 6;
    agg_over.splice(at + 1..at + 4, *b"505");
    assert_eq!(agg_over.len(), CAP + 1);
    for (what, reply, ok) in [
        ("bulk at the bound", exact, true),
        ("bulk one past", over, false),
        ("aggregate at the bound", agg, true),
        ("aggregate one past", agg_over, false),
    ] {
        let len = reply.len();
        let (target, _, t) = answering(vec![reply], 97);
        let target = Target {
            timeout: Duration::from_secs(5),
            ..target
        };
        let mut session = Session::open_bounded(&target, None, CAP).unwrap();
        let r = session.read(&[b"GET".as_slice(), b"k"]);
        assert_eq!(r.is_ok(), ok, "{what} ({len} bytes): {r:?}");
        drop(session);
        t.join().unwrap();
    }
    let (target, _, t) = answering(vec![b"$999999\r\n".to_vec()], 1);
    let mut session = Session::open_bounded(&target, None, CAP).unwrap();
    let start = Instant::now();
    assert!(session.read(&[b"GET".as_slice(), b"k"]).is_err());
    assert!(
        start.elapsed() < Duration::from_millis(300),
        "the oversized header waited for its payload"
    );
    drop(session);
    t.join().unwrap();
}

/// A reply arriving in small pieces costs the scan its size, not its square:
/// the work per wire byte stays the same as the reply grows 1x, 2x, 4x.
#[test]
fn a_reply_in_pieces_is_scanned_once() {
    let mut per_byte = Vec::new();
    for scale in [1usize, 2, 4] {
        let n = 2000 * scale;
        let mut reply = format!("*{n}\r\n").into_bytes();
        for i in 0..n {
            reply.extend(format!("$4\r\n{i:04}\r\n").bytes().take(10));
        }
        let len = reply.len();
        let (target, _, t) = answering(vec![reply], 7);
        let target = Target {
            timeout: Duration::from_secs(20),
            ..target
        };
        let mut session = Session::open(&target, None).unwrap();
        let before = session.scan_work();
        session.read(&[b"LRANGE".as_slice(), b"k"]).unwrap();
        per_byte.push((session.scan_work() - before) as f64 / len as f64);
        drop(session);
        t.join().unwrap();
    }
    assert!(
        per_byte.iter().all(|w| *w < 2.0),
        "scan work per byte {per_byte:?}"
    );
}

/// A batch is confirmed only whole; a mixed answer is partial, a NOTDURABLE
/// one applied but not durable, and neither leaves the session unusable.
#[test]
fn a_batch_and_a_durability_answer_keep_their_meaning() {
    let mixed = b"*3\r\n+OK\r\n-ERR wrong kind\r\n+OK\r\n".to_vec();
    let (target, count, t) = answering(
        vec![
            b"*2\r\n+OK\r\n+OK\r\n".to_vec(),
            mixed,
            b"-NOTDURABLE fsync failed\r\n".to_vec(),
        ],
        5,
    );
    let mut session = Session::open(&target, None).unwrap();
    let batch = |n| {
        [b"MSET".as_slice()]
            .into_iter()
            .chain(std::iter::repeat_n(b"k".as_slice(), n))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        session.mutate(&batch(2), &ack_batch(2, ack_ok)).unwrap().1,
        WriteOutcome::Confirmed
    );
    let e = session
        .mutate(&batch(3), &ack_batch(3, ack_ok))
        .expect_err("a mixed batch was confirmed");
    assert_eq!(e.code, ErrorCode::Partial, "{}", e.message);
    assert!(e.message.contains("1 of 3"), "{}", e.message);
    let e = session
        .mutate(&[b"SET".as_slice(), b"k", b"v"], &ack_ok)
        .expect_err("a NOTDURABLE answer was confirmed");
    assert_eq!(
        (e.code, e.write_outcome),
        (ErrorCode::Partial, Some(WriteOutcome::Confirmed)),
        "{}",
        e.message
    );
    assert!(session.usable());
    assert_eq!(ack_ok(&skeg_resp3::Frame::Null), Ack::Unrelated);
    drop(session);
    t.join().unwrap();
    assert_eq!(count.load(Ordering::SeqCst), 4);
}

/// A write cut short leaves the session unusable: the next request is
/// refused without a byte sent.
#[test]
fn a_write_cut_short_ends_the_session() {
    let (target, _, t) = peer(|s, f| {
        let mut buf = Vec::new();
        f.next_frame(s, &mut buf);
        s.write_all(HELLO_MAP).unwrap();
        // Not read until the client's deadline has passed: its write is cut short.
        std::thread::sleep(Duration::from_secs(3));
        let mut rest = Vec::new();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let _ = s.read_to_end(&mut rest);
        assert!(
            !rest.windows(4).any(|w| w == b"PING"),
            "a request was sent on a session cut short"
        );
    });
    let target = Target {
        timeout: Duration::from_secs(2),
        ..target
    };
    let big = vec![b'v'; 32 << 20];
    let mut session = Session::open(&target, None).unwrap();
    let e = session
        .mutate(&[b"SET".as_slice(), b"k", &big], &ack_ok)
        .expect_err("a write cut short was confirmed");
    assert_eq!(
        e.write_outcome,
        Some(WriteOutcome::Unknown),
        "{}",
        e.message
    );
    assert!(!session.usable());
    let again = session
        .read(&[b"PING".as_slice()])
        .expect_err("a cut-short session sent again");
    assert_eq!(
        again.write_outcome,
        Some(WriteOutcome::NotSent),
        "{}",
        again.message
    );
    drop(session);
    t.join().unwrap();
}

/// A batch's answer keeps apart what was applied, what was refused and what
/// is not durable: refused only when every item was, not durable when all
/// applied and some are not durable, partial when some were refused.
#[test]
fn a_batch_answer_keeps_applied_refused_and_durability_apart() {
    use skeg_resp3::Frame;
    let ok = || Frame::Simple("OK".into());
    let nd = || Frame::Error("NOTDURABLE fsync failed".into());
    let err = || Frame::Error("ERR wrong kind".into());
    let judge = |items: Vec<Frame>| ack_batch(items.len(), ack_ok)(&Frame::Array(items));
    assert!(
        matches!(judge(vec![nd(), nd()]), Ack::NotDurable(_)),
        "all not durable: {:?}",
        judge(vec![nd(), nd()])
    );
    match judge(vec![ok(), nd()]) {
        Ack::NotDurable(m) => assert!(!m.contains("not applied"), "{m}"),
        other => panic!("applied, one not durable: {other:?}"),
    }
    assert!(matches!(judge(vec![err(), err()]), Ack::Rejected(_)));
    assert_eq!(judge(vec![ok(), ok()]), Ack::Confirmed);
    match judge(vec![ok(), err(), nd()]) {
        Ack::Partial(m) => assert!(
            m.contains("1 of 3 not applied") && m.contains("1 of 3 applied but not durable"),
            "{m}"
        ),
        other => panic!("mixed: {other:?}"),
    }
}

/// An item validator for these tests: `-ERR uncertain` is an answer that does
/// not say whether it applied.
fn item_with_uncertain(f: &skeg_resp3::Frame) -> Ack {
    match f {
        skeg_resp3::Frame::Error(e) if e.starts_with("ERR uncertain") => Ack::Uncertain(e.clone()),
        other => ack_ok(other),
    }
}

/// An item whose outcome is unknown makes the batch's unknown, keeping what
/// is known of the others; an item out of shape is still a stream out of step.
#[test]
fn a_batch_with_an_uncertain_item_is_uncertain() {
    use skeg_resp3::Frame;
    let ok = || Frame::Simple("OK".into());
    let unc = || Frame::Error("ERR uncertain: storage".into());
    let err = || Frame::Error("ERR wrong kind".into());
    let judge =
        |items: Vec<Frame>| ack_batch(items.len(), item_with_uncertain)(&Frame::Array(items));
    assert!(
        matches!(judge(vec![unc()]), Ack::Uncertain(_)),
        "{:?}",
        judge(vec![unc()])
    );
    match judge(vec![ok(), unc()]) {
        Ack::Uncertain(m) => assert!(
            m.contains("1 of 2 applied") && m.contains("1 of 2 unknown"),
            "{m}"
        ),
        other => panic!("applied and unknown: {other:?}"),
    }
    match judge(vec![err(), unc()]) {
        Ack::Uncertain(m) => assert!(m.contains("1 of 2 not applied"), "{m}"),
        other => panic!("refused and unknown: {other:?}"),
    }
    assert_eq!(
        judge(vec![Frame::Null, unc()]),
        Ack::Unrelated,
        "an item out of shape is a stream out of step"
    );
}

/// Through a session: an uncertain batch is unknown (exit 6) and the session
/// stays usable; an unrelated answer leaves it unusable.
#[test]
fn uncertainty_keeps_the_session_desync_ends_it() {
    let (target, _, t) = answering(
        vec![
            b"*2\r\n+OK\r\n-ERR uncertain: storage\r\n".to_vec(),
            b"*1\r\n_\r\n".to_vec(),
        ],
        64,
    );
    let mut session = Session::open(&target, None).unwrap();
    let args = [b"MSET".as_slice(), b"a", b"b"];
    let e = session
        .mutate(&args, &ack_batch(2, item_with_uncertain))
        .expect_err("an uncertain batch was confirmed");
    assert_eq!(
        (e.code, e.write_outcome),
        (ErrorCode::WriteUnknown, Some(WriteOutcome::Unknown)),
        "{}",
        e.message
    );
    assert!(
        session.usable(),
        "an uncertain answer, in step, ended the session"
    );
    let e = session
        .mutate(&args[..2], &ack_batch(1, item_with_uncertain))
        .expect_err("an unrelated answer was confirmed");
    assert_eq!(e.write_outcome, Some(WriteOutcome::Unknown));
    assert!(
        !session.usable(),
        "an answer out of shape left the session usable"
    );
    drop(session);
    t.join().unwrap();
}

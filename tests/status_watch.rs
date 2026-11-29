//! `skeg-cli status --watch`, through the binary, against a scripted server
//! that may be slow, drop a connection, refuse the operator's figures: one
//! sample per interval, each under its own deadline, the healthy connection
//! kept (one HELLO), JSONL with a closing summary, nothing kept but counters;
//! a closed reader or Ctrl-C ends it.

use std::io::{BufRead, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

const HELLO_MAP: &[u8] = b"%2\r\n$6\r\nserver\r\n$4\r\nskeg\r\n$7\r\nversion\r\n$5\r\n0.8.0\r\n";
const FIGURES: &[u8] = b"$44\r\ncache_bytes=1 evictions=0 n_keys=2 budget=3\n\r\n";

/// What the scripted server does with the n-th PING (all connections
/// together, from 0).
#[derive(Clone, Copy)]
enum OnPing {
    Answer,
    Late(Duration),
    Close,
}

#[derive(Default)]
struct Seen {
    hellos: AtomicUsize,
    pings: AtomicUsize,
}

/// A server on loopback: HELLO answered with a map, PING per `on_ping`,
/// SKEG.STATS with `stats`. Every connection it accepts is served.
fn server(on_ping: fn(usize) -> OnPing, stats: &'static [u8]) -> (String, Arc<Seen>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let seen = Arc::new(Seen::default());
    let s2 = Arc::clone(&seen);
    std::thread::spawn(move || {
        for conn in l.incoming() {
            let Ok(conn) = conn else { return };
            let seen = Arc::clone(&s2);
            std::thread::spawn(move || serve(conn, &seen, on_ping, stats));
        }
    });
    (addr, seen)
}

fn serve(mut s: TcpStream, seen: &Seen, on_ping: fn(usize) -> OnPing, stats: &[u8]) {
    let mut buf = Vec::new();
    loop {
        let frame = loop {
            if let Ok(Some((f, used))) = skeg_resp3::parse_frame(&buf) {
                buf.drain(..used);
                break f;
            }
            let mut b = [0u8; 4096];
            match s.read(&mut b) {
                Ok(0) | Err(_) => return,
                Ok(n) => buf.extend_from_slice(&b[..n]),
            }
        };
        let name = match &frame {
            skeg_resp3::Frame::Array(a) => match a.first() {
                Some(skeg_resp3::Frame::Bulk(b)) => String::from_utf8_lossy(b).into_owned(),
                _ => String::new(),
            },
            _ => String::new(),
        };
        let reply: &[u8] = match name.as_str() {
            "HELLO" => {
                seen.hellos.fetch_add(1, Ordering::SeqCst);
                HELLO_MAP
            }
            "PING" => match on_ping(seen.pings.fetch_add(1, Ordering::SeqCst)) {
                OnPing::Answer => b"+PONG\r\n",
                OnPing::Late(d) => {
                    std::thread::sleep(d);
                    b"+PONG\r\n"
                }
                OnPing::Close => return,
            },
            "SKEG.STATS" => stats,
            _ => b"-ERR unknown\r\n",
        };
        if s.write_all(reply).is_err() {
            return;
        }
    }
}

fn watch(addr: &str, extra: &[&str]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_skeg-cli"));
    c.args([
        "status",
        "--watch",
        "--addr",
        addr,
        "--client-config",
        "/nonexistent/skeg-watch/client.json",
    ])
    .args(extra);
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().starts_with("SKEG_") {
            c.env_remove(k);
        }
    }
    c.stdin(Stdio::null());
    c
}

fn records(stdout: &[u8]) -> Vec<serde_json::Value> {
    String::from_utf8_lossy(stdout)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("not a JSON line ({e}): {l}")))
        .collect()
}

/// Samples one interval apart, none overlapping, over one connection: one
/// HELLO, a PING each; JSONL with a summary at the end.
#[test]
fn samples_come_one_interval_apart_over_one_connection() {
    let (addr, seen) = server(|_| OnPing::Answer, FIGURES);
    let start = Instant::now();
    // A deadline shorter than the whole watch: each sample has its own.
    let o = watch(
        &addr,
        &[
            "--interval",
            "200",
            "--count",
            "3",
            "--timeout",
            "300",
            "--json",
        ],
    )
    .output()
    .unwrap();
    let took = start.elapsed();
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let r = records(&o.stdout);
    assert_eq!(r.len(), 4, "{r:?}");
    for (i, s) in r[..3].iter().enumerate() {
        assert_eq!(
            (
                s["type"].as_str(),
                s["seq"].as_u64(),
                s["data"]["reachable"].as_bool()
            ),
            (Some("sample"), Some(i as u64), Some(true)),
            "{s}"
        );
        assert!(
            s["time"]
                .as_str()
                .is_some_and(|t| t.ends_with('Z') && t.contains('T')),
            "{s}"
        );
    }
    assert_eq!(
        (
            r[3]["type"].as_str(),
            r[3]["samples"].as_u64(),
            r[3]["reachable"].as_u64()
        ),
        (Some("summary"), Some(3), Some(3)),
        "{}",
        r[3]
    );
    assert!(
        took >= Duration::from_millis(400),
        "{took:?}: samples closer than their interval"
    );
    assert_eq!(
        seen.hellos.load(Ordering::SeqCst),
        1,
        "the healthy connection was not kept"
    );
    assert_eq!(seen.pings.load(Ordering::SeqCst), 3);
}

/// Each sample has its own deadline: a slow answer fails that sample alone,
/// a dropped connection fails its sample, and the next one reconnects.
#[test]
fn a_slow_or_dropped_server_fails_its_sample_and_the_next_one_recovers() {
    let (addr, seen) = server(
        |n| match n {
            1 => OnPing::Late(Duration::from_millis(1500)),
            3 => OnPing::Close,
            _ => OnPing::Answer,
        },
        FIGURES,
    );
    let o = watch(
        &addr,
        &[
            "--interval",
            "300",
            "--count",
            "6",
            "--timeout",
            "500",
            "--json",
        ],
    )
    .output()
    .unwrap();
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    let r = records(&o.stdout);
    let up: Vec<bool> = r[..6]
        .iter()
        .map(|s| s["data"]["reachable"].as_bool().unwrap_or(false))
        .collect();
    assert_eq!(up, [true, false, true, false, true, true], "{r:?}");
    assert_eq!(r[1]["data"]["error"]["code"], "timeout", "{}", r[1]);
    assert_eq!(r[6]["type"], "summary");
    assert_eq!(
        seen.hellos.load(Ordering::SeqCst),
        3,
        "a reconnect after each failed sample, none on a healthy one"
    );
}

#[test]
fn a_refused_figures_section_is_not_an_unavailable_server() {
    let (addr, _) = server(
        |_| OnPing::Answer,
        b"-ERR [DENIED] admin privileges required\r\n",
    );
    let o = watch(&addr, &["--interval", "100", "--count", "2", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    for s in &records(&o.stdout)[..2] {
        assert_eq!(
            (
                s["data"]["reachable"].as_bool(),
                s["data"]["stats"]["reason"].as_str()
            ),
            (Some(true), Some("permission_denied")),
            "{s}"
        );
    }
}

/// Ctrl-C ends the watch after the sample in flight, with its summary.
#[test]
fn ctrl_c_ends_the_watch_with_its_summary() {
    let (addr, _) = server(|_| OnPing::Answer, FIGURES);
    let mut child = watch(&addr, &["--interval", "200", "--json"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = std::io::BufReader::new(child.stdout.take().unwrap()).lines();
    let first = lines.next().expect("no first sample").unwrap();
    assert!(first.contains("\"sample\""), "{first}");
    // SAFETY: kill takes no pointers; the child is not reaped yet.
    #[allow(unsafe_code)]
    unsafe {
        libc::kill(libc::pid_t::try_from(child.id()).unwrap(), libc::SIGINT)
    };
    let sent = Instant::now();
    let pid = child.id();
    // A watch deaf to Ctrl-C is killed after 5 s, so this test ends either way.
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(5));
        #[allow(unsafe_code)]
        // SAFETY: kill takes no pointers; at worst the pid is already reaped and gone.
        unsafe {
            libc::kill(libc::pid_t::try_from(pid).unwrap(), libc::SIGKILL)
        };
    });
    let rest: Vec<String> = lines.map_while(Result::ok).collect();
    let status = child.wait().unwrap();
    assert!(
        sent.elapsed() < Duration::from_secs(3),
        "Ctrl-C took {:?}",
        sent.elapsed()
    );
    assert_eq!(status.code(), Some(130));
    assert!(
        rest.last().is_some_and(|l| l.contains("\"summary\"")),
        "{rest:?}"
    );
}

/// A reader that has gone ends the polling: no --count, and the process
/// still ends on its own.
#[test]
#[allow(unsafe_code)]
fn a_closed_reader_ends_the_polling() {
    let (addr, _) = server(|_| OnPing::Answer, FIGURES);
    let mut fds = [0; 2];
    // SAFETY: pipe(2) fills the two descriptors given; the read end is closed once.
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    unsafe { libc::close(fds[0]) };
    let write_end = unsafe { <std::fs::File as std::os::fd::FromRawFd>::from_raw_fd(fds[1]) };
    let mut child = watch(&addr, &["--interval", "100", "--json"])
        .stdout(Stdio::from(write_end))
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let start = Instant::now();
    let status = loop {
        if let Some(s) = child.try_wait().unwrap() {
            break s;
        }
        if start.elapsed() > Duration::from_secs(5) {
            let _ = child.kill();
            panic!("the watch kept polling into a closed pipe");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(status.code(), Some(0));
}

/// The last sample ends the watch: no interval is waited after it, while
/// the samples before it keep theirs.
#[test]
fn the_last_sample_ends_the_watch_without_a_wait() {
    let (addr, _) = server(|_| OnPing::Answer, FIGURES);
    let start = Instant::now();
    let o = watch(&addr, &["--interval", "5000", "--count", "1", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        o.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "count 1 waited {:?}",
        start.elapsed()
    );
    assert_eq!(records(&o.stdout).len(), 2);
    let start = Instant::now();
    let o = watch(&addr, &["--interval", "800", "--count", "2", "--json"])
        .output()
        .unwrap();
    let took = start.elapsed();
    assert_eq!(o.status.code(), Some(0));
    assert!(
        took >= Duration::from_millis(800),
        "count 2 did not keep its interval: {took:?}"
    );
    assert!(
        took < Duration::from_millis(1500),
        "count 2 waited after its last sample: {took:?}"
    );
}

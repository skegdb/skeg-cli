//! `stats`: live counters from a running server.
//!
//! Runs `HELLO 3` (with `AUTH` when a login is given), `SKEG.STATS`,
//! `SKEG.SHARDS` and `SKEG.VINDEX.LIST` on one connection, then closes it.

use std::fmt;
use std::io;
use std::time::Duration;

use skeg_resp3::Frame;

use crate::resp::{self, Conn};

const RW_TIMEOUT: Duration = Duration::from_secs(10);

/// Server-side info gathered from `HELLO 3`.
#[derive(Debug, Clone)]
pub struct ServerInfo {
    pub version: String,
    pub mode: String,
}

/// Aggregate cache + KV counters from `SKEG.STATS`.
///
/// The server returns a flat `cache_bytes=X evictions=Y n_keys=Z budget=B`
/// status string; we parse the four fields. Unknown fields are ignored
/// so that a newer server adding more counters does not break the CLI.
#[derive(Debug, Clone, Default)]
pub struct AggregateStats {
    pub cache_bytes: u64,
    pub evictions: u64,
    pub n_keys: u64,
    pub budget: u64,
}

/// One `SKEG.SHARDS` line, parsed into the four counters the server
/// emits today. Unknown fields are ignored (same logic as
/// [`AggregateStats`]).
#[derive(Debug, Clone, Default)]
pub struct ShardStats {
    pub shard_id: u32,
    pub cache_bytes: u64,
    pub evictions: u64,
    pub n_keys: u64,
}

/// Full report assembled from a single `stats` call.
#[derive(Debug, Clone)]
pub struct ServerStats {
    pub info: ServerInfo,
    pub aggregate: AggregateStats,
    pub shards: Vec<ShardStats>,
    /// `(name, dim)` pairs from `SKEG.VINDEX.LIST`. Empty if the server
    /// has no indexes or the command returned a non-array response.
    pub vindexes: Vec<(String, u32)>,
}

/// A login for `HELLO 3 AUTH`.
pub struct Login<'a> {
    pub user: &'a str,
    pub password: &'a [u8],
}

/// Connect to `addr` (e.g. `127.0.0.1:6379`), log in when `login` is given,
/// gather the stats and close the connection.
///
/// # Errors
///
/// The connection fails or times out, the login or `HELLO` is refused (never
/// retried anonymously), an operator command is refused
/// (`PermissionDenied`), or a reply is malformed.
pub fn fetch(addr: &str, login: Option<&Login<'_>>) -> io::Result<ServerStats> {
    let mut conn = Conn::open(addr, RW_TIMEOUT)?;
    let info = do_hello(&mut conn, login)?;
    let aggregate = parse_aggregate(&operator_reply(conn.call(&["SKEG.STATS"])?, "SKEG.STATS")?);
    let shards = parse_shards(&operator_reply(
        conn.call(&["SKEG.SHARDS"])?,
        "SKEG.SHARDS",
    )?);
    let vindexes = parse_vindexes(&conn.ok("SKEG.VINDEX.LIST", &["SKEG.VINDEX.LIST"])?);
    Ok(ServerStats {
        info,
        aggregate,
        shards,
        vindexes,
    })
}

/// The store-wide figures are the server's operator's: a server answers
/// them to its backend's admin, or - without a backend - to a loopback peer
/// when started with `--admin-channel loopback`. Any other caller gets a
/// refusal, which is not data: `PermissionDenied`, apart from a server that
/// cannot be reached.
fn operator_reply(frame: Frame, command: &str) -> io::Result<Frame> {
    match frame {
        Frame::Error(e) if crate::reply_error::denied(&e) => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{command}: admin access required ({e}); start the server with \
                     --admin-channel loopback, or connect as its tenant backend's admin"
            ),
        )),
        Frame::Error(e) => Err(io::Error::other(format!("{command}: {e}"))),
        other => Ok(other),
    }
}

fn do_hello(conn: &mut Conn, login: Option<&Login<'_>>) -> io::Result<ServerInfo> {
    let mut args: Vec<&[u8]> = vec![b"HELLO", b"3"];
    if let Some(l) = login {
        args.extend([b"AUTH".as_slice(), l.user.as_bytes(), l.password]);
    }
    let frame = conn.call(&args)?;
    let map = match &frame {
        Frame::Map(m) => m,
        Frame::Error(e) if login.is_some() => {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!("login refused: {e}"),
            ));
        }
        Frame::Error(e) => return Err(io::Error::other(format!("HELLO failed: {e}"))),
        _ => return Err(io::Error::other("HELLO returned a non-map frame")),
    };
    let mut version = String::new();
    let mut mode = String::new();
    for (k, v) in map {
        match resp::text(k).as_str() {
            "version" => version = resp::text(v),
            "mode" => mode = resp::text(v),
            _ => {}
        }
    }
    Ok(ServerInfo { version, mode })
}

/// The aggregate counters are the first line of `SKEG.STATS`; the metrics
/// exposition that follows is not parsed.
fn parse_aggregate(frame: &Frame) -> AggregateStats {
    let s = resp::text(frame);
    let mut out = AggregateStats::default();
    apply_kv_pairs(s.lines().next().unwrap_or(""), |key, value| match key {
        "cache_bytes" => out.cache_bytes = value,
        "evictions" => out.evictions = value,
        "n_keys" => out.n_keys = value,
        "budget" => out.budget = value,
        _ => {}
    });
    out
}

/// Parse the multi-line `SKEG.SHARDS` output, one line per shard.
fn parse_shards(frame: &Frame) -> Vec<ShardStats> {
    let s = resp::text(frame);
    let mut out = Vec::new();
    for line in s.lines() {
        if line.is_empty() {
            continue;
        }
        let mut shard = ShardStats::default();
        apply_kv_pairs(line, |key, value| match key {
            "shard" => {
                if let Ok(v) = u32::try_from(value) {
                    shard.shard_id = v;
                }
            }
            "cache_bytes" => shard.cache_bytes = value,
            "evictions" => shard.evictions = value,
            "n_keys" => shard.n_keys = value,
            _ => {}
        });
        out.push(shard);
    }
    out
}

/// Parse `SKEG.VINDEX.LIST` output. The server returns one
/// `name=<n> dim=<d> kind=<k> backend=<b> n_vectors=<v>` line per
/// index; we keep only `(name, dim)` for the summary.
fn parse_vindexes(frame: &Frame) -> Vec<(String, u32)> {
    let s = resp::text(frame);
    let mut out = Vec::new();
    for line in s.lines() {
        if line.is_empty() {
            continue;
        }
        let mut name = String::new();
        let mut dim = 0u32;
        for tok in line.split_whitespace() {
            let Some((k, v)) = tok.split_once('=') else {
                continue;
            };
            match k {
                "name" => name = v.to_string(),
                "dim" => {
                    if let Ok(d) = v.parse() {
                        dim = d;
                    }
                }
                _ => {}
            }
        }
        if !name.is_empty() {
            out.push((name, dim));
        }
    }
    out
}

/// Drive `f(key, value)` for every `key=value` token in `s`. Tokens
/// whose value is not a non-negative integer are skipped silently.
fn apply_kv_pairs<F: FnMut(&str, u64)>(s: &str, mut f: F) {
    for tok in s.split_whitespace() {
        let Some((k, v)) = tok.split_once('=') else {
            continue;
        };
        if let Ok(v) = v.parse::<u64>() {
            f(k, v);
        }
    }
}

impl fmt::Display for ServerStats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "server     version={} mode={}",
            self.info.version, self.info.mode
        )?;
        writeln!(
            f,
            "aggregate  cache_bytes={} evictions={} n_keys={} budget={}",
            self.aggregate.cache_bytes,
            self.aggregate.evictions,
            self.aggregate.n_keys,
            self.aggregate.budget,
        )?;
        if !self.shards.is_empty() {
            writeln!(f, "shards     {}", self.shards.len())?;
            for s in &self.shards {
                writeln!(
                    f,
                    "  shard-{}: cache_bytes={} evictions={} n_keys={}",
                    s.shard_id, s.cache_bytes, s.evictions, s.n_keys
                )?;
            }
        }
        if self.vindexes.is_empty() {
            writeln!(f, "vindexes   (none)")?;
        } else {
            writeln!(f, "vindexes   {}", self.vindexes.len())?;
            for (name, dim) in &self.vindexes {
                writeln!(f, "  {name} (dim={dim})")?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    /// A server that answers HELLO 3 and then `reply` to every command.
    fn answering(reply: &'static [u8]) -> String {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf).unwrap();
            s.write_all(b"%2\r\n+version\r\n+0.8.0\r\n+mode\r\n+standalone\r\n")
                .unwrap();
            while s.read(&mut buf).map(|n| n > 0).unwrap_or(false) {
                if s.write_all(reply).is_err() {
                    break;
                }
            }
        });
        addr
    }

    #[test]
    fn a_refused_operator_command_is_admin_access_not_figures() {
        let addr = answering(b"-ERR [DENIED] admin privileges required\r\n");
        let err = fetch(&addr, None).expect_err("a refusal is not stats");
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
        assert!(
            err.to_string().contains("--admin-channel loopback"),
            "{err}"
        );
        // The reason text alone decides nothing.
        let addr = answering(b"-ERR admin privileges required\r\n");
        assert_eq!(
            fetch(&addr, None)
                .expect_err("an error is not stats")
                .kind(),
            io::ErrorKind::Other
        );
    }

    #[test]
    fn another_error_is_not_a_permission_and_an_absent_server_is_unreachable() {
        let addr = answering(b"-ERR something else\r\n");
        let err = fetch(&addr, None).expect_err("an error is not stats");
        assert_ne!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
        let free = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .to_string();
        let err = fetch(&free, None).expect_err("nobody listens");
        assert_ne!(err.kind(), io::ErrorKind::PermissionDenied, "{err}");
    }

    #[test]
    fn aggregate_reads_the_first_line_only() {
        let f = Frame::Bulk(
            "cache_bytes=1 evictions=0 n_keys=2 budget=3\n\nn_keys=99\n"
                .as_bytes()
                .to_vec()
                .into(),
        );
        assert_eq!(parse_aggregate(&f).n_keys, 2);
    }

    #[test]
    fn aggregate_parses_known_keys_ignores_unknown() {
        let f = Frame::Simple("cache_bytes=128 evictions=2 n_keys=4 budget=1024 future=99".into());
        let agg = parse_aggregate(&f);
        assert_eq!(agg.cache_bytes, 128);
        assert_eq!(agg.evictions, 2);
        assert_eq!(agg.n_keys, 4);
        assert_eq!(agg.budget, 1024);
    }

    #[test]
    fn shards_parses_one_line_per_shard() {
        let f = Frame::Simple(
            "shard=0 cache_bytes=10 evictions=0 n_keys=1\nshard=1 cache_bytes=20 evictions=0 n_keys=2".into(),
        );
        let v = parse_shards(&f);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].shard_id, 0);
        assert_eq!(v[0].cache_bytes, 10);
        assert_eq!(v[1].shard_id, 1);
        assert_eq!(v[1].n_keys, 2);
    }

    #[test]
    fn vindexes_parses_name_and_dim() {
        let f = Frame::Simple(
            "name=docs dim=4 kind=int8 backend=flat n_vectors=0\nname=other dim=128 kind=f32 backend=disk n_vectors=10".into(),
        );
        let v = parse_vindexes(&f);
        assert_eq!(v, vec![("docs".into(), 4), ("other".into(), 128)]);
    }

    #[test]
    fn vindexes_empty_on_no_output() {
        let f = Frame::Simple(String::new());
        assert!(parse_vindexes(&f).is_empty());
    }
}

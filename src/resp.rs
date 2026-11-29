//! A blocking RESP3 connection: one request, one reply, in order.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

use bytes::BytesMut;
use skeg_resp3::{Frame, ProtoVersion, encode_frame, parse_frame};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

pub struct Conn {
    sock: TcpStream,
    buf: BytesMut,
}

impl Conn {
    /// Connect to `addr` (`host:port`). `timeout` bounds every read and
    /// write.
    ///
    /// # Errors
    ///
    /// A bad address, or a connection that fails.
    pub fn open(addr: &str, timeout: Duration) -> io::Result<Self> {
        let addrs: Vec<SocketAddr> = addr
            .to_socket_addrs()
            .map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("bad address {addr:?}: {e}"),
                )
            })?
            .collect();
        let mut last = io::Error::new(io::ErrorKind::InvalidInput, format!("bad address {addr:?}"));
        for a in addrs {
            match TcpStream::connect_timeout(&a, CONNECT_TIMEOUT) {
                Ok(sock) => {
                    sock.set_read_timeout(Some(timeout))?;
                    sock.set_write_timeout(Some(timeout))?;
                    sock.set_nodelay(true)?;
                    return Ok(Self {
                        sock,
                        buf: BytesMut::new(),
                    });
                }
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    /// Send one command and read its reply. An error reply is a frame, not
    /// an `Err`: the caller decides what it means.
    ///
    /// # Errors
    ///
    /// The socket fails, the server closes it, or the reply does not parse.
    pub fn call<A: AsRef<[u8]>>(&mut self, args: &[A]) -> io::Result<Frame> {
        let req = Frame::Array(
            args.iter()
                .map(|a| Frame::Bulk(a.as_ref().to_vec().into()))
                .collect(),
        );
        let mut out = BytesMut::new();
        encode_frame(&req, ProtoVersion::Resp3, &mut out);
        self.sock.write_all(&out)?;
        let mut tmp = [0u8; 64 * 1024];
        loop {
            match parse_frame(&self.buf) {
                Ok(Some((frame, used))) => {
                    let _ = self.buf.split_to(used);
                    return Ok(frame);
                }
                Ok(None) => {
                    let n = self.sock.read(&mut tmp)?;
                    if n == 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "server closed the connection mid-reply",
                        ));
                    }
                    self.buf.extend_from_slice(&tmp[..n]);
                }
                Err(e) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("bad reply: {e}"),
                    ));
                }
            }
        }
    }

    /// [`Conn::call`], with an error reply turned into an `Err` naming
    /// `what`.
    ///
    /// # Errors
    ///
    /// As [`Conn::call`], or the server answered an error.
    pub fn ok<A: AsRef<[u8]>>(&mut self, what: &str, args: &[A]) -> io::Result<Frame> {
        match self.call(args)? {
            Frame::Error(e) => Err(io::Error::other(format!("{what}: {e}"))),
            Frame::BlobError { code, message } => {
                Err(io::Error::other(format!("{what}: {code} {message}")))
            }
            f => Ok(f),
        }
    }
}

/// A scalar frame as text; empty for anything else.
#[must_use]
pub fn text(f: &Frame) -> String {
    match f {
        Frame::Simple(s) => s.clone(),
        Frame::Bulk(b) => String::from_utf8_lossy(b).into_owned(),
        Frame::Verbatim { data, .. } => String::from_utf8_lossy(data).into_owned(),
        Frame::Integer(i) => i.to_string(),
        Frame::Double(d) => d.to_string(),
        Frame::Boolean(b) => b.to_string(),
        _ => String::new(),
    }
}

/// The value under `key` in a map reply.
#[must_use]
pub fn field<'a>(f: &'a Frame, key: &str) -> Option<&'a Frame> {
    match f {
        Frame::Map(m) => m.iter().find(|(k, _)| text(k) == key).map(|(_, v)| v),
        _ => None,
    }
}

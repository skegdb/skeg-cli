#![deny(unsafe_code)]

//! `skeg-cli` - operator tools for a skeg 0.8 server.
//!
//! - `build`   - load a `.npy` or `.fbin` dataset into a new data directory
//!   through a private server. See [`build::build_index`].
//! - `inspect` - what a stopped data directory holds, read through a
//!   private read-only server. See [`inspect`].
//! - `stats`   - live counters from a running server. See [`stats`].
//! - `auth`    - the logins of an auth store, offline. See [`auth`].
//! - `backup`  - a verified bundle of a stopped store. See [`backup`].

pub mod args;
pub mod auth;
pub mod backup;
pub mod batch;
pub mod build;
pub mod dispatch;
pub mod doctor;
pub mod error;
pub mod index;
pub mod inspect;
pub mod kv;
mod lock;
pub mod maintenance;
pub mod output;
pub mod profile;
pub mod quota;
pub mod reply_error;
pub mod resp;
pub mod server;
pub mod session;
pub mod stats;
pub mod status;
pub mod tenants;
pub mod vector;

// Kani harnesses; empty outside `cargo kani`.
mod proofs;

use std::io;
use std::path::Path;

pub use build::{BuildOptions, BuildStats, build_index, build_index_from};

pub(crate) fn bad_data(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.into())
}

/// Read a row-major f32 dataset, returning `(data, n, dim)`.
///
/// The format is selected by extension: `.npy` (`NumPy` v1.0, little-endian
/// f32, C order) or `.fbin`/`.bin` (`[u32 n][u32 dim][f32 data]`, the
/// `big-ann-benchmarks` layout).
///
/// # Errors
///
/// Returns an error if the file is missing, the extension is unknown, or the
/// contents do not parse as the expected format.
pub fn read_vectors(path: &Path) -> io::Result<(Vec<f32>, usize, usize)> {
    match path.extension().and_then(|e| e.to_str()) {
        Some("npy") => read_npy(path),
        Some("fbin" | "bin") => read_fbin(path),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "unsupported input extension {:?} (expected .npy or .fbin)",
                other.unwrap_or("")
            ),
        )),
    }
}

/// Parse the `(n, dim)` shape from a `NumPy` header dict string, rejecting
/// anything that is not a 2-D little-endian float32 array.
fn parse_npy_shape(header: &str) -> io::Result<(usize, usize)> {
    if !header.contains("'descr': '<f4'") {
        return Err(bad_data(
            "only little-endian float32 (<f4) .npy is supported",
        ));
    }
    if !header.contains("'fortran_order': False") {
        return Err(bad_data(
            "only C-order .npy is supported (fortran_order must be False)",
        ));
    }
    let sh = header
        .find("'shape':")
        .ok_or_else(|| bad_data("no shape in .npy header"))?;
    let lp = header[sh..]
        .find('(')
        .ok_or_else(|| bad_data("malformed .npy shape"))?
        + sh
        + 1;
    let rp = header[lp..]
        .find(')')
        .ok_or_else(|| bad_data("malformed .npy shape"))?
        + lp;
    // A trailing comma leaves one empty element; any other element must be
    // a plain integer, so a malformed dimension is refused, never skipped.
    let inner = header[lp..rp].trim();
    let inner = inner.strip_suffix(',').unwrap_or(inner);
    let dims = inner
        .split(',')
        .map(|s| s.trim().parse::<usize>())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| bad_data("malformed .npy shape"))?;
    if dims.len() != 2 {
        return Err(bad_data("expected a 2-D .npy array"));
    }
    Ok((dims[0], dims[1]))
}

/// Check the 10-byte `.npy` preamble and return the header length. Only
/// format version 1.0 is read: 2.0 and 3.0 use a 4-byte length at a different
/// offset, so reading them as 1.0 would shift every value.
fn npy_header_len(pre: &[u8; 10]) -> io::Result<usize> {
    if &pre[0..6] != b"\x93NUMPY" {
        return Err(bad_data("not a .npy file (bad magic)"));
    }
    if pre[6..8] != [1, 0] {
        return Err(bad_data(format!(
            "unsupported .npy format version {}.{} (only 1.0 is supported)",
            pre[6], pre[7]
        )));
    }
    Ok(u16::from_le_bytes([pre[8], pre[9]]) as usize)
}

fn read_npy(path: &Path) -> io::Result<(Vec<f32>, usize, usize)> {
    let bytes = std::fs::read(path)?;
    let Some(pre) = bytes.first_chunk::<10>() else {
        return Err(bad_data("not a .npy file (bad magic)"));
    };
    let header_len = npy_header_len(pre)?;
    if 10 + header_len > bytes.len() {
        return Err(bad_data("truncated .npy header"));
    }
    let header = std::str::from_utf8(&bytes[10..10 + header_len])
        .map_err(|_| bad_data("non-utf8 .npy header"))?;
    let (n, dim) = parse_npy_shape(header)?;
    let payload = &bytes[10 + header_len..];
    let need = n.checked_mul(dim).and_then(|v| v.checked_mul(4));
    match need {
        Some(need) if payload.len() >= need => {
            let data = payload[..need]
                .as_chunks::<4>()
                .0
                .iter()
                .map(|c| f32::from_le_bytes(*c))
                .collect();
            Ok((data, n, dim))
        }
        _ => Err(bad_data("truncated .npy payload")),
    }
}

fn read_fbin(path: &Path) -> io::Result<(Vec<f32>, usize, usize)> {
    let bytes = std::fs::read(path)?;
    if bytes.len() < 8 {
        return Err(bad_data("truncated .fbin header"));
    }
    let n = u32::from_le_bytes(bytes[0..4].try_into().unwrap()) as usize;
    let dim = u32::from_le_bytes(bytes[4..8].try_into().unwrap()) as usize;
    let need = n.checked_mul(dim).and_then(|v| v.checked_mul(4));
    match need {
        Some(need) if bytes.len() >= 8 + need => {
            let data = bytes[8..8 + need]
                .as_chunks::<4>()
                .0
                .iter()
                .map(|c| f32::from_le_bytes(*c))
                .collect();
            Ok((data, n, dim))
        }
        _ => Err(bad_data("truncated .fbin payload")),
    }
}

/// Parse only the format header of `path`, returning `(byte_offset, n, dim)`:
/// where the f32 payload begins and its shape. The payload itself is not
/// read, so a large dataset is not pulled into the heap.
///
/// # Errors
///
/// Returns an error if the extension is unknown or the header does not parse.
pub fn read_header(path: &Path) -> io::Result<(usize, usize, usize)> {
    match path.extension().and_then(|e| e.to_str()) {
        Some("npy") => read_npy_header(path),
        Some("fbin" | "bin") => read_fbin_header(path),
        other => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "unsupported input extension {:?} (expected .npy or .fbin)",
                other.unwrap_or("")
            ),
        )),
    }
}

fn read_npy_header(path: &Path) -> io::Result<(usize, usize, usize)> {
    use std::io::Read;
    let mut f = std::fs::File::open(path)?;
    let mut pre = [0u8; 10];
    f.read_exact(&mut pre)
        .map_err(|_| bad_data("truncated .npy header"))?;
    let header_len = npy_header_len(&pre)?;
    let mut header_bytes = vec![0u8; header_len];
    f.read_exact(&mut header_bytes)
        .map_err(|_| bad_data("truncated .npy header"))?;
    let header =
        std::str::from_utf8(&header_bytes).map_err(|_| bad_data("non-utf8 .npy header"))?;
    let (n, dim) = parse_npy_shape(header)?;
    Ok((10 + header_len, n, dim))
}

fn read_fbin_header(path: &Path) -> io::Result<(usize, usize, usize)> {
    use std::io::Read;
    let mut f = std::fs::File::open(path)?;
    let mut hdr = [0u8; 8];
    f.read_exact(&mut hdr)
        .map_err(|_| bad_data("truncated .fbin header"))?;
    let n = u32::from_le_bytes(hdr[0..4].try_into().unwrap()) as usize;
    let dim = u32::from_le_bytes(hdr[4..8].try_into().unwrap()) as usize;
    Ok((8, n, dim))
}

/// Longest index name `build` accepts, in bytes. `vindex-<name>` must stay
/// under the 255-byte file-name limit with room for the engine's suffixes.
pub const MAX_INDEX_NAME_LEN: usize = 240;

/// Refuse an index name that is not a plain file-name component: the same
/// charset as the server (`[A-Za-z0-9._-]`, no `..`), 1 to
/// [`MAX_INDEX_NAME_LEN`] bytes. The name becomes `vindex-<name>` under
/// `--output`, so a separator or parent reference would write elsewhere.
///
/// # Errors
///
/// Returns `InvalidInput` when the name breaks the rule.
pub fn check_index_name(name: &str) -> io::Result<()> {
    let ok = !name.is_empty()
        && name.len() <= MAX_INDEX_NAME_LEN
        && name != "."
        && !name.contains("..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if ok {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "index name must be 1-{MAX_INDEX_NAME_LEN} bytes of [A-Za-z0-9._-] with no '..'"
            ),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    /// Encode a minimal valid `NumPy` v1.0 array of `n * dim` f32 values.
    fn make_npy(n: usize, dim: usize, data: &[f32]) -> Vec<u8> {
        let dict = format!("{{'descr': '<f4', 'fortran_order': False, 'shape': ({n}, {dim}), }}");
        // 10 fixed bytes + dict + trailing '\n', padded so the total is a
        // multiple of 64 (NumPy v1.0 alignment requirement).
        let unpadded = 10 + dict.len() + 1;
        let pad = (64 - unpadded % 64) % 64;
        let header_len = dict.len() + 1 + pad;
        let mut out = Vec::new();
        out.extend_from_slice(b"\x93NUMPY");
        out.push(1);
        out.push(0);
        out.extend_from_slice(&u16::try_from(header_len).unwrap().to_le_bytes());
        out.extend_from_slice(dict.as_bytes());
        out.extend(std::iter::repeat_n(b' ', pad));
        out.push(b'\n');
        for &x in data {
            out.extend_from_slice(&x.to_le_bytes());
        }
        out
    }

    fn make_fbin(n: usize, dim: usize, data: &[f32]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&u32::try_from(n).unwrap().to_le_bytes());
        out.extend_from_slice(&u32::try_from(dim).unwrap().to_le_bytes());
        for &x in data {
            out.extend_from_slice(&x.to_le_bytes());
        }
        out
    }

    #[test]
    fn npy_roundtrip() {
        let dir = TempDir::new().unwrap();
        let data: Vec<f32> = (0..12u8).map(f32::from).collect();
        let path = dir.path().join("d.npy");
        std::fs::write(&path, make_npy(3, 4, &data)).unwrap();
        let (got, n, dim) = read_vectors(&path).unwrap();
        assert_eq!((n, dim), (3, 4));
        assert_eq!(got, data);
    }

    #[test]
    fn fbin_roundtrip() {
        let dir = TempDir::new().unwrap();
        let data: Vec<f32> = (0..10u8).map(|i| f32::from(i) * 0.5).collect();
        let path = dir.path().join("d.fbin");
        std::fs::write(&path, make_fbin(2, 5, &data)).unwrap();
        let (got, n, dim) = read_vectors(&path).unwrap();
        assert_eq!((n, dim), (2, 5));
        assert_eq!(got, data);
    }

    #[test]
    fn truncated_fbin_is_rejected() {
        let dir = TempDir::new().unwrap();
        let mut bytes = make_fbin(2, 5, &[0.0; 10]);
        bytes.truncate(bytes.len() - 8);
        let path = dir.path().join("bad.fbin");
        std::fs::write(&path, bytes).unwrap();
        assert!(read_vectors(&path).is_err());
    }

    #[test]
    fn unknown_extension_is_rejected() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("d.csv");
        std::fs::write(&path, b"1,2,3").unwrap();
        assert!(read_vectors(&path).is_err());
    }
}

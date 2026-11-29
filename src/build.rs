//! `build`: load a vector dataset into a new data directory.
//!
//! The CLI does not write the store's files itself. It starts a private
//! `skeg` on the output directory, creates the index with
//! `SKEG.VINDEX.CREATE`, streams the rows with `SKEG.VMSET`, folds them into
//! the graph with `SKEG.VINDEX.CONSOLIDATE`, checks the count with
//! `SKEG.VINDEX.INFO` and stops the server. The result is a store that
//! server version opens like any other.

use std::fs::File;
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::path::Path;

use skeg_resp3::Frame;

use crate::resp::{self, Conn};
use crate::server::{Server, ServerSpec};
use crate::{bad_data, check_index_name, read_header};

/// Rows per `SKEG.VMSET`: the server takes at most 4096 items and 64 MiB of
/// vector bytes per call.
const MAX_BATCH_ROWS: usize = 4096;
const MAX_BATCH_BYTES: usize = 32 * 1024 * 1024;

/// What to create.
#[derive(Debug, Clone, Default)]
pub struct BuildOptions {
    pub server: ServerSpec,
    /// Vector code (`KIND`), e.g. `tq2` or `int8`; `None` takes the
    /// server's default.
    pub kind: Option<String>,
    /// Query-time search list length (`L`); `None` takes the server's
    /// default.
    pub l: Option<u32>,
}

/// Summary of a completed build, as the server reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildStats {
    pub n: usize,
    pub dim: usize,
    pub kind: String,
    pub bytes_disk: u64,
}

/// Load the dataset at `input` (`.npy` or `.fbin`) into a new index `name`
/// under `output`, which must be absent or an empty directory. Rows are read
/// in batches; the dataset is never held in memory whole. Row `i` gets id
/// `i`.
///
/// # Errors
///
/// A bad name, input or output; a non-finite value (named by row); or any
/// server failure. On error a directory this call created or found empty is
/// emptied again.
pub fn build_index(
    input: &Path,
    output: &Path,
    name: &str,
    opts: &BuildOptions,
) -> io::Result<BuildStats> {
    check_index_name(name)?;
    let (offset, n, dim) = read_header(input)?;
    check_shape(n, dim)?;
    let row_bytes = dim * 4;
    let need = n
        .checked_mul(row_bytes)
        .and_then(|b| b.checked_add(offset))
        .ok_or_else(|| bad_data("dataset size overflows"))?;
    let mut file = File::open(input)?;
    let have = file.metadata()?.len();
    if have < need as u64 {
        return Err(bad_data(format!(
            "truncated input: {need} bytes needed, {have} present"
        )));
    }
    file.seek(SeekFrom::Start(offset as u64))?;
    let mut reader = BufReader::with_capacity((need - offset).min(1 << 20), file);
    let mut next = |row: &mut [u8]| reader.read_exact(row);
    with_new_store(output, opts, |conn| {
        load(conn, name, n, dim, opts, &mut next)
    })
}

/// [`build_index`] over rows already in memory, row-major.
///
/// # Errors
///
/// As [`build_index`], or `vectors.len() != n * dim`.
pub fn build_index_from(
    vectors: &[f32],
    n: usize,
    dim: usize,
    output: &Path,
    name: &str,
    opts: &BuildOptions,
) -> io::Result<BuildStats> {
    check_index_name(name)?;
    check_shape(n, dim)?;
    if n.checked_mul(dim) != Some(vectors.len()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("expected {n} x {dim} f32 values, got {}", vectors.len()),
        ));
    }
    let mut rows = vectors.chunks_exact(dim);
    let mut next = |row: &mut [u8]| {
        let src = rows
            .next()
            .ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof))?;
        for (dst, x) in row.as_chunks_mut::<4>().0.iter_mut().zip(src) {
            dst.copy_from_slice(&x.to_le_bytes());
        }
        Ok(())
    };
    with_new_store(output, opts, |conn| {
        load(conn, name, n, dim, opts, &mut next)
    })
}

fn check_shape(n: usize, dim: usize) -> io::Result<()> {
    if n == 0 || dim == 0 {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty dataset"));
    }
    if u32::try_from(dim).is_err() || u64::try_from(n).is_err() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "dataset shape out of range",
        ));
    }
    Ok(())
}

/// Run `work` against a private writable server on `output`, then stop it.
/// `output` must be absent or empty; on any failure it is left empty.
fn with_new_store(
    output: &Path,
    opts: &BuildOptions,
    work: impl FnOnce(&mut Conn) -> io::Result<(String, u64, usize, usize)>,
) -> io::Result<BuildStats> {
    match std::fs::read_dir(output) {
        Ok(mut entries) => {
            if entries.next().is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!(
                        "{} is not empty: build writes only into a new directory",
                        output.display()
                    ),
                ));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => std::fs::create_dir_all(output)?,
        Err(e) => return Err(e),
    }
    let run = || -> io::Result<BuildStats> {
        let server = Server::start(&opts.server, output, false)?;
        let (kind, bytes_disk, n, dim) = work(&mut server.connect()?)?;
        server.stop()?;
        Ok(BuildStats {
            n,
            dim,
            kind,
            bytes_disk,
        })
    };
    run().inspect_err(|_| empty_dir(output))
}

/// Remove what is inside `dir`, keeping `dir`: it was empty before.
fn empty_dir(dir: &Path) {
    if let Ok(entries) = std::fs::read_dir(dir) {
        for e in entries.flatten() {
            let p = e.path();
            let _ = if e.file_type().is_ok_and(|t| t.is_dir()) {
                std::fs::remove_dir_all(&p)
            } else {
                std::fs::remove_file(&p)
            };
        }
    }
}

fn load(
    conn: &mut Conn,
    name: &str,
    n: usize,
    dim: usize,
    opts: &BuildOptions,
    next_row: &mut dyn FnMut(&mut [u8]) -> io::Result<()>,
) -> io::Result<(String, u64, usize, usize)> {
    let row_bytes = dim * 4;
    let dim_s = dim.to_string();
    let mut create = vec![
        "SKEG.VINDEX.CREATE".to_owned(),
        name.to_owned(),
        dim_s.clone(),
    ];
    if let Some(kind) = &opts.kind {
        create.extend(["KIND".to_owned(), kind.clone()]);
    }
    create.extend(["BACKEND".to_owned(), "disk".to_owned()]);
    if let Some(l) = opts.l {
        create.extend(["L".to_owned(), l.to_string()]);
    }
    conn.ok("SKEG.VINDEX.CREATE", &create)?;
    let batch = (MAX_BATCH_BYTES / row_bytes).clamp(1, MAX_BATCH_ROWS);
    let mut done = 0usize;
    while done < n {
        let take = batch.min(n - done);
        let mut args: Vec<Vec<u8>> = Vec::with_capacity(2 + take * 3);
        args.push(b"SKEG.VMSET".to_vec());
        args.push(name.as_bytes().to_vec());
        for i in done..done + take {
            let mut row = vec![0u8; row_bytes];
            next_row(&mut row)
                .map_err(|e| io::Error::new(e.kind(), format!("reading row {i}: {e}")))?;
            if let Some(j) = row
                .as_chunks::<4>()
                .0
                .iter()
                .position(|c| !f32::from_le_bytes(*c).is_finite())
            {
                return Err(bad_data(format!(
                    "row {i}, column {j}: not a finite number"
                )));
            }
            args.push(i.to_string().into_bytes());
            args.push(row);
            args.push(Vec::new());
        }
        let reply = conn.ok("SKEG.VMSET", &args)?;
        check_items(&reply, done, take)?;
        done += take;
    }
    conn.ok(
        "SKEG.VINDEX.CONSOLIDATE",
        &[b"SKEG.VINDEX.CONSOLIDATE".as_slice(), name.as_bytes()],
    )?;
    let info = conn.ok(
        "SKEG.VINDEX.INFO",
        &[b"SKEG.VINDEX.INFO".as_slice(), name.as_bytes()],
    )?;
    let count = resp::field(&info, "count")
        .map(resp::text)
        .unwrap_or_default();
    let got_dim = resp::field(&info, "dim")
        .map(resp::text)
        .unwrap_or_default();
    if count != n.to_string() || got_dim != dim_s {
        return Err(io::Error::other(format!(
            "the server reports count={count} dim={got_dim} after loading {n} rows of dim {dim}"
        )));
    }
    let kind = resp::field(&info, "kind")
        .map(resp::text)
        .unwrap_or_default();
    let bytes_disk = resp::text(resp::field(&info, "bytes_disk").unwrap_or(&Frame::Null))
        .parse()
        .unwrap_or(0);
    Ok((kind, bytes_disk, n, dim))
}

/// Every item of a `SKEG.VMSET` reply must be `OK`.
fn check_items(reply: &Frame, first_row: usize, sent: usize) -> io::Result<()> {
    let items = match reply {
        Frame::Array(items) if items.len() == sent => items,
        _ => {
            return Err(io::Error::other(format!(
                "SKEG.VMSET: {sent} rows sent, reply {reply:?}"
            )));
        }
    };
    for (i, item) in items.iter().enumerate() {
        if resp::text(item) != "OK" {
            return Err(io::Error::other(format!(
                "SKEG.VMSET: row {} refused: {item:?}",
                first_row + i
            )));
        }
    }
    Ok(())
}

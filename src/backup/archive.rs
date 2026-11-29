//! The tar+zstd stream: verification without extraction, and writing.

use std::cell::Cell;
use std::io::{self, BufReader, Read, Write};
use std::rc::Rc;

use sha2::{Digest, Sha256};

use super::manifest::Item;
use super::{BackupError, DirEntry, FileEntry, Limits, MANIFEST_NAME, Manifest};

const BLOCK: u64 = 512;
/// Tar record size; zero padding after the end marker may reach the end of
/// the record that holds it, and no further.
const RECORD: u64 = 20 * BLOCK;
const REGULAR: u8 = b'0';
const DIRECTORY: u8 = b'5';
const GNU_LONGNAME: u8 = b'L';
const LONGNAME_HEADER: &[u8] = b"././@LongLink";
const NAME_FIELD: usize = 100;
const MANIFEST_MODE: u32 = 0o644;
const ZSTD_LEVEL: i32 = 3;
/// Largest zstd window the verifier accepts (128 MiB, the library default).
const ZSTD_WINDOW_LOG_MAX: u32 = 27;
const CHUNK: usize = 64 * 1024;

/// A bundle whose every entry was checked against its manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedManifest {
    pub manifest: Manifest,
    /// Lowercase hex SHA-256 of the compressed bundle bytes.
    pub bundle_sha256: String,
    /// Length of the compressed bundle.
    pub bundle_bytes: u64,
    pub files_verified: u64,
    pub dirs_verified: u64,
    pub data_bytes_verified: u64,
}

/// End-of-input observations shared between the stream layers, used to tell
/// truncation from corruption and the caller's I/O errors from both.
#[derive(Default)]
struct Flags {
    input_error: Cell<bool>,
    decoded_eof: Cell<bool>,
}

/// The caller's reader, hashed and counted as it is consumed.
struct Input<R> {
    inner: R,
    hasher: Sha256,
    bytes: u64,
    flags: Rc<Flags>,
}

impl<R: Read> Read for Input<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self
            .inner
            .read(buf)
            .inspect_err(|_| self.flags.input_error.set(true))?;
        self.hasher.update(&buf[..n]);
        self.bytes += n as u64;
        Ok(n)
    }
}

/// The decompressed tar stream, with its position.
struct Decoded<D> {
    inner: D,
    pos: u64,
    flags: Rc<Flags>,
}

impl<D: Read> Read for Decoded<D> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n == 0 && !buf.is_empty() {
            self.flags.decoded_eof.set(true);
        }
        self.pos += n as u64;
        Ok(n)
    }
}

fn classify(e: io::Error, flags: &Flags) -> BackupError {
    if flags.input_error.get() {
        BackupError::Io(e)
    } else if e.kind() == io::ErrorKind::UnexpectedEof || flags.decoded_eof.get() {
        BackupError::Truncated
    } else {
        BackupError::Corrupt(e.to_string())
    }
}

#[derive(Default)]
struct Walk {
    manifest: Option<Manifest>,
    items: Vec<Item>,
    next: usize,
    files: u64,
    dirs: u64,
    bytes: u64,
}

/// Where [`extract`] puts each verified entry.
pub trait Sink {
    /// The first entry: the manifest, before any other entry.
    ///
    /// # Errors
    ///
    /// Refuses the bundle.
    fn manifest(&mut self, manifest: &Manifest) -> io::Result<()>;
    /// A declared directory, its parent already delivered.
    ///
    /// # Errors
    ///
    /// Stops the extraction.
    fn dir(&mut self, dir: &DirEntry) -> io::Result<()>;
    /// Where to write a declared file's bytes. They are delivered as read,
    /// before their digest is known: nothing extracted may be trusted until
    /// [`extract`] returns `Ok`.
    ///
    /// # Errors
    ///
    /// Stops the extraction.
    fn file(&mut self, file: &FileEntry) -> io::Result<Box<dyn Write + '_>>;
}

struct Discard;

impl Sink for Discard {
    fn manifest(&mut self, _: &Manifest) -> io::Result<()> {
        Ok(())
    }
    fn dir(&mut self, _: &DirEntry) -> io::Result<()> {
        Ok(())
    }
    fn file(&mut self, _: &FileEntry) -> io::Result<Box<dyn Write + '_>> {
        Ok(Box::new(io::sink()))
    }
}

/// Verify a bundle read from `reader`, without writing anything.
///
/// # Errors
///
/// Any [`BackupError`] describing the first violation found.
pub fn verify<R: Read>(reader: R, limits: &Limits) -> Result<VerifiedManifest, BackupError> {
    extract(reader, limits, &mut Discard)
}

/// [`verify`], delivering each entry to `sink` as it is checked.
///
/// # Errors
///
/// As [`verify`], or the sink's error as [`BackupError::Io`].
pub fn extract<R: Read>(
    reader: R,
    limits: &Limits,
    sink: &mut dyn Sink,
) -> Result<VerifiedManifest, BackupError> {
    let flags = Rc::new(Flags::default());
    let input = Input {
        inner: reader,
        hasher: Sha256::new(),
        bytes: 0,
        flags: Rc::clone(&flags),
    };
    let mut decoder = zstd::stream::read::Decoder::with_buffer(BufReader::new(input))
        .map_err(|e| classify(e, &flags))?
        .single_frame();
    decoder
        .window_log_max(ZSTD_WINDOW_LOG_MAX)
        .map_err(|e| classify(e, &flags))?;
    let mut archive = tar::Archive::new(Decoded {
        inner: decoder,
        pos: 0,
        flags: Rc::clone(&flags),
    });

    let walk = walk(&mut archive, limits, &flags, sink)?;
    let mut decoded = archive.into_inner();
    check_end_of_archive(&mut decoded, &flags)?;

    let manifest = walk.manifest.ok_or(BackupError::ManifestNotFirst)?;
    if let Some(item) = walk.items.get(walk.next) {
        return Err(BackupError::MissingEntry(item.path(&manifest).to_string()));
    }

    let mut rest = decoded.inner.finish();
    let mut probe = [0u8; 1];
    if rest.read(&mut probe).map_err(|e| classify(e, &flags))? != 0 {
        return Err(BackupError::TrailingData);
    }
    let input = rest.into_inner();
    Ok(VerifiedManifest {
        manifest,
        bundle_sha256: hex(&input.hasher.finalize()),
        bundle_bytes: input.bytes,
        files_verified: walk.files,
        dirs_verified: walk.dirs,
        data_bytes_verified: walk.bytes,
    })
}

fn walk<R: Read>(
    archive: &mut tar::Archive<R>,
    limits: &Limits,
    flags: &Flags,
    sink: &mut dyn Sink,
) -> Result<Walk, BackupError> {
    let mut w = Walk::default();
    let mut long_name: Option<Vec<u8>> = None;
    let mut buf = vec![0u8; CHUNK];
    let entries = archive.entries().map_err(|e| classify(e, flags))?;
    for entry in entries.raw(true) {
        let mut entry = entry.map_err(|e| classify(e, flags))?;
        let header = entry.header();
        let Some(gnu) = header.as_gnu() else {
            return Err(BackupError::UnsupportedHeader);
        };
        let name = name_field(&gnu.name)?;
        let kind = header.entry_type().as_byte();
        let size = header.entry_size().map_err(|e| classify(e, flags))?;
        let mode = header.mode().map_err(|e| classify(e, flags))?;

        if kind == GNU_LONGNAME {
            if long_name.is_some() {
                return Err(BackupError::Corrupt("two long names for one member".into()));
            }
            long_name = Some(read_long_name(&mut entry, size, limits, flags)?);
            continue;
        }
        if kind != REGULAR && kind != DIRECTORY {
            return Err(BackupError::UnsupportedEntryType {
                path: String::from_utf8_lossy(&name).into_owned(),
                kind,
            });
        }
        let path = match long_name.take() {
            Some(long) => {
                if name != long[..long.len().min(NAME_FIELD)] {
                    return Err(BackupError::Corrupt(
                        "long name disagrees with its header".into(),
                    ));
                }
                long
            }
            None => name,
        };

        let Some(manifest) = &w.manifest else {
            if kind != REGULAR || path != MANIFEST_NAME.as_bytes() {
                return Err(BackupError::ManifestNotFirst);
            }
            let manifest = read_manifest(&mut entry, size, limits, flags)?;
            sink.manifest(&manifest).map_err(BackupError::Io)?;
            w.items = manifest.ordered();
            w.manifest = Some(manifest);
            continue;
        };

        let lossy = || String::from_utf8_lossy(&path).into_owned();
        let Some(&item) = w.items.get(w.next) else {
            return Err(BackupError::UnexpectedEntry(lossy()));
        };
        let expected = item.path(manifest);
        if path != expected.as_bytes() {
            if path.as_slice() > expected.as_bytes() {
                return Err(BackupError::MissingEntry(expected.to_string()));
            }
            return Err(BackupError::UnexpectedEntry(lossy()));
        }
        match item {
            Item::Dir(i) => {
                if kind != DIRECTORY {
                    return Err(BackupError::KindMismatch(expected.to_string()));
                }
                if mode != manifest.dirs[i].mode {
                    return Err(BackupError::ModeMismatch(expected.to_string()));
                }
                if size != 0 {
                    return Err(BackupError::SizeMismatch {
                        path: expected.to_string(),
                        declared: 0,
                        actual: size,
                    });
                }
                sink.dir(&manifest.dirs[i]).map_err(BackupError::Io)?;
                w.dirs += 1;
            }
            Item::File(i) => {
                let declared = &manifest.files[i];
                if kind != REGULAR {
                    return Err(BackupError::KindMismatch(expected.to_string()));
                }
                if mode != declared.mode {
                    return Err(BackupError::ModeMismatch(expected.to_string()));
                }
                if size != declared.size {
                    return Err(BackupError::SizeMismatch {
                        path: expected.to_string(),
                        declared: declared.size,
                        actual: size,
                    });
                }
                let mut out = sink.file(declared).map_err(BackupError::Io)?;
                let digest = hash_entry(&mut entry, size, &mut buf, flags, &mut out)?;
                out.flush().map_err(BackupError::Io)?;
                drop(out);
                if digest != declared.sha256 {
                    return Err(BackupError::HashMismatch(expected.to_string()));
                }
                w.files += 1;
                w.bytes = w.bytes.checked_add(size).ok_or(BackupError::SizeOverflow)?;
            }
        }
        w.next += 1;
    }
    if long_name.is_some() {
        return Err(BackupError::Corrupt(
            "long name with no member after it".into(),
        ));
    }
    Ok(w)
}

/// The NUL-terminated name field; bytes after the terminator must be zero.
fn name_field(field: &[u8]) -> Result<Vec<u8>, BackupError> {
    let end = name_end(field)
        .ok_or_else(|| BackupError::Corrupt("bytes after the end of a name".into()))?;
    Ok(field[..end].to_vec())
}

/// Length of the name in `field`, or `None` if a non-zero byte follows its
/// terminator.
pub(crate) fn name_end(field: &[u8]) -> Option<usize> {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    if field[end..].iter().any(|&b| b != 0) {
        return None;
    }
    Some(end)
}

fn read_long_name<R: Read>(
    entry: &mut R,
    size: u64,
    limits: &Limits,
    flags: &Flags,
) -> Result<Vec<u8>, BackupError> {
    check_long_name_size(size, limits.max_path_bytes())?;
    long_name(read_exact_entry(entry, size, flags)?)
}

/// Refuse a long-name member larger than a path of `limit` bytes, before
/// anything is read or allocated. The stored name carries one terminating
/// NUL.
pub(crate) fn check_long_name_size(size: u64, limit: usize) -> Result<(), BackupError> {
    if size > limit as u64 + 1 {
        return Err(BackupError::PathTooLong {
            len: usize::try_from(size - 1).unwrap_or(usize::MAX),
            limit,
        });
    }
    Ok(())
}

/// The name stored in a long-name member: non-empty, then exactly one NUL.
fn long_name(mut stored: Vec<u8>) -> Result<Vec<u8>, BackupError> {
    if !long_name_well_formed(&stored) {
        return Err(BackupError::Corrupt("malformed long name".into()));
    }
    stored.pop();
    Ok(stored)
}

pub(crate) fn long_name_well_formed(stored: &[u8]) -> bool {
    match stored.split_last() {
        Some((0, name)) => !name.is_empty() && name.iter().all(|&b| b != 0),
        _ => false,
    }
}

fn read_manifest<R: Read>(
    entry: &mut R,
    size: u64,
    limits: &Limits,
    flags: &Flags,
) -> Result<Manifest, BackupError> {
    if size > limits.max_manifest_bytes() {
        return Err(BackupError::ManifestTooLarge {
            size,
            limit: limits.max_manifest_bytes(),
        });
    }
    let bytes = read_exact_entry(entry, size, flags)?;
    Manifest::parse(&bytes, limits)
}

/// Read an entry already bounded by a limit into memory.
fn read_exact_entry<R: Read>(
    entry: &mut R,
    size: u64,
    flags: &Flags,
) -> Result<Vec<u8>, BackupError> {
    let len = usize::try_from(size).map_err(|_| BackupError::SizeOverflow)?;
    let mut bytes = Vec::with_capacity(len);
    entry
        .take(size)
        .read_to_end(&mut bytes)
        .map_err(|e| classify(e, flags))?;
    if bytes.len() != len {
        return Err(BackupError::Truncated);
    }
    Ok(bytes)
}

fn hash_entry<R: Read>(
    entry: &mut R,
    size: u64,
    buf: &mut [u8],
    flags: &Flags,
    out: &mut dyn Write,
) -> Result<String, BackupError> {
    let mut hasher = Sha256::new();
    let mut seen = 0u64;
    loop {
        let n = entry.read(buf).map_err(|e| classify(e, flags))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        out.write_all(&buf[..n]).map_err(BackupError::Io)?;
        seen = seen
            .checked_add(n as u64)
            .ok_or(BackupError::SizeOverflow)?;
    }
    if seen != size {
        return Err(BackupError::Truncated);
    }
    Ok(hex(&hasher.finalize()))
}

/// After the first zero block: one more zero block, then zero padding up to
/// the end of that record at most, then the end of the decoded stream.
fn check_end_of_archive<D: Read>(
    decoded: &mut Decoded<D>,
    flags: &Flags,
) -> Result<(), BackupError> {
    let second_end = decoded
        .pos
        .checked_add(BLOCK)
        .ok_or(BackupError::SizeOverflow)?;
    let record_end = second_end
        .checked_next_multiple_of(RECORD)
        .ok_or(BackupError::SizeOverflow)?;
    let start = decoded.pos;
    let mut buf = [0u8; 4096];
    loop {
        let n = decoded.read(&mut buf).map_err(|e| classify(e, flags))?;
        if n == 0 {
            break;
        }
        if buf[..n].iter().any(|&b| b != 0) || decoded.pos > record_end {
            return Err(BackupError::TrailingData);
        }
    }
    let tail = decoded.pos - start;
    if tail < BLOCK {
        return Err(BackupError::Truncated);
    }
    if !tail.is_multiple_of(BLOCK) {
        return Err(BackupError::TrailingData);
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// Write a bundle for `manifest` to `out`, reading each file through `open`.
///
/// # Errors
///
/// Validation errors for the manifest, [`BackupError::SourceMismatch`] when
/// a source differs from its declared size or digest, or I/O errors. On error
/// the bytes already written to `out` are not a valid bundle.
pub fn write_bundle<W, F, R>(
    out: W,
    manifest: &Manifest,
    limits: &Limits,
    mut open: F,
) -> Result<W, BackupError>
where
    W: Write,
    F: FnMut(&FileEntry) -> io::Result<R>,
    R: Read,
{
    let json = manifest.to_json(limits)?;
    let mut enc = zstd::stream::write::Encoder::new(out, ZSTD_LEVEL).map_err(BackupError::Io)?;
    enc.include_checksum(true).map_err(BackupError::Io)?;

    write_header(
        &mut enc,
        MANIFEST_NAME.as_bytes(),
        REGULAR,
        MANIFEST_MODE,
        json.len() as u64,
    )?;
    write_padded(&mut enc, &json)?;
    for item in manifest.ordered() {
        match item {
            Item::Dir(i) => {
                let d = &manifest.dirs[i];
                write_header(&mut enc, d.path.as_bytes(), DIRECTORY, d.mode, 0)?;
            }
            Item::File(i) => {
                let f = &manifest.files[i];
                let source = open(f).map_err(BackupError::Io)?;
                write_header(&mut enc, f.path.as_bytes(), REGULAR, f.mode, f.size)?;
                copy_file(&mut enc, source, f)?;
            }
        }
    }
    enc.write_all(&[0u8; 2 * BLOCK as usize])
        .map_err(BackupError::Io)?;
    enc.finish().map_err(BackupError::Io)
}

fn write_header<W: Write>(
    out: &mut W,
    path: &[u8],
    kind: u8,
    mode: u32,
    size: u64,
) -> Result<(), BackupError> {
    if path.len() > NAME_FIELD {
        let mut long = path.to_vec();
        long.push(0);
        out.write_all(
            header(
                LONGNAME_HEADER,
                GNU_LONGNAME,
                MANIFEST_MODE,
                long.len() as u64,
            )
            .as_bytes(),
        )
        .map_err(BackupError::Io)?;
        write_padded(out, &long)?;
    }
    out.write_all(header(path, kind, mode, size).as_bytes())
        .map_err(BackupError::Io)
}

fn header(name: &[u8], kind: u8, mode: u32, size: u64) -> tar::Header {
    let mut h = tar::Header::new_gnu();
    if let Some(gnu) = h.as_gnu_mut() {
        let n = name.len().min(NAME_FIELD);
        gnu.name[..n].copy_from_slice(&name[..n]);
    }
    h.set_entry_type(tar::EntryType::new(kind));
    h.set_mode(mode);
    h.set_uid(0);
    h.set_gid(0);
    h.set_mtime(0);
    h.set_size(size);
    h.set_cksum();
    h
}

fn write_padded<W: Write>(out: &mut W, data: &[u8]) -> Result<(), BackupError> {
    out.write_all(data).map_err(BackupError::Io)?;
    pad(out, data.len() as u64)
}

fn pad<W: Write>(out: &mut W, len: u64) -> Result<(), BackupError> {
    let rem = (len % BLOCK) as usize;
    if rem != 0 {
        out.write_all(&[0u8; BLOCK as usize][rem..])
            .map_err(BackupError::Io)?;
    }
    Ok(())
}

/// Stream exactly `f.size` bytes from `source`, refusing a source that is
/// shorter, longer or has another digest.
fn copy_file<W: Write, R: Read>(out: &mut W, source: R, f: &FileEntry) -> Result<(), BackupError> {
    let mismatch = |reason| BackupError::SourceMismatch {
        path: f.path.clone(),
        reason,
    };
    let mut limited = source.take(f.size);
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; CHUNK];
    let mut seen = 0u64;
    loop {
        let n = limited.read(&mut buf).map_err(BackupError::Io)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        out.write_all(&buf[..n]).map_err(BackupError::Io)?;
        seen += n as u64;
    }
    if seen != f.size {
        return Err(mismatch("shorter than declared"));
    }
    let mut extra = [0u8; 1];
    if limited
        .into_inner()
        .read(&mut extra)
        .map_err(BackupError::Io)?
        != 0
    {
        return Err(mismatch("longer than declared"));
    }
    if hex(&hasher.finalize()) != f.sha256 {
        return Err(mismatch("digest differs"));
    }
    pad(out, f.size)
}

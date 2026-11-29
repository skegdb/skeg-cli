//! Shared builders for backup bundle tests: a valid reference bundle and a
//! raw tar writer that can express entries the library writer refuses.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::io::Write;

use sha2::{Digest, Sha256};
use skeg_cli::backup::{
    self, DirEntry, FileEntry, Limits, Manifest, Platform, Scope, ServerIdentity,
};

pub fn sha_hex(bytes: &[u8]) -> String {
    let d = Sha256::digest(bytes);
    d.iter().map(|b| format!("{b:02x}")).collect()
}

/// A manifest plus the bytes of every declared file.
#[derive(Clone)]
pub struct Fixture {
    pub manifest: Manifest,
    pub contents: BTreeMap<String, Vec<u8>>,
}

impl Fixture {
    /// One shard, full scope, auth store with quotas.
    pub fn standard() -> Self {
        let mut f = Self::empty(Scope::Full, 1);
        f.add_dir("auth", 0o700);
        f.add_dir("data", 0o755);
        f.add_dir("data/shard-0", 0o755);
        f.add_file("auth/auth.kdb", 0o600, b"auth-store-bytes".to_vec());
        f.add_file("auth/auth.kdb.quotas", 0o600, b"quota-bytes".to_vec());
        f.add_file(
            "data/shard-0/vectors.bin",
            0o644,
            (0..1000u32).map(|i| (i % 251) as u8).collect(),
        );
        f.add_file(
            "data/shard-0/vindexes.registry",
            0o644,
            b"\x00\x00\x00\x00".to_vec(),
        );
        f
    }

    /// One shard, data-only scope.
    pub fn data_only() -> Self {
        let mut f = Self::empty(Scope::DataOnly, 1);
        f.add_dir("data", 0o755);
        f.add_dir("data/shard-0", 0o755);
        f.add_file("data/shard-0/vindexes.registry", 0o644, b"reg".to_vec());
        f
    }

    pub fn empty(scope: Scope, shards: u32) -> Self {
        Self {
            manifest: Manifest {
                schema: backup::SCHEMA.to_string(),
                created_unix_secs: 1_790_000_000,
                platform: Platform {
                    os: "linux".into(),
                    arch: "x86_64".into(),
                },
                server: ServerIdentity {
                    version: "0.8.0".into(),
                    sha256: sha_hex(b"server-binary"),
                },
                source_sha: Some("0123456789abcdef0123456789abcdef01234567".into()),
                shards,
                scope,
                dirs: Vec::new(),
                files: Vec::new(),
            },
            contents: BTreeMap::new(),
        }
    }

    pub fn add_dir(&mut self, path: &str, mode: u32) {
        self.manifest.dirs.push(DirEntry {
            path: path.into(),
            mode,
        });
        self.manifest.dirs.sort_by(|a, b| a.path.cmp(&b.path));
    }

    pub fn add_file(&mut self, path: &str, mode: u32, bytes: Vec<u8>) {
        self.manifest.files.push(FileEntry {
            path: path.into(),
            size: bytes.len() as u64,
            mode,
            sha256: sha_hex(&bytes),
        });
        self.manifest.files.sort_by(|a, b| a.path.cmp(&b.path));
        self.contents.insert(path.into(), bytes);
    }

    /// The bundle produced by the library writer.
    pub fn bundle(&self) -> Vec<u8> {
        self.try_bundle(&Limits::default())
            .expect("writer accepts fixture")
    }

    pub fn try_bundle(&self, limits: &Limits) -> Result<Vec<u8>, backup::BackupError> {
        backup::write_bundle(Vec::new(), &self.manifest, limits, |f: &FileEntry| {
            Ok(std::io::Cursor::new(self.contents[&f.path].clone()))
        })
    }

    /// Manifest as a JSON value, for edits the typed manifest cannot hold.
    pub fn manifest_value(&self) -> serde_json::Value {
        serde_json::to_value(&self.manifest).unwrap()
    }

    /// Canonical entries (manifest excluded), in archive order.
    pub fn entries(&self) -> Vec<(String, Option<Vec<u8>>, u32)> {
        let mut all: Vec<(String, Option<Vec<u8>>, u32)> = self
            .manifest
            .dirs
            .iter()
            .map(|d| (d.path.clone(), None, d.mode))
            .chain(
                self.manifest
                    .files
                    .iter()
                    .map(|f| (f.path.clone(), Some(self.contents[&f.path].clone()), f.mode)),
            )
            .collect();
        all.sort_by(|a, b| a.0.cmp(&b.0));
        all
    }

    /// A raw tar with this fixture's entries after the given manifest bytes.
    pub fn raw_tar_with_manifest(&self, manifest_json: &[u8]) -> RawTar {
        let mut t = RawTar::new();
        t.file("manifest.json", 0o644, manifest_json);
        for (path, data, mode) in self.entries() {
            match data {
                None => t.dir(&path, mode),
                Some(d) => t.file(&path, mode, &d),
            };
        }
        t
    }
}

pub const REGULAR: u8 = b'0';
pub const HARDLINK: u8 = b'1';
pub const SYMLINK: u8 = b'2';
pub const CHAR_DEV: u8 = b'3';
pub const BLOCK_DEV: u8 = b'4';
pub const DIRECTORY: u8 = b'5';
pub const FIFO: u8 = b'6';
pub const PAX_LOCAL: u8 = b'x';
pub const GNU_LONGNAME: u8 = b'L';

/// Tar writer with no validation: every header field is the caller's.
#[derive(Default)]
pub struct RawTar {
    pub bytes: Vec<u8>,
}

impl RawTar {
    pub fn new() -> Self {
        Self::default()
    }

    /// A GNU header with `name` written raw into the 100-byte name field
    /// (truncated), declared `size`, followed by `data` padded to 512.
    pub fn header(
        &mut self,
        name: &[u8],
        kind: u8,
        mode: u32,
        size: u64,
        data: &[u8],
    ) -> &mut Self {
        let mut h = tar::Header::new_gnu();
        {
            let gnu = h.as_gnu_mut().unwrap();
            let n = name.len().min(100);
            gnu.name[..n].copy_from_slice(&name[..n]);
        }
        h.set_entry_type(tar::EntryType::new(kind));
        h.set_mode(mode);
        h.set_uid(0);
        h.set_gid(0);
        h.set_mtime(0);
        h.set_size(size);
        if kind == SYMLINK || kind == HARDLINK {
            h.set_link_name("data/target").unwrap();
        }
        h.set_cksum();
        self.bytes.extend_from_slice(h.as_bytes());
        self.data(data)
    }

    /// Append `data` padded to a 512-byte block.
    pub fn data(&mut self, data: &[u8]) -> &mut Self {
        self.bytes.extend_from_slice(data);
        let pad = (512 - data.len() % 512) % 512;
        self.bytes.extend(std::iter::repeat_n(0u8, pad));
        self
    }

    pub fn longname(&mut self, path: &[u8]) -> &mut Self {
        let mut d = path.to_vec();
        d.push(0);
        self.header(b"././@LongLink", GNU_LONGNAME, 0o644, d.len() as u64, &d)
    }

    /// An entry for `path`, preceded by a long-name entry when needed.
    pub fn entry(&mut self, path: &[u8], kind: u8, mode: u32, data: &[u8]) -> &mut Self {
        if path.len() > 100 {
            self.longname(path);
        }
        self.header(path, kind, mode, data.len() as u64, data)
    }

    pub fn file(&mut self, path: &str, mode: u32, data: &[u8]) -> &mut Self {
        self.entry(path.as_bytes(), REGULAR, mode, data)
    }

    pub fn dir(&mut self, path: &str, mode: u32) -> &mut Self {
        self.entry(path.as_bytes(), DIRECTORY, mode, &[])
    }

    /// The two zero blocks that end an archive.
    pub fn end(&mut self) -> &mut Self {
        self.bytes.extend(std::iter::repeat_n(0u8, 1024));
        self
    }

    pub fn zst(&self) -> Vec<u8> {
        zst(&self.bytes)
    }
}

/// One zstd frame with content checksum.
pub fn zst(bytes: &[u8]) -> Vec<u8> {
    let mut e = zstd::stream::write::Encoder::new(Vec::new(), 3).unwrap();
    e.include_checksum(true).unwrap();
    e.write_all(bytes).unwrap();
    e.finish().unwrap()
}

pub fn unzst(bytes: &[u8]) -> Vec<u8> {
    zstd::stream::decode_all(bytes).unwrap()
}

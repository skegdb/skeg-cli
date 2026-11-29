//! Writes the seed inputs of every fuzz target under `seeds/<target>/`,
//! produced by the library writer so each seed is a valid input.
//!
//! Run from `fuzz/`: `cargo run --bin make_seeds`.

use std::fmt::Write as _;
use std::io::Cursor;
use std::path::Path;

use sha2::{Digest, Sha256};
use skeg_cli::backup::{
    DirEntry, FileEntry, Limits, Manifest, Platform, SCHEMA, Scope, ServerIdentity, write_bundle,
};

fn sha(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .fold(String::new(), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

struct Spec {
    manifest: Manifest,
    contents: Vec<(String, Vec<u8>)>,
}

impl Spec {
    fn new(scope: Scope, shards: u32) -> Self {
        Self {
            manifest: Manifest {
                schema: SCHEMA.to_string(),
                created_unix_secs: 1_790_000_000,
                platform: Platform {
                    os: "linux".into(),
                    arch: "aarch64".into(),
                },
                server: ServerIdentity {
                    version: "0.8.0".into(),
                    sha256: sha(b"server"),
                },
                source_sha: Some(sha(b"source")[..40].to_string()),
                shards,
                scope,
                dirs: Vec::new(),
                files: Vec::new(),
            },
            contents: Vec::new(),
        }
    }

    fn dir(mut self, path: &str, mode: u32) -> Self {
        self.manifest.dirs.push(DirEntry {
            path: path.into(),
            mode,
        });
        self.manifest.dirs.sort_by(|a, b| a.path.cmp(&b.path));
        self
    }

    fn file(mut self, path: &str, mode: u32, bytes: &[u8]) -> Self {
        self.manifest.files.push(FileEntry {
            path: path.into(),
            size: bytes.len() as u64,
            mode,
            sha256: sha(bytes),
        });
        self.manifest.files.sort_by(|a, b| a.path.cmp(&b.path));
        self.contents.push((path.into(), bytes.to_vec()));
        self
    }

    fn bundle(&self) -> Vec<u8> {
        write_bundle(Vec::new(), &self.manifest, &Limits::default(), |f| {
            let (_, bytes) = self.contents.iter().find(|(p, _)| *p == f.path).unwrap();
            Ok(Cursor::new(bytes.clone()))
        })
        .expect("valid seed")
    }
}

fn specs() -> Vec<Spec> {
    let long = format!("data/shard-0/{}", "l".repeat(110));
    vec![
        Spec::new(Scope::Full, 1)
            .dir("auth", 0o700)
            .dir("data", 0o755)
            .dir("data/shard-0", 0o755)
            .file("auth/auth.kdb", 0o600, b"store")
            .file("auth/auth.kdb.quotas", 0o600, b"quotas")
            .file("data/shard-0/vindexes.registry", 0o644, b"\0\0\0\0")
            .file(&long, 0o644, &[7u8; 700]),
        Spec::new(Scope::DataOnly, 1)
            .dir("data", 0o755)
            .dir("data/shard-0", 0o755)
            .file("data/shard-0/vectors.bin", 0o644, b"0123456789"),
        Spec::new(Scope::DataOnly, 2)
            .dir("data", 0o755)
            .dir("data/shard-0", 0o750)
            .dir("data/shard-0/vindex-a", 0o750)
            .dir("data/shard-1", 0o750)
            .file("data/shard-0/vindex-a/graph.vmn", 0o640, b"")
            .file("data/shard-1/wal", 0o600, b"w"),
    ]
}

fn write(dir: &Path, name: &str, bytes: &[u8]) {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join(name), bytes).unwrap();
}

fn main() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("seeds");
    for (i, s) in specs().iter().enumerate() {
        let bundle = s.bundle();
        let tar = zstd::stream::decode_all(&bundle[..]).unwrap();
        let json = s.manifest.to_json(&Limits::default()).unwrap();
        write(&root.join("verify_bundle"), &format!("bundle-{i}"), &bundle);
        write(&root.join("verify_tar"), &format!("tar-{i}"), &tar);
        write(
            &root.join("manifest_parse"),
            &format!("manifest-{i}"),
            &json,
        );
    }

    let argvs: &[&[&str]] = &[
        &[
            "auth",
            "init",
            "--store",
            "a.kdb",
            "--admin-user",
            "root",
            "--admin-tenant",
            "ops",
            "--password-file",
            "pw",
        ],
        &[
            "auth",
            "user",
            "create",
            "--store",
            "a.kdb",
            "--user",
            "u",
            "--tenant",
            "t",
            "--password-stdin",
            "--argon2-memory-kib",
            "65536",
        ],
        &["auth", "user", "list", "--store", "a.kdb", "--json"],
        &["auth", "user", "passwd", "--password", "hunter2"],
        &["build", "--input", "d.npy", "--output", "out", "--r", "8"],
        &["inspect", "dir"],
        &["stats", "127.0.0.1:6379"],
    ];
    for (i, a) in argvs.iter().enumerate() {
        let mut bytes = vec![0u8];
        bytes.extend(a.join("\0").into_bytes());
        write(&root.join("args_parse"), &format!("argv-{i}"), &bytes);
    }

    let dict = "{'descr': '<f4', 'fortran_order': False, 'shape': (2, 3), }";
    let pad = (64 - (10 + dict.len() + 1) % 64) % 64;
    let mut npy = vec![0u8];
    npy.extend(b"\x93NUMPY\x01\x00");
    npy.extend(u16::try_from(dict.len() + 1 + pad).unwrap().to_le_bytes());
    npy.extend(dict.as_bytes());
    npy.extend(std::iter::repeat_n(b' ', pad));
    npy.push(b'\n');
    npy.extend((0..6).flat_map(|i| (i as f32).to_le_bytes()));
    write(&root.join("input_header"), "npy", &npy);
    let mut fbin = vec![1u8];
    fbin.extend(2u32.to_le_bytes());
    fbin.extend(3u32.to_le_bytes());
    fbin.extend((0..6).flat_map(|i| (i as f32).to_le_bytes()));
    write(&root.join("input_header"), "fbin", &fbin);
}

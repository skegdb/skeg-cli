//! Shared proptest configuration and generators: valid backup fixtures of
//! arbitrary shape, and byte-level mutations of a buffer.

#![allow(dead_code)]

use std::collections::BTreeSet;

use proptest::prelude::*;
use proptest::sample::Index;
use proptest::test_runner::{Config, FileFailurePersistence};

use crate::backup_fixture::Fixture;
use skeg_cli::backup::Scope;

/// Cases per property in the default run.
pub const CASES: u32 = 256;
/// Cases per property in the `#[ignore]` long run.
pub const LONG_CASES: u32 = 8192;

/// A config with a fixed case count and regressions persisted under
/// `proptest-regressions/<file>.txt` at the crate root.
pub fn config(cases: u32, file: &'static str) -> Config {
    Config {
        cases,
        failure_persistence: Some(Box::new(FileFailurePersistence::Direct(file))),
        ..Config::default()
    }
}

/// A path component that is never `.`/`..` and never a shard name.
fn component() -> impl Strategy<Value = String> {
    prop_oneof![
        8 => "[a-r][a-z0-9._-]{0,11}",
        // Long enough to need a GNU long-name entry once joined.
        1 => "[a-r][a-z0-9]{95,130}",
    ]
}

/// A mode with owner bits only.
fn owner_mode() -> impl Strategy<Value = u32> {
    (0u32..=7).prop_map(|m| m << 6)
}

fn token() -> impl Strategy<Value = String> {
    "[A-Za-z0-9._+-]{1,16}"
}

fn hex(len: usize) -> impl Strategy<Value = String> {
    proptest::collection::vec(0u8..16, len)
        .prop_map(|v| v.iter().map(|d| format!("{d:x}")).collect())
}

#[derive(Clone, Debug)]
struct Plan {
    shards: u32,
    full: bool,
    quotas: bool,
    auth_dir_mode: u32,
    auth_modes: (u32, u32),
    dirs: Vec<(Index, String, u32)>,
    files: Vec<(Index, String, u32, Vec<u8>)>,
    created: u64,
    os: String,
    arch: String,
    version: String,
    server_sha: String,
    source_sha: Option<String>,
    root_modes: (u32, u32),
}

fn plan() -> impl Strategy<Value = Plan> {
    let ids = (
        1u32..=3,
        any::<bool>(),
        any::<bool>(),
        0u32..=0o777,
        (owner_mode(), owner_mode()),
        (0u32..=0o777, 0u32..=0o777),
    );
    let tree = (
        proptest::collection::vec((any::<Index>(), component(), 0u32..=0o777), 0..4),
        proptest::collection::vec(
            (
                any::<Index>(),
                component(),
                0u32..=0o777,
                proptest::collection::vec(any::<u8>(), 0..1200),
            ),
            0..5,
        ),
    );
    let meta = (
        any::<u64>(),
        token(),
        token(),
        token(),
        hex(64),
        prop_oneof![Just(None), hex(40).prop_map(Some), hex(64).prop_map(Some)],
    );
    (ids, tree, meta).prop_map(
        |(
            (shards, full, quotas, auth_dir_mode, auth_modes, root_modes),
            (dirs, files),
            (created, os, arch, version, server_sha, source_sha),
        )| Plan {
            shards,
            full,
            quotas,
            auth_dir_mode,
            auth_modes,
            dirs,
            files,
            created,
            os,
            arch,
            version,
            server_sha,
            source_sha,
            root_modes,
        },
    )
}

fn build(p: Plan) -> Fixture {
    let scope = if p.full { Scope::Full } else { Scope::DataOnly };
    let mut f = Fixture::empty(scope, p.shards);
    f.manifest.created_unix_secs = p.created;
    f.manifest.platform.os = p.os;
    f.manifest.platform.arch = p.arch;
    f.manifest.server.version = p.version;
    f.manifest.server.sha256 = p.server_sha;
    f.manifest.source_sha = p.source_sha;

    let mut taken = BTreeSet::new();
    let mut dirs = vec!["data".to_string()];
    f.add_dir("data", p.root_modes.0);
    for i in 0..p.shards {
        let d = format!("data/shard-{i}");
        f.add_dir(&d, p.root_modes.1);
        dirs.push(d);
    }
    taken.extend(dirs.iter().cloned());
    for (at, name, mode) in p.dirs {
        let path = format!("{}/{name}", dirs[at.index(dirs.len())]);
        if taken.insert(path.clone()) {
            f.add_dir(&path, mode);
            dirs.push(path);
        }
    }
    for (at, name, mode, bytes) in p.files {
        let path = format!("{}/{name}", dirs[at.index(dirs.len())]);
        if taken.insert(path.clone()) {
            f.add_file(&path, mode, bytes);
        }
    }
    if p.full {
        f.add_dir("auth", p.auth_dir_mode);
        f.add_file("auth/auth.kdb", p.auth_modes.0, b"store".to_vec());
        if p.quotas {
            f.add_file("auth/auth.kdb.quotas", p.auth_modes.1, b"quotas".to_vec());
        }
    }
    f
}

/// A generated fixture, printable in a counterexample.
#[derive(Clone)]
pub struct Fx(pub Fixture);

impl std::ops::Deref for Fx {
    type Target = Fixture;
    fn deref(&self) -> &Fixture {
        &self.0
    }
}

impl std::fmt::Debug for Fx {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Fixture")
            .field("manifest", &self.0.manifest)
            .field("contents", &self.0.contents)
            .finish()
    }
}

/// A fixture whose manifest is valid under the default limits.
pub fn fixture() -> impl Strategy<Value = Fx> {
    plan().prop_map(|p| Fx(build(p)))
}

/// One edit of a byte buffer.
#[derive(Clone, Debug)]
pub enum Mutation {
    Flip(Index, u8),
    Set(Index, u8),
    Truncate(Index),
    Insert(Index, Vec<u8>),
    Remove(Index, usize),
    SwapBlocks(Index, Index),
    DuplicateBlock(Index, Index),
}

pub fn mutation() -> impl Strategy<Value = Mutation> {
    prop_oneof![
        4 => (any::<Index>(), 0u8..8).prop_map(|(i, b)| Mutation::Flip(i, b)),
        2 => (any::<Index>(), any::<u8>()).prop_map(|(i, b)| Mutation::Set(i, b)),
        1 => any::<Index>().prop_map(Mutation::Truncate),
        1 => (any::<Index>(), proptest::collection::vec(any::<u8>(), 1..64))
            .prop_map(|(i, v)| Mutation::Insert(i, v)),
        1 => (any::<Index>(), 1usize..700).prop_map(|(i, n)| Mutation::Remove(i, n)),
        2 => (any::<Index>(), any::<Index>()).prop_map(|(a, b)| Mutation::SwapBlocks(a, b)),
        1 => (any::<Index>(), any::<Index>()).prop_map(|(a, b)| Mutation::DuplicateBlock(a, b)),
    ]
}

const BLOCK: usize = 512;

impl Mutation {
    pub fn apply(&self, buf: &mut Vec<u8>) {
        if buf.is_empty() {
            return;
        }
        let len = buf.len();
        let blocks = len.div_ceil(BLOCK);
        let block = |i: &Index| {
            let b = i.index(blocks);
            b * BLOCK..((b + 1) * BLOCK).min(len)
        };
        match self {
            Self::Flip(i, bit) => buf[i.index(len)] ^= 1 << bit,
            Self::Set(i, v) => buf[i.index(len)] = *v,
            Self::Truncate(i) => buf.truncate(i.index(len)),
            Self::Insert(i, v) => {
                let at = i.index(len + 1);
                buf.splice(at..at, v.iter().copied());
            }
            Self::Remove(i, n) => {
                let at = i.index(len);
                buf.drain(at..(at + n).min(len));
            }
            Self::SwapBlocks(a, b) => {
                let (ra, rb) = (block(a), block(b));
                if ra.len() == BLOCK && rb.len() == BLOCK && ra != rb {
                    let tmp = buf[ra.clone()].to_vec();
                    buf.copy_within(rb.clone(), ra.start);
                    buf[rb].copy_from_slice(&tmp);
                }
            }
            Self::DuplicateBlock(a, b) => {
                let src = buf[block(a)].to_vec();
                let at = block(b).start;
                buf.splice(at..at, src);
            }
        }
    }
}

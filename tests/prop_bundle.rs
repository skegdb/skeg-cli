//! Properties of the backup bundle codec: the writer and the verifier agree,
//! the verifier survives any input, a mutated bundle is refused unless the
//! archive still matches what it declares, and limits are monotone.

mod backup_fixture;
mod prop_support;

use std::io::Read;

use backup_fixture::{Fixture, RawTar, sha_hex, unzst, zst};
use prop_support::{CASES, LONG_CASES, Mutation, fixture, mutation};
use proptest::prelude::*;
use proptest::sample::Index;
use proptest::test_runner::Config;
use skeg_cli::backup::{
    self, BackupError, Limits, MAX_FILES, MAX_MANIFEST_BYTES, MAX_PATH_BYTES, Manifest,
    VerifiedManifest,
};

const REGRESSIONS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/proptest-regressions/prop_bundle.txt"
);

fn cfg(cases: u32) -> Config {
    prop_support::config(cases, REGRESSIONS)
}

fn verify(bytes: &[u8], limits: &Limits) -> Result<VerifiedManifest, BackupError> {
    backup::verify(bytes, limits)
}

/// One archived member as an independent reader sees it.
struct Member {
    path: Vec<u8>,
    kind: u8,
    mode: u32,
    data: Vec<u8>,
}

/// Every member of a tar stream, long names resolved, up to the end marker.
fn members(tar_bytes: &[u8]) -> Result<Vec<Member>, String> {
    let mut archive = tar::Archive::new(tar_bytes);
    let mut out = Vec::new();
    for entry in archive.entries().map_err(|e| e.to_string())? {
        let mut entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path_bytes().into_owned();
        let kind = entry.header().entry_type().as_byte();
        let mode = entry.header().mode().map_err(|e| e.to_string())?;
        let mut data = Vec::new();
        entry.read_to_end(&mut data).map_err(|e| e.to_string())?;
        out.push(Member {
            path,
            kind,
            mode,
            data,
        });
    }
    Ok(out)
}

/// What an accepted bundle must satisfy, checked without the verifier:
/// the manifest member parses to the reported manifest, and the remaining
/// members are exactly the declared entries, in order, with the declared
/// kind, mode, size and SHA-256.
fn check_accepted(tar_bytes: &[u8], v: &VerifiedManifest) -> Result<(), TestCaseError> {
    let all = members(tar_bytes)
        .map_err(|e| TestCaseError::fail(format!("accepted, but not a tar: {e}")))?;
    let (first, rest) = all
        .split_first()
        .ok_or_else(|| TestCaseError::fail("accepted an empty archive"))?;
    prop_assert_eq!(&first.path[..], b"manifest.json");
    let parsed = Manifest::parse(&first.data, &Limits::default())
        .map_err(|e| TestCaseError::fail(format!("manifest member does not parse: {e}")))?;
    prop_assert_eq!(&parsed, &v.manifest);

    let m = &v.manifest;
    let mut declared: Vec<(&str, Option<&backup::FileEntry>, u32)> = m
        .dirs
        .iter()
        .map(|d| (d.path.as_str(), None, d.mode))
        .chain(m.files.iter().map(|f| (f.path.as_str(), Some(f), f.mode)))
        .collect();
    declared.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    prop_assert_eq!(rest.len(), declared.len());
    for (got, (path, file, mode)) in rest.iter().zip(&declared) {
        prop_assert_eq!(&got.path[..], path.as_bytes());
        prop_assert_eq!(got.mode, *mode);
        match file {
            None => {
                prop_assert_eq!(got.kind, b'5');
                prop_assert!(got.data.is_empty());
            }
            Some(f) => {
                prop_assert_eq!(got.kind, b'0');
                prop_assert_eq!(got.data.len() as u64, f.size);
                prop_assert_eq!(sha_hex(&got.data), f.sha256.clone());
            }
        }
    }
    prop_assert_eq!(v.files_verified, m.files.len() as u64);
    prop_assert_eq!(v.dirs_verified, m.dirs.len() as u64);
    Ok(())
}

/// An accepted mutation either kept the manifest, and then every file has
/// its original bytes, or changed it into another manifest the archive
/// still matches (checked by [`check_accepted`]).
fn check_mutated(f: &Fixture, tar_bytes: &[u8], v: &VerifiedManifest) -> Result<(), TestCaseError> {
    check_accepted(tar_bytes, v)?;
    if v.manifest == f.manifest {
        for m in members(tar_bytes).unwrap().iter().skip(1) {
            if m.kind == b'0' {
                let path = String::from_utf8(m.path.clone()).unwrap();
                prop_assert_eq!(&m.data, &f.contents[&path], "content of {} changed", path);
            }
        }
    }
    Ok(())
}

fn roundtrip(f: &Fixture) -> Result<(), TestCaseError> {
    let valid = f.manifest.validate(&Limits::default());
    prop_assert!(valid.is_ok(), "generated manifest is invalid: {:?}", valid);
    let bundle = f.bundle();
    let v = verify(&bundle, &Limits::default())
        .map_err(|e| TestCaseError::fail(format!("writer output refused: {e}")))?;
    prop_assert_eq!(&v.manifest, &f.manifest);
    prop_assert_eq!(v.bundle_bytes, bundle.len() as u64);
    prop_assert_eq!(&v.bundle_sha256, &sha_hex(&bundle));
    prop_assert_eq!(
        v.data_bytes_verified,
        f.contents.values().map(|c| c.len() as u64).sum::<u64>()
    );
    check_mutated(f, &unzst(&bundle), &v)
}

fn arbitrary_input(bytes: &[u8], as_tar: bool) {
    let limits = Limits::default();
    let _ = verify(bytes, &limits);
    if as_tar {
        let _ = verify(&zst(bytes), &limits);
    }
}

fn mutated_tar(f: &Fixture, edits: &[Mutation]) -> Result<(), TestCaseError> {
    let mut tar_bytes = unzst(&f.bundle());
    for e in edits {
        e.apply(&mut tar_bytes);
    }
    if let Ok(v) = verify(&zst(&tar_bytes), &Limits::default()) {
        check_mutated(f, &tar_bytes, &v)?;
    }
    Ok(())
}

fn mutated_zst(f: &Fixture, edits: &[Mutation]) -> Result<(), TestCaseError> {
    let mut bundle = f.bundle();
    for e in edits {
        e.apply(&mut bundle);
    }
    if let Ok(v) = verify(&bundle, &Limits::default()) {
        let tar_bytes = zstd::stream::decode_all(&bundle[..])
            .map_err(|e| TestCaseError::fail(format!("accepted, but not zstd: {e}")))?;
        check_mutated(f, &tar_bytes, &v)?;
    }
    Ok(())
}

/// Limits drawn around the bundle's own sizes, so both sides of each
/// boundary are reached.
#[derive(Clone, Debug)]
struct Around {
    manifest: i64,
    files: i64,
    path: i64,
}

fn around() -> impl Strategy<Value = Around> {
    let d = || prop_oneof![3 => -2i64..=2, 1 => -4096i64..=4096];
    (d(), d(), d()).prop_map(|(manifest, files, path)| Around {
        manifest,
        files,
        path,
    })
}

fn clamp(base: usize, delta: i64, max: usize) -> usize {
    usize::try_from((base as i64 + delta).max(0))
        .unwrap()
        .min(max)
}

fn sizes(f: &Fixture) -> (usize, usize, usize) {
    let m = &f.manifest;
    let json = serde_json::to_vec(m).unwrap().len();
    let count = m.files.len().max(m.dirs.len());
    let path = m
        .dirs
        .iter()
        .map(|d| d.path.len())
        .chain(m.files.iter().map(|f| f.path.len()))
        .max()
        .unwrap_or(0);
    (json, count, path)
}

fn limits_near(f: &Fixture, a: &Around) -> Limits {
    let (json, count, path) = sizes(f);
    Limits::restricted(
        clamp(json, a.manifest, MAX_MANIFEST_BYTES as usize) as u64,
        clamp(count, a.files, MAX_FILES),
        clamp(path, a.path, MAX_PATH_BYTES),
    )
    .unwrap()
}

fn loosen(l: &Limits, by: &Around) -> Limits {
    Limits::restricted(
        (l.max_manifest_bytes() + by.manifest.unsigned_abs()).min(MAX_MANIFEST_BYTES),
        (l.max_files() + by.files.unsigned_abs() as usize).min(MAX_FILES),
        (l.max_path_bytes() + by.path.unsigned_abs() as usize).min(MAX_PATH_BYTES),
    )
    .unwrap()
}

fn monotone(
    f: &Fixture,
    tight: &Around,
    by: &Around,
    edits: &[Mutation],
) -> Result<(), TestCaseError> {
    let tight = limits_near(f, tight);
    let loose = loosen(&tight, by);
    let mut tar_bytes = unzst(&f.bundle());
    for e in edits {
        e.apply(&mut tar_bytes);
    }
    let bundle = zst(&tar_bytes);
    if let Ok(v) = verify(&bundle, &tight) {
        let w = verify(&bundle, &loose);
        prop_assert!(
            w.is_ok(),
            "accepted under {tight:?}, refused under {loose:?}: {w:?}"
        );
        prop_assert_eq!(&v, &w.unwrap());
        let d = verify(&bundle, &Limits::default());
        prop_assert!(
            d.is_ok(),
            "accepted under {tight:?}, refused by default: {d:?}"
        );
    }
    Ok(())
}

/// The writer refuses exactly the manifests whose bundle the verifier
/// would refuse under the same limits.
fn writer_matches_reader(f: &Fixture, a: &Around) -> Result<(), TestCaseError> {
    let limits = limits_near(f, a);
    let written = f.try_bundle(&limits);
    let read = verify(&f.bundle(), &limits);
    prop_assert_eq!(
        written.is_ok(),
        read.is_ok(),
        "{:?}: writer {:?}, verifier {:?}",
        limits,
        written.as_ref().map(Vec::len),
        read.as_ref().map(|v| v.files_verified)
    );
    if let Ok(b) = written {
        prop_assert_eq!(b, f.bundle());
    }
    Ok(())
}

/// An edit of the archive's member list, applied before the tar is written.
#[derive(Clone, Debug)]
enum MemberEdit {
    Duplicate(Index, Index),
    Insert(Index, String, Option<Vec<u8>>),
    Remove(Index),
    Swap(Index, Index),
    Rename(Index, String),
    Remode(Index, u32),
}

const NAMES: &[&str] = &[
    "manifest.json",
    "data",
    "data/x",
    "data/shard-0",
    "data/shard-0/zz",
    "data/shard-9",
    "auth",
    "auth/auth.kdb",
    "auth/auth.kdb.quotas",
    "data/..",
    "data/./x",
    "/data/x",
];

fn member_edit() -> impl Strategy<Value = MemberEdit> {
    let name = proptest::sample::select(NAMES).prop_map(str::to_owned);
    let data = proptest::option::of(proptest::collection::vec(any::<u8>(), 0..600));
    prop_oneof![
        (any::<Index>(), any::<Index>()).prop_map(|(a, b)| MemberEdit::Duplicate(a, b)),
        (any::<Index>(), name.clone(), data).prop_map(|(a, n, d)| MemberEdit::Insert(a, n, d)),
        any::<Index>().prop_map(MemberEdit::Remove),
        (any::<Index>(), any::<Index>()).prop_map(|(a, b)| MemberEdit::Swap(a, b)),
        (any::<Index>(), name).prop_map(|(a, n)| MemberEdit::Rename(a, n)),
        (any::<Index>(), 0u32..=0o7777).prop_map(|(a, m)| MemberEdit::Remode(a, m)),
    ]
}

type Member0 = (String, Option<Vec<u8>>, u32);

impl MemberEdit {
    fn apply(&self, list: &mut Vec<Member0>) {
        if list.is_empty() {
            return;
        }
        let n = list.len();
        match self {
            Self::Duplicate(a, b) => {
                let m = list[a.index(n)].clone();
                list.insert(b.index(n + 1), m);
            }
            Self::Insert(a, path, data) => {
                let mode = if data.is_some() { 0o600 } else { 0o755 };
                list.insert(a.index(n + 1), (path.clone(), data.clone(), mode));
            }
            Self::Remove(a) => {
                list.remove(a.index(n));
            }
            Self::Swap(a, b) => list.swap(a.index(n), b.index(n)),
            Self::Rename(a, path) => list[a.index(n)].0.clone_from(path),
            Self::Remode(a, mode) => list[a.index(n)].2 = *mode,
        }
    }
}

fn restructured(f: &Fixture, edits: &[MemberEdit]) -> Result<(), TestCaseError> {
    let json = f.manifest.to_json(&Limits::default()).unwrap();
    let mut list: Vec<Member0> = vec![("manifest.json".into(), Some(json), 0o644)];
    list.extend(f.entries());
    for e in edits {
        e.apply(&mut list);
    }
    let mut t = RawTar::new();
    for (path, data, mode) in &list {
        match data {
            None => t.dir(path, *mode),
            Some(d) => t.file(path, *mode, d),
        };
    }
    t.end();
    if let Ok(v) = verify(&t.zst(), &Limits::default()) {
        check_mutated(f, &t.bytes, &v)?;
    }
    Ok(())
}

fn member_edits() -> impl Strategy<Value = Vec<MemberEdit>> {
    proptest::collection::vec(member_edit(), 1..3)
}

fn edits() -> impl Strategy<Value = Vec<Mutation>> {
    proptest::collection::vec(mutation(), 1..4)
}

proptest! {
    #![proptest_config(cfg(CASES))]

    #[test]
    fn verify_inverts_write(f in fixture()) {
        roundtrip(&f)?;
    }

    #[test]
    fn verify_survives_arbitrary_bytes(
        bytes in proptest::collection::vec(any::<u8>(), 0..4096),
        as_tar in any::<bool>(),
    ) {
        arbitrary_input(&bytes, as_tar);
    }

    #[test]
    fn a_mutated_archive_is_refused_or_still_consistent(f in fixture(), e in edits()) {
        mutated_tar(&f, &e)?;
    }

    #[test]
    fn a_mutated_bundle_is_refused_or_still_consistent(f in fixture(), e in edits()) {
        mutated_zst(&f, &e)?;
    }

    #[test]
    fn a_restructured_archive_is_refused_or_still_consistent(f in fixture(), e in member_edits()) {
        restructured(&f, &e)?;
    }

    #[test]
    fn limits_are_monotone(
        f in fixture(),
        tight in around(),
        by in around(),
        e in proptest::collection::vec(mutation(), 0..2),
    ) {
        monotone(&f, &tight, &by, &e)?;
    }

    #[test]
    fn writer_and_verifier_apply_the_same_limits(f in fixture(), a in around()) {
        writer_matches_reader(&f, &a)?;
    }
}

mod long {
    use super::*;

    proptest! {
        #![proptest_config(cfg(LONG_CASES))]

        #[test]
        #[ignore = "long run"]
        fn verify_inverts_write(f in fixture()) {
            roundtrip(&f)?;
        }

        #[test]
        #[ignore = "long run"]
        fn verify_survives_arbitrary_bytes(
            bytes in proptest::collection::vec(any::<u8>(), 0..16384),
            as_tar in any::<bool>(),
        ) {
            arbitrary_input(&bytes, as_tar);
        }

        #[test]
        #[ignore = "long run"]
        fn a_mutated_archive_is_refused_or_still_consistent(f in fixture(), e in edits()) {
            mutated_tar(&f, &e)?;
        }

        #[test]
        #[ignore = "long run"]
        fn a_mutated_bundle_is_refused_or_still_consistent(f in fixture(), e in edits()) {
            mutated_zst(&f, &e)?;
        }

        #[test]
        #[ignore = "long run"]
        fn a_restructured_archive_is_refused_or_still_consistent(
            f in fixture(),
            e in member_edits(),
        ) {
            restructured(&f, &e)?;
        }

        #[test]
        #[ignore = "long run"]
        fn limits_are_monotone(
            f in fixture(),
            tight in around(),
            by in around(),
            e in proptest::collection::vec(mutation(), 0..2),
        ) {
            monotone(&f, &tight, &by, &e)?;
        }

        #[test]
        #[ignore = "long run"]
        fn writer_and_verifier_apply_the_same_limits(f in fixture(), a in around()) {
            writer_matches_reader(&f, &a)?;
        }
    }
}

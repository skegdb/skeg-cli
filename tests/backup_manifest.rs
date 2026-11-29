//! `skeg-full-backup-v1` manifest: schema, limits and round trip through the
//! library writer and verifier.

mod backup_fixture;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::io::Read;

use backup_fixture::{Fixture, sha_hex};
use skeg_cli::backup::{
    self, BackupError, FileEntry, Limits, MAX_FILES, MAX_MANIFEST_BYTES, MAX_PATH_BYTES, Manifest,
    Scope,
};

// Per-thread live/peak heap accounting, so a test can bound the memory its
// own thread allocates while other tests run in parallel.
struct Tracking;

thread_local! {
    static LIVE: Cell<usize> = const { Cell::new(0) };
    static PEAK: Cell<usize> = const { Cell::new(0) };
}

unsafe impl GlobalAlloc for Tracking {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            let _ = LIVE.try_with(|l| {
                let v = l.get() + layout.size();
                l.set(v);
                let _ = PEAK.try_with(|p| p.set(p.get().max(v)));
            });
        }
        p
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) };
        let _ = LIVE.try_with(|l| l.set(l.get().saturating_sub(layout.size())));
    }
}

#[global_allocator]
static GLOBAL: Tracking = Tracking;

fn parse(json: &[u8]) -> Result<Manifest, BackupError> {
    Manifest::parse(json, &Limits::default())
}

fn json_of(f: &Fixture) -> String {
    serde_json::to_string(&f.manifest).unwrap()
}

fn with_value(edit: impl FnOnce(&mut serde_json::Value)) -> Result<Manifest, BackupError> {
    let mut v = Fixture::standard().manifest_value();
    edit(&mut v);
    parse(serde_json::to_string(&v).unwrap().as_bytes())
}

fn with_manifest(edit: impl FnOnce(&mut Manifest)) -> Result<(), BackupError> {
    let mut m = Fixture::standard().manifest;
    edit(&mut m);
    m.validate(&Limits::default())
}

// ---- round trip ------------------------------------------------------------

#[test]
fn a_written_bundle_verifies_and_reports_what_it_checked() {
    let f = Fixture::standard();
    let bundle = f.bundle();
    let v = backup::verify(bundle.as_slice(), &Limits::default()).expect("valid bundle");
    assert_eq!(v.manifest, f.manifest);
    assert_eq!(v.files_verified, 4);
    assert_eq!(v.dirs_verified, 3);
    let total: u64 = f.contents.values().map(|c| c.len() as u64).sum();
    assert_eq!(v.data_bytes_verified, total);
    assert_eq!(v.bundle_bytes, bundle.len() as u64);
    assert_eq!(v.bundle_sha256, sha_hex(&bundle));
}

#[test]
fn the_parsed_manifest_equals_the_written_one() {
    let f = Fixture::standard();
    let json = f.manifest.to_json(&Limits::default()).unwrap();
    assert_eq!(parse(&json).unwrap(), f.manifest);
}

#[test]
fn a_data_only_bundle_round_trips() {
    let f = Fixture::data_only();
    let v = backup::verify(f.bundle().as_slice(), &Limits::default()).unwrap();
    assert_eq!(v.manifest.scope, Scope::DataOnly);
    assert_eq!(v.files_verified, 1);
}

#[test]
fn zero_files_and_an_empty_file_round_trip() {
    let mut f = Fixture::data_only();
    f.manifest.files.clear();
    f.contents.clear();
    let v = backup::verify(f.bundle().as_slice(), &Limits::default()).unwrap();
    assert_eq!((v.files_verified, v.data_bytes_verified), (0, 0));

    f.add_file("data/shard-0/empty", 0o644, Vec::new());
    let v = backup::verify(f.bundle().as_slice(), &Limits::default()).unwrap();
    assert_eq!((v.files_verified, v.data_bytes_verified), (1, 0));
}

#[test]
fn a_path_of_exactly_the_limit_round_trips_and_one_more_byte_is_refused() {
    let prefix = "data/shard-0/";
    let exact = format!("{prefix}{}", "a".repeat(MAX_PATH_BYTES - prefix.len()));
    assert_eq!(exact.len(), MAX_PATH_BYTES);
    let mut f = Fixture::data_only();
    f.add_file(&exact, 0o644, b"long".to_vec());
    let v = backup::verify(f.bundle().as_slice(), &Limits::default()).unwrap();
    assert!(v.manifest.files.iter().any(|e| e.path == exact));

    let over = format!("{exact}b");
    let mut f = Fixture::data_only();
    f.add_file(&over, 0o644, b"long".to_vec());
    let r = f.manifest.validate(&Limits::default());
    assert!(
        matches!(r, Err(BackupError::PathTooLong { len, limit }) if len == MAX_PATH_BYTES + 1 && limit == MAX_PATH_BYTES),
        "{r:?}"
    );
    let r = f.try_bundle(&Limits::default());
    assert!(matches!(r, Err(BackupError::PathTooLong { .. })), "{r:?}");
}

#[test]
fn a_restricted_path_limit_is_applied() {
    let limits = Limits::restricted(MAX_MANIFEST_BYTES, MAX_FILES, 24).unwrap();
    let f = Fixture::data_only();
    // "data/shard-0/vindexes.registry" is 30 bytes.
    let r = f.manifest.validate(&limits);
    assert!(
        matches!(r, Err(BackupError::PathTooLong { len: 30, limit: 24 })),
        "{r:?}"
    );
    let bundle = f.bundle();
    let r = backup::verify(bundle.as_slice(), &limits);
    assert!(matches!(r, Err(BackupError::PathTooLong { .. })), "{r:?}");
}

// ---- limits ----------------------------------------------------------------

#[test]
fn limits_can_be_tightened_but_not_raised() {
    assert_eq!(
        Limits::restricted(MAX_MANIFEST_BYTES, MAX_FILES, MAX_PATH_BYTES).unwrap(),
        Limits::default()
    );
    assert!(Limits::restricted(0, 0, 0).is_ok());
    for r in [
        Limits::restricted(MAX_MANIFEST_BYTES + 1, MAX_FILES, MAX_PATH_BYTES),
        Limits::restricted(MAX_MANIFEST_BYTES, MAX_FILES + 1, MAX_PATH_BYTES),
        Limits::restricted(MAX_MANIFEST_BYTES, MAX_FILES, MAX_PATH_BYTES + 1),
    ] {
        assert!(matches!(r, Err(BackupError::LimitAboveDefault(_))), "{r:?}");
    }
}

#[test]
fn a_manifest_of_exactly_the_limit_parses_and_one_more_byte_is_refused() {
    let mut json = json_of(&Fixture::standard()).into_bytes();
    json.resize(MAX_MANIFEST_BYTES as usize, b' ');
    assert!(parse(&json).is_ok());
    json.push(b' ');
    let r = parse(&json);
    assert!(
        matches!(r, Err(BackupError::ManifestTooLarge { size, limit }) if size == MAX_MANIFEST_BYTES + 1 && limit == MAX_MANIFEST_BYTES),
        "{r:?}"
    );
}

#[test]
fn file_count_limit_zero_exact_and_one_over() {
    let f = Fixture::standard(); // 4 files, 3 dirs
    let at = |n| Limits::restricted(MAX_MANIFEST_BYTES, n, MAX_PATH_BYTES).unwrap();
    assert!(f.manifest.validate(&at(4)).is_ok());
    let r = f.manifest.validate(&at(3));
    assert!(
        matches!(r, Err(BackupError::TooManyFiles { count: 4, limit: 3 })),
        "{r:?}"
    );
    let r = f.try_bundle(&at(3));
    assert!(matches!(r, Err(BackupError::TooManyFiles { .. })), "{r:?}");
    let r = backup::verify(f.bundle().as_slice(), &at(3));
    assert!(matches!(r, Err(BackupError::TooManyFiles { .. })), "{r:?}");

    let mut empty = Fixture::data_only();
    empty.manifest.files.clear();
    assert!(
        empty.manifest.validate(&at(0)).is_err(),
        "2 dirs exceed a limit of 0"
    );
    assert!(empty.manifest.validate(&at(2)).is_ok());
}

#[test]
fn the_entry_count_is_checked_before_the_entries_are_parsed() {
    // Five entries against a limit of four; the last one is malformed. The
    // count must be refused first, without materializing the entries.
    let mut v = Fixture::standard().manifest_value();
    let files = v["files"].as_array_mut().unwrap();
    files.push(serde_json::json!({"not": "an entry"}));
    let json = serde_json::to_string(&v).unwrap();
    let limits = Limits::restricted(MAX_MANIFEST_BYTES, 4, MAX_PATH_BYTES).unwrap();
    let r = Manifest::parse(json.as_bytes(), &limits);
    assert!(
        matches!(r, Err(BackupError::TooManyFiles { count: 5, limit: 4 })),
        "{r:?}"
    );
}

#[test]
fn declared_sizes_are_summed_with_checked_arithmetic() {
    let r = with_manifest(|m| {
        m.files[2].size = u64::MAX;
        m.files[3].size = 1;
    });
    assert!(matches!(r, Err(BackupError::SizeOverflow)), "{r:?}");
    let f = Fixture::standard();
    let total: u64 = f.contents.values().map(|c| c.len() as u64).sum();
    assert_eq!(f.manifest.total_bytes().unwrap(), total);
}

// ---- JSON strictness -------------------------------------------------------

#[test]
fn a_duplicate_top_level_key_is_refused() {
    let json = json_of(&Fixture::standard()).replacen('{', "{\"shards\":1,", 1);
    let r = parse(json.as_bytes());
    assert!(matches!(r, Err(BackupError::ManifestJson(_))), "{r:?}");
}

#[test]
fn a_duplicate_schema_key_is_refused() {
    let json = json_of(&Fixture::standard()).replacen(
        '{',
        &format!("{{\"schema\":\"{}\",", backup::SCHEMA),
        1,
    );
    let r = parse(json.as_bytes());
    assert!(matches!(r, Err(BackupError::ManifestJson(_))), "{r:?}");
}

#[test]
fn a_duplicate_nested_key_is_refused() {
    let json =
        json_of(&Fixture::standard()).replacen("\"mode\":384", "\"mode\":384,\"mode\":384", 1);
    assert_ne!(json, json_of(&Fixture::standard()));
    let r = parse(json.as_bytes());
    assert!(matches!(r, Err(BackupError::ManifestJson(_))), "{r:?}");
    let json = json_of(&Fixture::standard()).replacen("\"os\":", "\"os\":\"x\",\"os\":", 1);
    let r = parse(json.as_bytes());
    assert!(matches!(r, Err(BackupError::ManifestJson(_))), "{r:?}");
}

#[test]
fn unknown_keys_are_refused_at_every_level() {
    for edit in [
        (|v: &mut serde_json::Value| v["extra"] = 1.into()) as fn(&mut serde_json::Value),
        |v| v["files"][0]["link"] = "x".into(),
        |v| v["dirs"][0]["size"] = 0.into(),
        |v| v["server"]["path"] = "/usr/bin/skeg".into(),
    ] {
        let r = with_value(edit);
        assert!(matches!(r, Err(BackupError::ManifestJson(_))), "{r:?}");
    }
}

#[test]
fn missing_keys_are_refused() {
    for key in [
        "platform",
        "server",
        "shards",
        "scope",
        "dirs",
        "files",
        "created_unix_secs",
    ] {
        let r = with_value(|v| {
            v.as_object_mut().unwrap().remove(key);
        });
        assert!(
            matches!(r, Err(BackupError::ManifestJson(_))),
            "{key}: {r:?}"
        );
    }
    let r = with_value(|v| {
        v.as_object_mut().unwrap().remove("schema");
    });
    assert!(r.is_err(), "{r:?}");
}

#[test]
fn non_finite_negative_fractional_and_overflowing_numbers_are_refused() {
    let base = json_of(&Fixture::standard());
    let needle = "\"size\":16";
    assert!(base.contains(needle), "fixture auth.kdb is 16 bytes");
    for bad in [
        "NaN",
        "Infinity",
        "-Infinity",
        "1e999",
        "-1",
        "1.5",
        "1e3",
        "18446744073709551616",
        "\"16\"",
        "null",
    ] {
        let json = base.replacen(needle, &format!("\"size\":{bad}"), 1);
        let r = parse(json.as_bytes());
        assert!(
            matches!(r, Err(BackupError::ManifestJson(_))),
            "{bad}: {r:?}"
        );
    }
    for bad in ["4294967296", "-1", "1.0"] {
        let json = base.replacen("\"shards\":1", &format!("\"shards\":{bad}"), 1);
        let r = parse(json.as_bytes());
        assert!(
            matches!(r, Err(BackupError::ManifestJson(_))),
            "{bad}: {r:?}"
        );
    }
}

#[test]
fn malformed_json_is_refused() {
    let base = json_of(&Fixture::standard());
    for bad in [
        String::new(),
        "[]".into(),
        "null".into(),
        base[..base.len() - 1].to_string(),
        format!("{base}{{}}"),
        format!("{base}x"),
        format!("\u{feff}{base}"),
    ] {
        let r = parse(bad.as_bytes());
        assert!(r.is_err(), "{bad:.40}: {r:?}");
    }
    let r = parse(&[0xff, 0xfe]);
    assert!(r.is_err());
}

#[test]
fn an_unknown_schema_is_refused_by_name() {
    for schema in [
        "skeg-full-backup-v2",
        "",
        "SKEG-FULL-BACKUP-V1",
        "skeg-full-backup-v1 ",
    ] {
        let r = with_value(|v| v["schema"] = schema.into());
        assert!(
            matches!(&r, Err(BackupError::UnknownSchema(s)) if s == schema),
            "{r:?}"
        );
    }
    // An unknown schema wins over fields this schema does not know.
    let r = with_value(|v| {
        v["schema"] = "skeg-full-backup-v2".into();
        v["new_field"] = 1.into();
    });
    assert!(matches!(r, Err(BackupError::UnknownSchema(_))), "{r:?}");
}

// ---- paths -----------------------------------------------------------------

fn file_at(path: &str) -> Result<(), BackupError> {
    with_manifest(|m| {
        m.files.push(FileEntry {
            path: path.into(),
            size: 0,
            mode: 0o644,
            sha256: sha_hex(b""),
        });
        m.files.sort_by(|a, b| a.path.cmp(&b.path));
    })
}

#[test]
fn hostile_paths_are_refused_without_normalization() {
    for p in [
        "",
        "/data/shard-0/x",
        "data/../data/shard-0/x",
        "data/shard-0/..",
        "data/shard-0/../x",
        "../data/shard-0/x",
        "data/./shard-0/x",
        "./data/shard-0/x",
        "data//shard-0/x",
        "data/shard-0/x/",
        "data/shard-0/a\\b",
        "data/shard-0/a\0b",
        "data/shard-0/a\nb",
        "data/shard-0/a\u{7f}b",
        "other/x",
        "manifest.json",
        "data",
        "Data/shard-0/x",
    ] {
        let r = file_at(p);
        assert!(
            matches!(r, Err(BackupError::InvalidPath { .. })),
            "{p:?}: {r:?}"
        );
    }
}

#[test]
fn a_parent_component_is_refused_even_when_its_directory_is_declared() {
    let r = with_manifest(|m| {
        m.dirs.push(backup::DirEntry {
            path: "data/..".into(),
            mode: 0o755,
        });
        m.dirs.sort_by(|a, b| a.path.cmp(&b.path));
    });
    assert!(matches!(r, Err(BackupError::InvalidPath { .. })), "{r:?}");
}

#[test]
fn duplicate_paths_are_refused() {
    let r = with_manifest(|m| {
        let dup = m.files[2].clone();
        m.files.insert(2, dup);
    });
    assert!(matches!(r, Err(BackupError::DuplicatePath(_))), "{r:?}");
    let r = with_manifest(|m| {
        let dup = m.dirs[1].clone();
        m.dirs.insert(1, dup);
    });
    assert!(matches!(r, Err(BackupError::DuplicatePath(_))), "{r:?}");
    // The same path as both a directory and a file.
    let r = file_at("data/shard-0");
    assert!(matches!(r, Err(BackupError::DuplicatePath(_))), "{r:?}");
}

#[test]
fn paths_must_be_in_strict_byte_order() {
    let r = with_manifest(|m| m.files.swap(2, 3));
    assert!(matches!(r, Err(BackupError::UnsortedPaths(_))), "{r:?}");
    let r = with_manifest(|m| m.dirs.swap(0, 1));
    assert!(matches!(r, Err(BackupError::UnsortedPaths(_))), "{r:?}");
    // Byte order, not a path-aware order: "a-b" < "a/b".
    let mut f = Fixture::data_only();
    f.add_dir("data/shard-0/a", 0o755);
    f.add_file("data/shard-0/a/b", 0o644, b"1".to_vec());
    f.add_file("data/shard-0/a-b", 0o644, b"2".to_vec());
    assert_eq!(f.manifest.files[0].path, "data/shard-0/a-b");
    assert!(f.manifest.validate(&Limits::default()).is_ok());
    assert!(backup::verify(f.bundle().as_slice(), &Limits::default()).is_ok());
}

#[test]
fn every_entry_needs_its_parent_directory_declared() {
    let r = file_at("data/shard-0/sub/x");
    assert!(
        matches!(r, Err(BackupError::InconsistentDirectory(_))),
        "{r:?}"
    );
    let r = with_manifest(|m| {
        m.dirs.retain(|d| d.path != "data");
    });
    assert!(
        matches!(r, Err(BackupError::InconsistentDirectory(_))),
        "{r:?}"
    );
    let r = with_manifest(|m| {
        m.dirs.retain(|d| d.path != "auth");
    });
    assert!(
        matches!(r, Err(BackupError::InconsistentDirectory(_))),
        "{r:?}"
    );
}

// ---- scope, shards and identity --------------------------------------------

#[test]
fn full_scope_requires_the_auth_store() {
    let r = with_manifest(|m| m.files.retain(|f| f.path != "auth/auth.kdb"));
    assert!(matches!(r, Err(BackupError::ScopeMismatch(_))), "{r:?}");
    // Quotas are optional.
    assert!(with_manifest(|m| m.files.retain(|f| f.path != "auth/auth.kdb.quotas")).is_ok());
}

#[test]
fn data_only_scope_carries_no_auth_entries() {
    let r = with_manifest(|m| m.scope = Scope::DataOnly);
    assert!(matches!(r, Err(BackupError::ScopeMismatch(_))), "{r:?}");
    let r = with_manifest(|m| {
        m.scope = Scope::DataOnly;
        m.files.retain(|f| !f.path.starts_with("auth/"));
    });
    assert!(
        matches!(r, Err(BackupError::ScopeMismatch(_))),
        "auth dir alone: {r:?}"
    );
}

#[test]
fn only_the_auth_store_and_its_quotas_live_under_auth() {
    let r = file_at("auth/other");
    assert!(matches!(r, Err(BackupError::InvalidPath { .. })), "{r:?}");
    let r = with_manifest(|m| {
        m.dirs.push(backup::DirEntry {
            path: "auth/sub".into(),
            mode: 0o700,
        });
        m.dirs.sort_by(|a, b| a.path.cmp(&b.path));
    });
    assert!(matches!(r, Err(BackupError::InvalidPath { .. })), "{r:?}");
}

#[test]
fn auth_files_must_not_be_group_or_world_accessible() {
    for mode in [0o640, 0o604, 0o644, 0o666] {
        let r = with_manifest(|m| m.files[0].mode = mode);
        assert!(
            matches!(r, Err(BackupError::InvalidField { field: "mode", .. })),
            "{mode:o}: {r:?}"
        );
    }
    assert!(with_manifest(|m| m.files[0].mode = 0o400).is_ok());
}

#[test]
fn modes_carry_only_permission_bits() {
    for mode in [0o1755, 0o2755, 0o4755, 0o10644, u32::MAX] {
        let r = with_manifest(|m| m.files[2].mode = mode);
        assert!(
            matches!(r, Err(BackupError::InvalidField { field: "mode", .. })),
            "{mode:o}: {r:?}"
        );
        let r = with_manifest(|m| m.dirs[1].mode = mode);
        assert!(
            matches!(r, Err(BackupError::InvalidField { field: "mode", .. })),
            "{mode:o}: {r:?}"
        );
    }
}

#[test]
fn the_shard_count_matches_the_declared_shard_directories() {
    for n in [0, 2] {
        let r = with_manifest(|m| m.shards = n);
        assert!(
            matches!(
                r,
                Err(BackupError::InvalidField {
                    field: "shards",
                    ..
                })
            ),
            "{n}: {r:?}"
        );
    }
    let mut f = Fixture::standard();
    f.add_dir("data/shard-1", 0o755);
    f.manifest.shards = 2;
    assert!(f.manifest.validate(&Limits::default()).is_ok());
    // Non-canonical shard names are not shards.
    let mut f = Fixture::standard();
    f.add_dir("data/shard-01", 0o755);
    f.manifest.shards = 2;
    assert!(f.manifest.validate(&Limits::default()).is_err());
}

#[test]
fn digests_and_identity_fields_have_a_fixed_format() {
    let upper = sha_hex(b"x").to_uppercase();
    let short = sha_hex(b"x")[..63].to_string();
    for (field, edit) in [
        (
            "sha256",
            Box::new(move |m: &mut Manifest| m.files[2].sha256 = upper.clone())
                as Box<dyn Fn(&mut Manifest)>,
        ),
        (
            "sha256",
            Box::new(move |m: &mut Manifest| m.files[2].sha256 = short.clone()),
        ),
        (
            "server.sha256",
            Box::new(|m: &mut Manifest| m.server.sha256 = "zz".repeat(32)),
        ),
        (
            "server.version",
            Box::new(|m: &mut Manifest| m.server.version = String::new()),
        ),
        (
            "server.version",
            Box::new(|m: &mut Manifest| m.server.version = "0.8.0 rc".into()),
        ),
        (
            "server.version",
            Box::new(|m: &mut Manifest| m.server.version = "v".repeat(65)),
        ),
        (
            "platform.os",
            Box::new(|m: &mut Manifest| m.platform.os = String::new()),
        ),
        (
            "platform.arch",
            Box::new(|m: &mut Manifest| m.platform.arch = "x86/64".into()),
        ),
        (
            "source_sha",
            Box::new(|m: &mut Manifest| m.source_sha = Some("abc".into())),
        ),
    ] {
        let r = with_manifest(&*edit);
        assert!(
            matches!(&r, Err(BackupError::InvalidField { field: f, .. }) if *f == field),
            "{field}: {r:?}"
        );
    }
    assert!(with_manifest(|m| m.source_sha = None).is_ok());
    assert!(with_manifest(|m| m.source_sha = Some(sha_hex(b"git"))).is_ok());
}

// ---- writer ----------------------------------------------------------------

#[test]
fn the_writer_refuses_a_manifest_the_verifier_would_refuse() {
    let mut f = Fixture::standard();
    f.manifest.files.swap(2, 3);
    let r = f.try_bundle(&Limits::default());
    assert!(matches!(r, Err(BackupError::UnsortedPaths(_))), "{r:?}");
}

#[test]
fn the_writer_refuses_a_source_that_differs_from_the_manifest() {
    let f = Fixture::standard();
    for (label, bytes) in [
        ("shorter", b"auth-store-byte".to_vec()),
        ("longer", b"auth-store-bytes!".to_vec()),
        ("different", b"auth-store-bytez".to_vec()),
    ] {
        let r = backup::write_bundle(
            Vec::new(),
            &f.manifest,
            &Limits::default(),
            |e: &FileEntry| {
                let b = if e.path == "auth/auth.kdb" {
                    bytes.clone()
                } else {
                    f.contents[&e.path].clone()
                };
                Ok(std::io::Cursor::new(b))
            },
        );
        assert!(
            matches!(r, Err(BackupError::SourceMismatch { .. })),
            "{label}: {r:?}"
        );
    }
}

#[test]
fn the_writer_reports_a_source_open_error() {
    let f = Fixture::standard();
    let r = backup::write_bundle(
        Vec::new(),
        &f.manifest,
        &Limits::default(),
        |_: &FileEntry| Err::<std::io::Empty, _>(std::io::Error::other("gone")),
    );
    assert!(matches!(r, Err(BackupError::Io(_))), "{r:?}");
}

// ---- streaming -------------------------------------------------------------

/// Deterministic bytes generated on demand.
struct Pattern {
    left: u64,
    state: u32,
}

impl Read for Pattern {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = buf.len().min(self.left as usize);
        for b in &mut buf[..n] {
            self.state = self.state.wrapping_mul(1_103_515_245).wrapping_add(12345);
            *b = (self.state >> 24) as u8;
        }
        self.left -= n as u64;
        Ok(n)
    }
}

#[test]
fn a_large_file_is_hashed_as_a_stream_not_held_in_memory() {
    const SIZE: u64 = 24 * 1024 * 1024;
    let mut hasher = <sha2::Sha256 as sha2::Digest>::new();
    std::io::copy(
        &mut Pattern {
            left: SIZE,
            state: 7,
        },
        &mut hasher,
    )
    .unwrap();
    let digest = sha2::Digest::finalize(hasher);
    let mut f = Fixture::data_only();
    f.manifest.files.push(FileEntry {
        path: "data/shard-0/vectors.bin".into(),
        size: SIZE,
        mode: 0o644,
        sha256: digest.iter().map(|b| format!("{b:02x}")).collect(),
    });
    f.manifest.files.sort_by(|a, b| a.path.cmp(&b.path));
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("b.tar.zst");
    let out = std::fs::File::create(&path).unwrap();

    PEAK.with(|p| p.set(LIVE.with(Cell::get)));
    let base = LIVE.with(Cell::get);
    backup::write_bundle(out, &f.manifest, &Limits::default(), |e: &FileEntry| {
        Ok(if e.path.ends_with("vectors.bin") {
            Box::new(Pattern {
                left: SIZE,
                state: 7,
            }) as Box<dyn Read>
        } else {
            Box::new(std::io::Cursor::new(f.contents[&e.path].clone()))
        })
    })
    .unwrap();
    let write_peak = PEAK.with(Cell::get) - base;

    PEAK.with(|p| p.set(LIVE.with(Cell::get)));
    let base = LIVE.with(Cell::get);
    let v = backup::verify(std::fs::File::open(&path).unwrap(), &Limits::default()).unwrap();
    let verify_peak = PEAK.with(Cell::get) - base;

    assert_eq!(v.data_bytes_verified, SIZE + 3);
    // Rust-side heap only; the zstd context is allocated by the C library.
    assert!(
        write_peak < 4 * 1024 * 1024,
        "writer heap peak {write_peak}"
    );
    assert!(
        verify_peak < 4 * 1024 * 1024,
        "verifier heap peak {verify_peak}"
    );
}

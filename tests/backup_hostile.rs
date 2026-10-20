//! Hostile bundles: every way an archive can disagree with its manifest, or
//! with the `skeg-full-backup-v1` framing, is refused by `verify`.

mod backup_fixture;

use backup_fixture::{
    BLOCK_DEV, CHAR_DEV, DIRECTORY, FIFO, Fixture, GNU_LONGNAME, HARDLINK, PAX_LOCAL, REGULAR,
    RawTar, SYMLINK, sha_hex, unzst, zst,
};
use skeg_cli::backup::{self, BackupError, Limits, MAX_MANIFEST_BYTES, MAX_PATH_BYTES};

fn verify(bundle: &[u8]) -> Result<backup::VerifiedManifest, BackupError> {
    backup::verify(bundle, &Limits::default())
}

fn manifest_json(f: &Fixture) -> Vec<u8> {
    // Serialization does not validate, so hostile manifests can be written.
    serde_json::to_vec(&f.manifest).unwrap()
}

/// The fixture as a raw tar, with `edit` applied to the entry list.
type Entry = (String, Option<Vec<u8>>, u32);
fn tar_with(f: &Fixture, edit: impl FnOnce(&mut Vec<Entry>)) -> RawTar {
    let mut entries = f.entries();
    edit(&mut entries);
    let mut t = RawTar::new();
    t.file("manifest.json", 0o644, &manifest_json(f));
    for (path, data, mode) in entries {
        match data {
            None => t.dir(&path, mode),
            Some(d) => t.file(&path, mode, &d),
        };
    }
    t
}

fn index_of(entries: &[Entry], path: &str) -> usize {
    entries.iter().position(|e| e.0 == path).unwrap()
}

macro_rules! assert_err {
    ($r:expr, $p:pat) => {{
        let r = $r;
        assert!(matches!(r, Err($p)), "{:?}", r.map(|v| v.files_verified));
    }};
}

#[test]
fn the_raw_reference_bundle_is_accepted() {
    let f = Fixture::standard();
    let mut t = tar_with(&f, |_| {});
    t.end();
    let v = verify(&t.zst()).expect("raw reference matches the format");
    assert_eq!(v.manifest, f.manifest);
    // The library writer produces the same archive bytes.
    assert_eq!(unzst(&f.bundle()), t.bytes);
}

// ---- paths -----------------------------------------------------------------

#[test]
fn an_absolute_or_parent_path_in_the_archive_is_refused() {
    let f = Fixture::standard();
    for hostile in [
        "/data/shard-0/vectors.bin",
        "data/shard-0/../shard-0/vectors.bin",
        "../data/shard-0/vectors.bin",
        "./data/shard-0/vectors.bin",
        "data//shard-0/vectors.bin",
    ] {
        let mut t = tar_with(&f, |e| {
            let i = index_of(e, "data/shard-0/vectors.bin");
            e[i].0 = hostile.into();
        });
        t.end();
        let r = verify(&t.zst());
        assert!(
            matches!(
                r,
                Err(BackupError::UnexpectedEntry(_) | BackupError::MissingEntry(_))
            ),
            "{hostile}: {r:?}"
        );
    }
}

#[test]
fn a_traversal_declared_by_manifest_and_archive_alike_is_refused() {
    let mut f = Fixture::standard();
    f.add_dir("data/..", 0o755);
    f.add_file("data/../escape", 0o644, b"x".to_vec());
    let mut t = tar_with(&f, |_| {});
    t.end();
    assert_err!(verify(&t.zst()), BackupError::InvalidPath { .. });

    let mut f = Fixture::standard();
    f.manifest.dirs.insert(
        0,
        backup::DirEntry {
            path: "/".into(),
            mode: 0o755,
        },
    );
    f.add_file("/etc-escape", 0o644, b"x".to_vec());
    let mut t = tar_with(&f, |_| {});
    t.end();
    assert_err!(verify(&t.zst()), BackupError::InvalidPath { .. });
}

#[test]
fn a_directory_name_with_a_trailing_slash_is_not_normalized() {
    let f = Fixture::standard();
    let mut t = tar_with(&f, |e| {
        let i = index_of(e, "data");
        e[i].0 = "data/".into();
    });
    t.end();
    assert_err!(
        verify(&t.zst()),
        BackupError::UnexpectedEntry(_) | BackupError::MissingEntry(_)
    );
}

// ---- duplicates and extra entries ------------------------------------------

#[test]
fn a_path_declared_and_archived_twice_is_refused() {
    let mut f = Fixture::standard();
    let dup = f.manifest.files[2].clone();
    f.manifest.files.insert(2, dup);
    let mut t = tar_with(&f, |_| {});
    t.end();
    assert_err!(verify(&t.zst()), BackupError::DuplicatePath(_));
}

#[test]
fn an_archived_duplicate_of_a_declared_path_is_refused() {
    let f = Fixture::standard();
    let mut t = tar_with(&f, |e| {
        let i = index_of(e, "data/shard-0/vectors.bin");
        let d = e[i].clone();
        e.insert(i, d);
    });
    t.end();
    assert_err!(verify(&t.zst()), BackupError::UnexpectedEntry(_));
}

#[test]
fn an_undeclared_entry_after_the_last_declared_one_is_refused() {
    let f = Fixture::standard();
    let mut t = tar_with(&f, |e| {
        e.push(("data/shard-0/zz-extra".into(), Some(b"x".to_vec()), 0o644))
    });
    t.end();
    assert_err!(verify(&t.zst()), BackupError::UnexpectedEntry(_));
}

#[test]
fn an_undeclared_entry_between_declared_ones_is_refused() {
    let f = Fixture::standard();
    let mut t = tar_with(&f, |e| {
        let i = index_of(e, "data/shard-0/vectors.bin");
        e.insert(
            i,
            ("data/shard-0/a-extra".into(), Some(b"x".to_vec()), 0o644),
        );
    });
    t.end();
    assert_err!(verify(&t.zst()), BackupError::UnexpectedEntry(_));
}

#[test]
fn a_second_manifest_entry_is_refused() {
    let f = Fixture::standard();
    let json = manifest_json(&f);
    let mut t = tar_with(&f, |_| {});
    t.file("manifest.json", 0o644, &json);
    t.end();
    assert_err!(verify(&t.zst()), BackupError::UnexpectedEntry(_));
}

#[test]
fn a_missing_entry_is_refused() {
    let f = Fixture::standard();
    for path in [
        "data/shard-0/vindexes.registry",
        "data/shard-0/vectors.bin",
        "auth",
        "data/shard-0",
    ] {
        let mut t = tar_with(&f, |e| {
            let i = index_of(e, path);
            e.remove(i);
        });
        t.end();
        let r = verify(&t.zst());
        assert!(
            matches!(&r, Err(BackupError::MissingEntry(p)) if p == path),
            "{path}: {r:?}"
        );
    }
}

#[test]
fn entries_out_of_manifest_order_are_refused() {
    let f = Fixture::standard();
    let mut t = tar_with(&f, |e| {
        let a = index_of(e, "data/shard-0/vectors.bin");
        let b = index_of(e, "data/shard-0/vindexes.registry");
        e.swap(a, b);
    });
    t.end();
    assert!(verify(&t.zst()).is_err());
}

// ---- entry types -----------------------------------------------------------

#[test]
fn links_devices_fifos_and_extension_headers_are_refused() {
    let f = Fixture::standard();
    let json = manifest_json(&f);
    for kind in [
        HARDLINK, SYMLINK, CHAR_DEV, BLOCK_DEV, FIFO, PAX_LOCAL, b'g', b'K', b'S', b'7', b'V',
    ] {
        let mut t = RawTar::new();
        t.file("manifest.json", 0o644, &json);
        for (path, data, mode) in f.entries() {
            if path == "data/shard-0/vectors.bin" {
                t.header(path.as_bytes(), kind, mode, 0, &[]);
            } else {
                match data {
                    None => t.dir(&path, mode),
                    Some(d) => t.file(&path, mode, &d),
                };
            }
        }
        t.end();
        let r = verify(&t.zst());
        assert!(
            matches!(r, Err(BackupError::UnsupportedEntryType { kind: k, .. }) if k == kind),
            "{}: {r:?}",
            kind as char
        );
    }
}

#[test]
fn a_directory_where_a_file_is_declared_and_the_reverse_are_refused() {
    let f = Fixture::standard();
    let mut t = tar_with(&f, |e| {
        let i = index_of(e, "data/shard-0/vectors.bin");
        e[i].1 = None;
    });
    t.end();
    assert_err!(verify(&t.zst()), BackupError::KindMismatch(_));

    let mut t = tar_with(&f, |e| {
        let i = index_of(e, "data/shard-0");
        e[i].1 = Some(Vec::new());
    });
    t.end();
    assert_err!(verify(&t.zst()), BackupError::KindMismatch(_));
}

#[test]
fn a_directory_entry_with_contents_is_refused() {
    let f = Fixture::standard();
    let json = manifest_json(&f);
    let mut t = RawTar::new();
    t.file("manifest.json", 0o644, &json);
    for (path, data, mode) in f.entries() {
        match data {
            None if path == "data" => {
                t.header(b"data", DIRECTORY, mode, 3, b"abc");
            }
            None => {
                t.dir(&path, mode);
            }
            Some(d) => {
                t.file(&path, mode, &d);
            }
        }
    }
    t.end();
    assert_err!(
        verify(&t.zst()),
        BackupError::SizeMismatch {
            declared: 0,
            actual: 3,
            ..
        }
    );
}

#[test]
fn a_non_gnu_header_is_refused() {
    let f = Fixture::standard();
    let json = manifest_json(&f);
    let mut h = tar::Header::new_ustar();
    h.set_path("manifest.json").unwrap();
    h.set_size(json.len() as u64);
    h.set_mode(0o644);
    h.set_entry_type(tar::EntryType::Regular);
    h.set_cksum();
    let mut t = RawTar::new();
    t.bytes.extend_from_slice(h.as_bytes());
    t.data(&json);
    t.end();
    assert_err!(verify(&t.zst()), BackupError::UnsupportedHeader);
}

#[test]
fn a_header_with_a_bad_checksum_is_refused() {
    let f = Fixture::standard();
    let mut t = tar_with(&f, |_| {});
    t.end();
    // First header after the manifest entry: flip a mode digit.
    let json_blocks = manifest_json(&f).len().div_ceil(512);
    let off = 512 * (1 + json_blocks) + 101;
    t.bytes[off] ^= 0x01;
    assert_err!(verify(&t.zst()), BackupError::Corrupt(_));
}

// ---- sizes, digests, modes -------------------------------------------------

#[test]
fn an_archived_size_that_differs_from_the_manifest_is_refused() {
    let f = Fixture::standard();
    let mut t = tar_with(&f, |e| {
        let i = index_of(e, "data/shard-0/vectors.bin");
        e[i].1.as_mut().unwrap().push(0);
    });
    t.end();
    assert_err!(
        verify(&t.zst()),
        BackupError::SizeMismatch {
            declared: 1000,
            actual: 1001,
            ..
        }
    );
}

#[test]
fn a_declared_size_that_differs_from_matching_content_is_refused() {
    // The digest is right for the archived bytes; only the size disagrees.
    let mut f = Fixture::standard();
    f.manifest.files[2].size = 999;
    let mut t = tar_with(&f, |_| {});
    t.end();
    assert_err!(
        verify(&t.zst()),
        BackupError::SizeMismatch {
            declared: 999,
            actual: 1000,
            ..
        }
    );
}

#[test]
fn a_corrupted_byte_fails_the_digest() {
    let f = Fixture::standard();
    for path in ["data/shard-0/vectors.bin", "auth/auth.kdb"] {
        let mut t = tar_with(&f, |e| {
            let i = index_of(e, path);
            e[i].1.as_mut().unwrap()[3] ^= 0x40;
        });
        t.end();
        let r = verify(&t.zst());
        assert!(
            matches!(&r, Err(BackupError::HashMismatch(p)) if p == path),
            "{path}: {r:?}"
        );
    }
}

#[test]
fn a_digest_for_other_bytes_is_refused() {
    let mut f = Fixture::standard();
    f.manifest.files[3].sha256 = sha_hex(b"something else");
    let mut t = tar_with(&f, |_| {});
    t.end();
    assert_err!(verify(&t.zst()), BackupError::HashMismatch(_));
}

#[test]
fn an_archived_mode_that_differs_from_the_manifest_is_refused() {
    let f = Fixture::standard();
    for path in ["auth/auth.kdb", "data/shard-0"] {
        let mut t = tar_with(&f, |e| {
            let i = index_of(e, path);
            e[i].2 = 0o777;
        });
        t.end();
        let r = verify(&t.zst());
        assert!(
            matches!(&r, Err(BackupError::ModeMismatch(p)) if p == path),
            "{path}: {r:?}"
        );
    }
}

// ---- the manifest entry ----------------------------------------------------

#[test]
fn a_manifest_that_is_not_the_first_entry_is_refused() {
    let f = Fixture::standard();
    let json = manifest_json(&f);
    let mut t = RawTar::new();
    t.dir("data", 0o755);
    t.file("manifest.json", 0o644, &json);
    t.end();
    assert_err!(verify(&t.zst()), BackupError::ManifestNotFirst);

    for name in [
        "./manifest.json",
        "manifest.json/",
        "MANIFEST.JSON",
        "manifest",
    ] {
        let mut t = RawTar::new();
        t.header(name.as_bytes(), REGULAR, 0o644, json.len() as u64, &json);
        t.end();
        let r = verify(&t.zst());
        assert!(
            matches!(r, Err(BackupError::ManifestNotFirst)),
            "{name:?}: {r:?}"
        );
    }

    // Bytes hidden after the terminating NUL of the name field.
    let mut t = RawTar::new();
    t.header(
        b"manifest.json\0x",
        REGULAR,
        0o644,
        json.len() as u64,
        &json,
    );
    t.end();
    assert_err!(verify(&t.zst()), BackupError::Corrupt(_));

    let mut t = RawTar::new();
    t.header(b"manifest.json", DIRECTORY, 0o755, 0, &[]);
    t.end();
    assert_err!(verify(&t.zst()), BackupError::ManifestNotFirst);

    let mut t = RawTar::new();
    t.end();
    assert_err!(verify(&t.zst()), BackupError::ManifestNotFirst);
}

#[test]
fn an_unknown_schema_in_a_bundle_is_refused() {
    let mut f = Fixture::standard();
    f.manifest.schema = "skeg-full-backup-v2".into();
    let mut t = tar_with(&f, |_| {});
    t.end();
    assert_err!(verify(&t.zst()), BackupError::UnknownSchema(_));
}

#[test]
fn an_oversized_manifest_is_refused_before_it_is_read() {
    // The header claims a terabyte and no data follows: the size alone must
    // decide, before any read or allocation.
    let mut t = RawTar::new();
    t.header(b"manifest.json", REGULAR, 0o644, 1 << 40, &[]);
    assert_err!(
        verify(&t.zst()),
        BackupError::ManifestTooLarge {
            size: 1_099_511_627_776,
            limit: MAX_MANIFEST_BYTES
        }
    );

    let mut t = RawTar::new();
    t.header(
        b"manifest.json",
        REGULAR,
        0o644,
        MAX_MANIFEST_BYTES + 1,
        &[],
    );
    assert_err!(verify(&t.zst()), BackupError::ManifestTooLarge { .. });
}

#[test]
fn a_restricted_manifest_limit_is_exact() {
    let f = Fixture::standard();
    let bundle = f.bundle();
    let len = f.manifest.to_json(&Limits::default()).unwrap().len() as u64;
    let at = |n| Limits::restricted(n, backup::MAX_FILES, MAX_PATH_BYTES).unwrap();
    assert!(backup::verify(bundle.as_slice(), &at(len)).is_ok());
    let r = backup::verify(bundle.as_slice(), &at(len - 1));
    assert!(
        matches!(r, Err(BackupError::ManifestTooLarge { .. })),
        "{r:?}"
    );
    let r = f.try_bundle(&at(len - 1));
    assert!(
        matches!(r, Err(BackupError::ManifestTooLarge { .. })),
        "{r:?}"
    );
}

// ---- long names ------------------------------------------------------------

fn long_fixture() -> (Fixture, String) {
    let mut f = Fixture::standard();
    let long = format!("data/shard-0/{}", "n".repeat(150));
    f.add_file(&long, 0o644, b"long".to_vec());
    (f, long)
}

#[test]
fn a_long_name_round_trips_through_the_raw_writer() {
    let (f, _) = long_fixture();
    let mut t = tar_with(&f, |_| {});
    t.end();
    assert!(verify(&t.zst()).is_ok());
}

#[test]
fn a_long_name_that_disagrees_with_its_header_is_refused() {
    let (f, long) = long_fixture();
    let json = manifest_json(&f);
    let mut t = RawTar::new();
    t.file("manifest.json", 0o644, &json);
    for (path, data, mode) in f.entries() {
        if path == long {
            t.longname(long.as_bytes());
            t.header(b"data/shard-0/other", REGULAR, mode, 4, b"long");
            continue;
        }
        match data {
            None => t.dir(&path, mode),
            Some(d) => t.file(&path, mode, &d),
        };
    }
    t.end();
    assert_err!(verify(&t.zst()), BackupError::Corrupt(_));
}

#[test]
fn malformed_long_name_entries_are_refused() {
    let (f, long) = long_fixture();
    let json = manifest_json(&f);
    let build = |hook: &dyn Fn(&mut RawTar)| {
        let mut t = RawTar::new();
        t.file("manifest.json", 0o644, &json);
        for (path, data, mode) in f.entries() {
            if path == long {
                hook(&mut t);
                t.header(long.as_bytes(), REGULAR, mode, 4, b"long");
                continue;
            }
            match data {
                None => t.dir(&path, mode),
                Some(d) => t.file(&path, mode, &d),
            };
        }
        t.end();
        verify(&t.zst())
    };
    // Two long names for one member.
    let r = build(&|t| {
        t.longname(long.as_bytes());
        t.longname(long.as_bytes());
    });
    assert!(matches!(r, Err(BackupError::Corrupt(_))), "{r:?}");
    // No NUL terminator.
    let r = build(&|t| {
        t.header(
            b"././@LongLink",
            GNU_LONGNAME,
            0o644,
            long.len() as u64,
            long.as_bytes(),
        );
    });
    assert!(matches!(r, Err(BackupError::Corrupt(_))), "{r:?}");
    // An interior NUL.
    let r = build(&|t| {
        let mut d = long.as_bytes().to_vec();
        d[20] = 0;
        d.push(0);
        t.header(b"././@LongLink", GNU_LONGNAME, 0o644, d.len() as u64, &d);
    });
    assert!(matches!(r, Err(BackupError::Corrupt(_))), "{r:?}");
}

#[test]
fn a_long_name_over_the_path_limit_is_refused_before_it_is_read() {
    let f = Fixture::standard();
    let mut t = RawTar::new();
    t.file("manifest.json", 0o644, &manifest_json(&f));
    t.header(b"././@LongLink", GNU_LONGNAME, 0o644, 1 << 40, &[]);
    let r = verify(&t.zst());
    assert!(matches!(r, Err(BackupError::PathTooLong { .. })), "{r:?}");

    let mut t = RawTar::new();
    t.file("manifest.json", 0o644, &manifest_json(&f));
    let path = vec![b'a'; MAX_PATH_BYTES + 1];
    t.longname(&path);
    t.header(&path, REGULAR, 0o644, 0, &[]);
    t.end();
    let r = verify(&t.zst());
    assert!(matches!(r, Err(BackupError::PathTooLong { .. })), "{r:?}");
}

#[test]
fn a_long_name_with_no_member_after_it_is_refused() {
    let f = Fixture::standard();
    let mut t = tar_with(&f, |_| {});
    t.longname(b"data/shard-0/dangling");
    t.end();
    assert!(verify(&t.zst()).is_err());
}

// ---- end of archive and zstd framing ----------------------------------------

#[test]
fn bytes_after_the_end_of_the_archive_are_refused() {
    let f = Fixture::standard();
    let mut t = tar_with(&f, |_| {});
    t.end();
    let base = t.bytes.clone();

    // Zero padding up to a 10240-byte record is the only tolerated tail.
    let mut padded = base.clone();
    padded.resize(base.len().next_multiple_of(10240), 0);
    assert!(verify(&zst(&padded)).is_ok());

    let mut over = padded.clone();
    over.extend_from_slice(&[0; 512]);
    let r = verify(&zst(&over));
    assert!(
        matches!(r, Err(BackupError::TrailingData)),
        "zeros past a record: {r:?}"
    );

    for tail in [&b"x"[..], &[0u8; 1][..], &[0u8; 511][..]] {
        let mut b = base.clone();
        b.extend_from_slice(tail);
        let r = verify(&zst(&b));
        assert!(
            matches!(r, Err(BackupError::TrailingData)),
            "tail {}: {r:?}",
            tail.len()
        );
    }

    // A whole second archive after the end markers.
    let mut b = base.clone();
    b.extend_from_slice(&base);
    assert_err!(verify(&zst(&b)), BackupError::TrailingData);

    // Non-zero byte inside the second end block.
    let mut b = base.clone();
    let n = b.len();
    b[n - 1] = 1;
    assert_err!(verify(&zst(&b)), BackupError::TrailingData);
}

#[test]
fn a_missing_end_marker_is_truncation() {
    let f = Fixture::standard();
    let t = tar_with(&f, |_| {});
    assert_err!(verify(&zst(&t.bytes)), BackupError::Truncated);
    let mut b = t.bytes.clone();
    b.extend_from_slice(&[0; 512]);
    assert_err!(verify(&zst(&b)), BackupError::Truncated);
}

#[test]
fn truncation_at_every_tar_block_boundary_is_refused() {
    let f = Fixture::standard();
    let mut t = tar_with(&f, |_| {});
    t.end();
    assert_eq!(t.bytes.len() % 512, 0);
    for cut in (0..t.bytes.len()).step_by(512) {
        let r = verify(&zst(&t.bytes[..cut]));
        assert!(matches!(r, Err(BackupError::Truncated)), "cut {cut}: {r:?}");
    }
}

#[test]
fn truncation_inside_tar_blocks_is_refused() {
    let f = Fixture::standard();
    let mut t = tar_with(&f, |_| {});
    t.end();
    for cut in (1..t.bytes.len()).step_by(97) {
        let r = verify(&zst(&t.bytes[..cut]));
        assert!(matches!(r, Err(BackupError::Truncated)), "cut {cut}: {r:?}");
    }
}

#[test]
fn truncation_at_every_compressed_byte_is_refused() {
    let bundle = Fixture::standard().bundle();
    for cut in 0..bundle.len() {
        let r = verify(&bundle[..cut]);
        assert!(
            matches!(r, Err(BackupError::Truncated)),
            "cut {cut}/{}: {r:?}",
            bundle.len()
        );
    }
}

#[test]
fn bytes_after_the_zstd_frame_are_refused() {
    let f = Fixture::standard();
    let bundle = f.bundle();
    let mut tails: Vec<Vec<u8>> = vec![
        b"x".to_vec(),
        vec![0],
        zst(b""),
        bundle.clone(),
        // A skippable frame: magic 0x184D2A50, length 4, payload.
        vec![0x50, 0x2a, 0x4d, 0x18, 4, 0, 0, 0, 1, 2, 3, 4],
    ];
    for tail in tails.drain(..) {
        let mut b = bundle.clone();
        b.extend_from_slice(&tail);
        let r = verify(&b);
        assert!(
            matches!(r, Err(BackupError::TrailingData)),
            "tail {}: {r:?}",
            tail.len()
        );
    }
}

#[test]
fn a_corrupted_compressed_byte_is_refused_unless_it_decodes_to_the_same_archive() {
    // Some bits of an entropy-coded block are padding a decoder ignores; a
    // flip there yields the same archive and is accepted, every other flip
    // is refused.
    let bundle = Fixture::standard().bundle();
    let archive = unzst(&bundle);
    let mut refused = 0;
    for i in 0..bundle.len() {
        let mut b = bundle.clone();
        b[i] ^= 0x10;
        match verify(&b) {
            Err(_) => refused += 1,
            Ok(v) => {
                assert_eq!(
                    zstd::stream::decode_all(b.as_slice()).unwrap(),
                    archive,
                    "flip at {i}"
                );
                assert_ne!(v.bundle_sha256, sha_hex(&bundle));
            }
        }
    }
    assert!(
        refused > bundle.len() * 9 / 10,
        "{refused}/{}",
        bundle.len()
    );
}

#[test]
fn an_uncompressed_archive_is_refused() {
    let f = Fixture::standard();
    let mut t = tar_with(&f, |_| {});
    t.end();
    assert_err!(verify(&t.bytes), BackupError::Corrupt(_));
}

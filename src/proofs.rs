//! Kani harnesses for the pure decision rules of the backup format and the
//! password reader.
//!
//! Each harness states its bound. Inside the bound every input is covered;
//! outside it nothing is claimed. Each one also covers its accepting and its
//! refusing branch, so that no assertion holds vacuously.

// `kani` is a cfg only Kani sets.
#![allow(unexpected_cfgs)]

#[cfg(kani)]
mod harnesses {
    use crate::auth::secret::{self, MAX_SECRET_BYTES, READ_CAP, SecretError};
    use crate::backup::archive::{check_long_name_size, long_name_well_formed, name_end};
    use crate::backup::manifest::{
        Kind, ModeRule, OrderRule, PathRule, checked_total, dir_mode_rule, file_mode_rule,
        order_rule, path_rule,
    };
    use crate::backup::{BackupError, Limits, MAX_FILES, MAX_MANIFEST_BYTES, MAX_PATH_BYTES};

    // ---------------------------------------------------------------- helpers

    /// A symbolic byte string of at most `N` bytes, each drawn from `alphabet`.
    fn any_bytes<const N: usize>(alphabet: &[u8]) -> ([u8; N], usize) {
        let mut buf = [0u8; N];
        for b in &mut buf {
            let i: u8 = kani::any();
            kani::assume((i as usize) < alphabet.len());
            *b = alphabet[i as usize];
        }
        let len: usize = kani::any();
        kani::assume(len <= N);
        (buf, len)
    }

    fn contains(hay: &[u8], needle: &[u8]) -> bool {
        hay.len() >= needle.len()
            && (0..=hay.len() - needle.len()).any(|i| &hay[i..i + needle.len()] == needle)
    }

    /// A path limit that `Limits` can hold.
    fn any_max_path() -> usize {
        let max_path: usize = kani::any();
        kani::assume(max_path <= MAX_PATH_BYTES);
        max_path
    }

    // ------------------------------------------------------------ path rules

    /// Specification of an accepted bundle path, stated on substrings rather
    /// than on a split into components.
    fn path_spec(p: &[u8], file: bool, max: usize) -> bool {
        let normalized = !p.is_empty()
            && p[0] != b'/'
            && p[p.len() - 1] != b'/'
            && !contains(p, b"//")
            && p != b"."
            && !p.starts_with(b"./")
            && !p.ends_with(b"/.")
            && !contains(p, b"/./")
            && p != b".."
            && !p.starts_with(b"../")
            && !p.ends_with(b"/..")
            && !contains(p, b"/../");
        let printable = p.iter().all(|&b| (0x20..0x7f).contains(&b) && b != b'\\');
        let under =
            |root: &[u8]| p == root || (p.starts_with(root) && p.get(root.len()) == Some(&b'/'));
        let rooted = under(b"data") || under(b"auth");
        let nested = !file || p.contains(&b'/');
        let auth_ok = !under(b"auth")
            || if file {
                p == b"auth/auth.kdb" || p == b"auth/auth.kdb.quotas"
            } else {
                p == b"auth"
            };
        p.len() <= max && normalized && printable && rooted && nested && auth_ok
    }

    /// Checks the rules on `p` and returns whether it was accepted.
    fn check_path_against_spec(p: &[u8], file: bool, max_path: usize) -> bool {
        let kind = if file { Kind::File } else { Kind::Dir };
        let verdict = path_rule(p, kind, max_path);
        let accepted = verdict.is_ok();
        if verdict == Err(PathRule::TooLong) {
            assert!(p.len() > max_path, "only a path over the limit is too long");
        }
        if accepted {
            assert!(
                !p.is_empty() && p[0] != b'/',
                "an accepted path is relative"
            );
            assert!(
                p.split(|&b| b == b'/')
                    .all(|c| !c.is_empty() && c != b"." && c != b".."),
                "an accepted path has no empty, . or .. component"
            );
            assert!(!p.contains(&0), "an accepted path has no NUL");
            assert!(p.len() <= max_path, "an accepted path is within the limit");
            assert!(
                p.starts_with(b"data/") || p.starts_with(b"auth/") || p == b"data" || p == b"auth",
                "an accepted path is under data/ or auth/"
            );
        }
        assert!(
            accepted == path_spec(p, file, max_path),
            "accepted iff the spec holds"
        );
        accepted
    }

    /// Bound: paths of 0..=8 bytes over `/ . NUL a d t u h`, both kinds, every
    /// path limit up to the default.
    #[kani::proof]
    #[kani::unwind(11)]
    fn path_rules() {
        let (buf, len) = any_bytes::<8>(b"/.\0adtuh");
        let file: bool = kani::any();
        let accepted = check_path_against_spec(&buf[..len], file, any_max_path());
        kani::cover!(accepted && file, "a file path is accepted");
        kani::cover!(accepted && !file, "a directory path is accepted");
        kani::cover!(!accepted, "a path is refused");
    }

    /// Bound: `auth/` followed by 0..=8 bytes over `a u t h . k d b /`, so that
    /// `auth/auth.kdb` is in the domain (`auth/auth.kdb.quotas` is not).
    #[kani::proof]
    #[kani::unwind(15)]
    fn path_rules_under_auth() {
        let (suffix, len) = any_bytes::<8>(b"auth.kdb/");
        let mut p = [0u8; 13];
        p[..5].copy_from_slice(b"auth/");
        p[5..5 + len].copy_from_slice(&suffix[..len]);
        // The only accepted directory, `auth`, has no `auth/` prefix.
        let file: bool = kani::any();
        let accepted = check_path_against_spec(&p[..5 + len], file, any_max_path());
        kani::cover!(accepted && file, "a file path is accepted");
        kani::cover!(
            !accepted && file && len == 8,
            "a file path of full length is refused"
        );
    }

    // ------------------------------------------------------ ordering of paths

    /// Every path of 0..=2 bytes over `a b`.
    const SHORT: [&[u8]; 7] = [b"", b"a", b"b", b"aa", b"ab", b"ba", b"bb"];

    /// Bound: 0..=4 entries, each a path of 0..=2 bytes over `a b`, checked
    /// as `Manifest::validate` does: each against the one before it.
    #[kani::proof]
    #[kani::unwind(6)]
    fn order_is_strictly_increasing() {
        const N: usize = 4;
        let pick: [u8; N] = kani::any();
        let count: usize = kani::any();
        kani::assume(count <= N);
        let path = |i: usize| {
            kani::assume((pick[i] as usize) < SHORT.len());
            SHORT[pick[i] as usize]
        };

        let mut first_error = None;
        for j in 1..count {
            if let Err(e) = order_rule(path(j - 1), path(j)) {
                first_error = Some((j, e));
                break;
            }
        }

        let sorted = (0..count).all(|j| (0..j).all(|i| path(i) < path(j)));
        let has_duplicate = (0..count).any(|j| (0..j).any(|i| path(i) == path(j)));
        if has_duplicate {
            assert!(first_error.is_some(), "a duplicate is refused");
        }
        assert!(
            first_error.is_none() == sorted,
            "accepted iff every pair is in strictly increasing order"
        );
        if let Some((j, e)) = first_error {
            let (a, b) = (path(j - 1), path(j));
            match e {
                OrderRule::Duplicate => assert!(a == b, "a duplicate error names an equal pair"),
                OrderRule::Unsorted => assert!(a > b, "an order error names a decreasing pair"),
            }
        }
        kani::cover!(
            first_error.is_none() && count == N,
            "four entries are accepted"
        );
        kani::cover!(
            matches!(first_error, Some((_, OrderRule::Duplicate))),
            "a duplicate is refused"
        );
        kani::cover!(
            matches!(first_error, Some((_, OrderRule::Unsorted))),
            "an out-of-order pair is refused"
        );
        kani::cover!(
            has_duplicate && matches!(first_error, Some((_, OrderRule::Unsorted))),
            "a non-adjacent duplicate is caught as disorder"
        );
    }

    // ----------------------------------------------------------------- limits

    /// Bound: none, every `u64`/`usize`/`usize` triple.
    #[kani::proof]
    fn restricted_limits_only_tighten() {
        let (m, f, p): (u64, usize, usize) = (kani::any(), kani::any(), kani::any());
        let d = Limits::default();
        match Limits::restricted(m, f, p) {
            Ok(l) => {
                assert!(
                    l.max_manifest_bytes() == m && l.max_files() == f && l.max_path_bytes() == p,
                    "restricted keeps the requested values"
                );
                assert!(
                    l.max_manifest_bytes() <= d.max_manifest_bytes()
                        && l.max_files() <= d.max_files()
                        && l.max_path_bytes() <= d.max_path_bytes(),
                    "restricted never raises a limit"
                );
                kani::cover!(true, "a limit is accepted");
            }
            Err(e) => {
                assert!(
                    m > MAX_MANIFEST_BYTES || f > MAX_FILES || p > MAX_PATH_BYTES,
                    "only a raised limit is refused"
                );
                assert!(
                    matches!(e, BackupError::LimitAboveDefault(_)),
                    "the refusal names the limit"
                );
                kani::cover!(true, "a limit is refused");
            }
        }
    }

    /// Bound: 0..=3 sizes, each any `u64`.
    #[kani::proof]
    #[kani::unwind(5)]
    fn total_size_overflow_is_detected() {
        let sizes: [u64; 3] = kani::any();
        let n: usize = kani::any();
        kani::assume(n <= 3);
        let exact: u128 = sizes[..n].iter().map(|&s| u128::from(s)).sum();
        let total = checked_total(sizes[..n].iter().copied());
        match total {
            Some(t) => assert!(u128::from(t) == exact, "a total that fits is exact"),
            None => assert!(
                exact > u128::from(u64::MAX),
                "an overflow is reported only past u64::MAX"
            ),
        }
        assert!(
            total.is_none() == (exact > u128::from(u64::MAX)),
            "overflow is reported iff the sum exceeds u64"
        );
        kani::cover!(total.is_some() && n == 3, "three sizes fit");
        kani::cover!(total.is_none(), "a sum overflows");
    }

    // ------------------------------------------------------------------ modes

    /// Bound: every `u32` mode; a path under `auth/` and one under `data/`.
    #[kani::proof]
    fn bundle_mode_rules() {
        let mode: u32 = kani::any();
        let auth: bool = kani::any();
        let path = if auth {
            "auth/auth.kdb"
        } else {
            "data/shard-0/f"
        };
        let file = file_mode_rule(path, mode);
        let file_ok = file.is_ok();
        let dir_ok = dir_mode_rule(mode).is_ok();
        if let Err(rule) = file {
            assert!(
                (rule == ModeRule::BeyondPermissions) == (mode > 511),
                "a mode above 0777 is reported as such"
            );
        }
        assert!(
            dir_ok == (mode <= 511),
            "a directory mode is accepted iff it is within 0777"
        );
        let owner_only = mode % 64 == 0 && mode <= 0o700;
        if auth {
            assert!(
                file_ok == owner_only,
                "an auth file mode is accepted iff owner-only within 0777"
            );
        } else {
            assert!(
                file_ok == (mode <= 511),
                "a data file mode is accepted iff it is within 0777"
            );
        }
        kani::cover!(auth && file_ok, "an auth file mode is accepted");
        kani::cover!(
            auth && !file_ok && mode <= 511,
            "a group or world auth mode is refused"
        );
        kani::cover!(
            !auth && file_ok && !owner_only,
            "a shared data file mode is accepted"
        );
        kani::cover!(!dir_ok, "a mode above 0777 is refused");
    }

    /// Bound: every `u32` mode, file-type bits included.
    #[kani::proof]
    fn secret_file_mode_rule() {
        let mode: u32 = kani::any();
        let ok = secret::private_mode(mode);
        assert!(
            ok == (mode % 64 == 0),
            "a password file is accepted iff it has no group or other bits"
        );
        kani::cover!(ok && mode == 0o100_600, "a 0600 regular file is accepted");
        kani::cover!(!ok, "a shared password file is refused");
    }

    // ----------------------------------------------------------------- secret

    /// Bound: none; the input length is any `u64`, the buffer is abstracted to
    /// its length (`read_to_end` on `take(READ_CAP)` reads `min(n, READ_CAP)`).
    #[kani::proof]
    fn secret_length_limit() {
        let len: usize = kani::any();
        assert!(
            secret::over_limit(len) == (len > 65_536),
            "over the limit iff longer than 64 KiB"
        );
        let input: u64 = kani::any();
        let read = input.min(READ_CAP);
        let refused = secret::over_limit(usize::try_from(read).unwrap());
        assert!(
            refused == (input > MAX_SECRET_BYTES as u64),
            "an input is refused iff it exceeds 64 KiB"
        );
        kani::cover!(refused, "an oversized input is refused");
        kani::cover!(
            !refused && input == MAX_SECRET_BYTES as u64,
            "an input of exactly 64 KiB is read"
        );
    }

    /// Bound: secrets of 0..=4 bytes, each any `u8`.
    #[kani::proof]
    #[kani::unwind(6)]
    fn secret_newline_and_empty() {
        let bytes: [u8; 4] = kani::any();
        let n: usize = kani::any();
        kani::assume(n <= 4);
        let raw = bytes[..n].to_vec();
        let expected = match raw.split_last() {
            Some((b'\n', rest)) => rest,
            _ => &raw[..],
        };
        match secret::finish(raw.clone()) {
            Ok(v) => {
                assert!(v == expected, "only one trailing newline is dropped");
                assert!(raw.len() - v.len() <= 1, "at most one byte is removed");
                assert!(!v.is_empty(), "an accepted secret is not empty");
                kani::cover!(v.last() == Some(&b'\n'), "a second newline is kept");
            }
            Err(e) => {
                assert!(
                    matches!(e, SecretError::Empty),
                    "only an empty secret is refused"
                );
                assert!(
                    raw.is_empty() || raw == b"\n",
                    "refused iff empty after one newline is dropped"
                );
                kani::cover!(raw == b"\n", "a lone newline is refused");
            }
        }
    }

    // ------------------------------------------------------------ tar helpers

    /// Bound: every 100-byte name field (the full GNU field).
    #[kani::proof]
    #[kani::unwind(102)]
    fn name_field_total() {
        let field: [u8; 100] = kani::any();
        let first_nul = field.iter().position(|&b| b == 0);
        let end = first_nul.unwrap_or(100);
        let clean = field[end..].iter().all(|&b| b == 0);
        match name_end(&field) {
            Some(len) => {
                assert!(clean, "a name is accepted only with zeros after its end");
                assert!(len == end, "the name is the bytes before the first NUL");
                kani::cover!(len == 100, "a full-width name is accepted");
                kani::cover!(len == 0, "an empty name field is read");
            }
            None => {
                assert!(!clean, "a name is refused only with bytes after its end");
                kani::cover!(true, "bytes after a name are refused");
            }
        }
    }

    /// Bound: every `u64` size; every path limit up to the default.
    #[kani::proof]
    fn long_name_size_is_checked_first() {
        let size: u64 = kani::any();
        let limit: usize = kani::any();
        kani::assume(limit <= MAX_PATH_BYTES);
        match check_long_name_size(size, limit) {
            Ok(()) => {
                assert!(
                    size <= limit as u64 + 1,
                    "an accepted long name fits a path and its NUL"
                );
                kani::cover!(
                    size == limit as u64 + 1,
                    "a long name of exactly the limit is read"
                );
            }
            Err(e) => {
                assert!(
                    size > limit as u64 + 1,
                    "only a long name over the limit is refused"
                );
                assert!(
                    matches!(e, BackupError::PathTooLong { len, limit: l } if len as u64 == size - 1 && l == limit),
                    "the refusal reports the path length"
                );
                kani::cover!(true, "an oversized long name is refused");
            }
        }
    }

    /// Bound: stored long names of 0..=6 bytes, each any `u8`.
    #[kani::proof]
    #[kani::unwind(8)]
    fn long_name_terminator() {
        let bytes: [u8; 6] = kani::any();
        let n: usize = kani::any();
        kani::assume(n <= 6);
        let stored = &bytes[..n];
        let spec = n >= 2 && stored[n - 1] == 0 && (0..n - 1).all(|i| stored[i] != 0);
        let ok = long_name_well_formed(stored);
        assert!(
            ok == spec,
            "accepted iff non-empty with exactly one NUL, at the end"
        );
        kani::cover!(ok, "a long name is accepted");
        kani::cover!(
            !ok && n >= 2 && stored[n - 1] == 0,
            "a long name with an inner NUL is refused"
        );
        kani::cover!(!ok && stored == [0], "a lone NUL is refused");
    }
}

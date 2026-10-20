//! `read_secret` against a reference model, on files of arbitrary content
//! and mode; no error ever carries the content.

#![cfg(unix)]

mod backup_fixture;
mod prop_support;

use std::os::unix::fs::PermissionsExt;

use prop_support::{CASES, LONG_CASES};
use proptest::prelude::*;
use proptest::test_runner::Config;
use skeg_cli::auth::secret::{MAX_SECRET_BYTES, SecretError, SecretSource, read_secret};

const REGRESSIONS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/proptest-regressions/prop_secret.txt"
);

fn cfg(cases: u32) -> Config {
    prop_support::config(cases, REGRESSIONS)
}

#[derive(Debug, PartialEq, Eq)]
enum Model {
    Ok(Vec<u8>),
    TooLarge,
    Empty,
    Permissions,
    Unreadable,
}

fn model(content: &[u8], mode: u32, readable: bool) -> Model {
    if !readable {
        return Model::Unreadable;
    }
    if mode & 0o077 != 0 {
        return Model::Permissions;
    }
    if content.len() > MAX_SECRET_BYTES {
        return Model::TooLarge;
    }
    let body = content.strip_suffix(b"\n").unwrap_or(content);
    if body.is_empty() {
        Model::Empty
    } else {
        Model::Ok(body.to_vec())
    }
}

/// A content of interesting length: around the limit, or small.
#[derive(Clone)]
struct Content(Vec<u8>);

impl std::fmt::Debug for Content {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let tail = &self.0[self.0.len().saturating_sub(8)..];
        write!(f, "Content(len {}, ends {:?})", self.0.len(), tail)
    }
}

fn content() -> impl Strategy<Value = Content> {
    const M: usize = MAX_SECRET_BYTES;
    let len = prop_oneof![
        3 => 0usize..64,
        2 => (M - 2)..=(M + 2),
        1 => 0usize..=(70 * 1024),
    ];
    let fill = prop_oneof![
        Just(None),
        Just(Some(b'\n')),
        Just(Some(b'a')),
        Just(Some(0u8)),
    ];
    (len, fill, any::<u64>(), 0usize..4).prop_map(|(len, fill, seed, newlines)| {
        let mut s = seed | 1;
        let mut v: Vec<u8> = (0..len)
            .map(|_| match fill {
                Some(b) => b,
                None => {
                    s ^= s << 13;
                    s ^= s >> 7;
                    s ^= s << 17;
                    s as u8
                }
            })
            .collect();
        // Trailing newlines, replacing the last bytes so the length stays
        // where it was drawn.
        let k = newlines.min(v.len());
        let n = v.len();
        v[n - k..].fill(b'\n');
        Content(v)
    })
}

fn mode() -> impl Strategy<Value = u32> {
    prop_oneof![
        4 => Just(0o600),
        1 => Just(0o400),
        1 => 0u32..=0o777,
    ]
}

fn check(content: &Content, mode: u32) -> Result<(), TestCaseError> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("pw");
    std::fs::write(&path, &content.0).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();

    let got = read_secret(&SecretSource::File(path.clone()));
    // Whether the owner can open it depends on the mode and on privileges.
    let readable = std::fs::File::open(&path).is_ok();
    let want = model(&content.0, mode, readable);
    match (&got, &want) {
        (Ok(a), Model::Ok(b)) => prop_assert!(a == b, "content differs from the model"),
        (Err(SecretError::TooLarge), Model::TooLarge)
        | (Err(SecretError::Empty), Model::Empty)
        | (Err(SecretError::Permissions(_)), Model::Permissions)
        | (Err(SecretError::Io(_)), Model::Unreadable) => {}
        _ => prop_assert!(
            false,
            "got {:?}, model {:?}",
            got.as_ref().map(Vec::len),
            match &want {
                Model::Ok(b) => format!("Ok(len {})", b.len()),
                other => format!("{other:?}"),
            }
        ),
    }
    if let Err(e) = &got {
        let text = format!("{e} {e:?}");
        let body = content.0.strip_suffix(b"\n").unwrap_or(&content.0);
        // Every content of 4 bytes or more must be absent; shorter ones can
        // occur in the fixed text by chance.
        if body.len() >= 4 {
            prop_assert!(
                !text.as_bytes().windows(body.len()).any(|w| w == body),
                "the error carries the content: {text}"
            );
        }
    }
    Ok(())
}

proptest! {
    #![proptest_config(cfg(CASES))]

    #[test]
    fn read_secret_matches_the_model(c in content(), m in mode()) {
        check(&c, m)?;
    }
}

mod long {
    use super::*;

    proptest! {
        #![proptest_config(cfg(LONG_CASES))]

        #[test]
        #[ignore = "long run"]
        fn read_secret_matches_the_model(c in content(), m in mode()) {
            check(&c, m)?;
        }
    }
}

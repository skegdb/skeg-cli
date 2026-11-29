//! Properties of `manifest.json`: serialization round-trips, parsing never
//! panics, and whatever parses is exactly the document that was read.

mod backup_fixture;
mod prop_support;

use prop_support::{CASES, LONG_CASES, fixture};
use proptest::prelude::*;
use proptest::sample::Index;
use proptest::test_runner::Config;
use serde_json::{Map, Value};
use skeg_cli::backup::{Limits, Manifest};

const REGRESSIONS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/proptest-regressions/prop_manifest.txt"
);

fn cfg(cases: u32) -> Config {
    prop_support::config(cases, REGRESSIONS)
}

const KEYS: &[&str] = &[
    "schema",
    "created_unix_secs",
    "platform",
    "os",
    "arch",
    "server",
    "version",
    "sha256",
    "source_sha",
    "shards",
    "scope",
    "dirs",
    "files",
    "path",
    "size",
    "mode",
];

fn key() -> impl Strategy<Value = String> {
    prop_oneof![
        3 => proptest::sample::select(KEYS).prop_map(str::to_owned),
        1 => "[a-z_]{0,12}",
    ]
}

fn leaf() -> impl Strategy<Value = Value> {
    prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<u64>().prop_map(Value::from),
        any::<i64>().prop_map(Value::from),
        any::<f64>().prop_map(Value::from),
        Just(Value::from("skeg-full-backup-v1")),
        Just(Value::from("full")),
        Just(Value::from("data-only")),
        Just(Value::from("data/shard-0")),
        Just(Value::from("auth/auth.kdb")),
        Just(Value::from("../etc")),
        ".{0,20}".prop_map(Value::from),
    ]
}

/// JSON shaped like a manifest: objects keyed by manifest field names.
fn json_like() -> impl Strategy<Value = Value> {
    leaf().prop_recursive(4, 64, 8, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..6).prop_map(Value::Array),
            proptest::collection::vec((key(), inner), 0..8)
                .prop_map(|kv| Value::Object(kv.into_iter().collect::<Map<_, _>>())),
        ]
    })
}

/// An edit of a valid manifest's JSON value.
#[derive(Clone, Debug)]
enum Edit {
    /// Replace the value at a random node.
    Replace(Index, Value),
    /// Remove a key from a random object.
    Remove(Index, Index),
    /// Insert a key into a random object.
    Insert(Index, String, Value),
    /// Declare one more directory, keeping `dirs` sorted.
    AddDir(String),
    /// Repeat one declared directory or file in place.
    Repeat(bool, Index),
}

/// Directory paths a manifest must never accept.
const HOSTILE: &[&str] = &[
    "data/..",
    "data/.",
    "data//x",
    "data/shard-0/..",
    "data/shard-0/../../etc",
    "data/",
    "/data/x",
    "data\\x",
    "data/x\u{0}",
    "data/\u{7f}",
    "etc",
    "auth/x",
];

fn edit() -> impl Strategy<Value = Edit> {
    prop_oneof![
        (any::<Index>(), json_like()).prop_map(|(i, v)| Edit::Replace(i, v)),
        (any::<Index>(), any::<Index>()).prop_map(|(i, k)| Edit::Remove(i, k)),
        (any::<Index>(), key(), leaf()).prop_map(|(i, k, v)| Edit::Insert(i, k, v)),
        proptest::sample::select(HOSTILE).prop_map(|p| Edit::AddDir(p.to_owned())),
        (any::<bool>(), any::<Index>()).prop_map(|(f, i)| Edit::Repeat(f, i)),
    ]
}

#[derive(Clone)]
enum PathStep {
    Idx(usize),
    Key(String),
}

fn paths(v: &Value) -> Vec<Vec<PathStep>> {
    fn walk(v: &Value, path: &mut Vec<PathStep>, out: &mut Vec<Vec<PathStep>>) {
        out.push(path.clone());
        match v {
            Value::Array(a) => {
                for (i, x) in a.iter().enumerate() {
                    path.push(PathStep::Idx(i));
                    walk(x, path, out);
                    path.pop();
                }
            }
            Value::Object(m) => {
                for (k, x) in m {
                    path.push(PathStep::Key(k.clone()));
                    walk(x, path, out);
                    path.pop();
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk(v, &mut Vec::new(), &mut out);
    out
}

fn at<'a>(mut v: &'a mut Value, path: &[PathStep]) -> &'a mut Value {
    for step in path {
        v = match step {
            PathStep::Idx(i) => &mut v[*i],
            PathStep::Key(k) => &mut v[k.as_str()],
        };
    }
    v
}

fn apply(v: &mut Value, e: &Edit) {
    let all = paths(v);
    let objects: Vec<_> = all
        .iter()
        .filter(|p| at(&mut v.clone(), p).is_object())
        .cloned()
        .collect();
    match e {
        Edit::Replace(i, x) => *at(v, &all[i.index(all.len())]) = x.clone(),
        Edit::AddDir(p) => {
            if let Some(Value::Array(dirs)) = v.get_mut("dirs") {
                dirs.push(serde_json::json!({ "path": p, "mode": 0o755 }));
                dirs.sort_by(|a, b| a["path"].as_str().cmp(&b["path"].as_str()));
            }
        }
        Edit::Repeat(files, i) => {
            let key = if *files { "files" } else { "dirs" };
            if let Some(Value::Array(list)) = v.get_mut(key)
                && !list.is_empty()
            {
                let at = i.index(list.len());
                let copy = list[at].clone();
                list.insert(at, copy);
            }
        }
        Edit::Remove(..) | Edit::Insert(..) if objects.is_empty() => {}
        Edit::Remove(i, k) => {
            if let Value::Object(m) = at(v, &objects[i.index(objects.len())])
                && !m.is_empty()
            {
                let key = m.keys().nth(k.index(m.len())).unwrap().clone();
                m.remove(&key);
            }
        }
        Edit::Insert(i, k, x) => {
            if let Value::Object(m) = at(v, &objects[i.index(objects.len())]) {
                m.insert(k.clone(), x.clone());
            }
        }
    }
}

/// Text edits a JSON value cannot express: a repeated key and a cut.
#[derive(Clone, Debug)]
enum TextEdit {
    None,
    DuplicateKey(Index),
    Cut(Index),
}

fn text_edit() -> impl Strategy<Value = TextEdit> {
    prop_oneof![
        2 => Just(TextEdit::None),
        1 => any::<Index>().prop_map(TextEdit::DuplicateKey),
        1 => any::<Index>().prop_map(TextEdit::Cut),
    ]
}

fn apply_text(text: &mut Vec<u8>, e: &TextEdit) {
    match e {
        TextEdit::None => {}
        TextEdit::Cut(i) => text.truncate(i.index(text.len() + 1)),
        TextEdit::DuplicateKey(i) => {
            // Repeat one `"key":value` member right after itself.
            let s = String::from_utf8(text.clone()).unwrap();
            let starts: Vec<usize> = s
                .match_indices("\":")
                .filter_map(|(colon, _)| s[..colon].rfind(['{', ',']).map(|b| b + 1))
                .collect();
            if starts.is_empty() {
                return;
            }
            let start = starts[i.index(starts.len())];
            // The member ends at the next ',' or '}' at the same depth.
            let bytes = s.as_bytes();
            let (mut depth, mut in_str, mut esc) = (0i32, false, false);
            let mut end = None;
            for (j, &b) in bytes.iter().enumerate().skip(start) {
                if in_str {
                    match (esc, b) {
                        (true, _) => esc = false,
                        (false, b'\\') => esc = true,
                        (false, b'"') => in_str = false,
                        _ => {}
                    }
                    continue;
                }
                match b {
                    b'"' => in_str = true,
                    b'{' | b'[' => depth += 1,
                    b'}' | b']' if depth == 0 => {
                        end = Some(j);
                        break;
                    }
                    b'}' | b']' => depth -= 1,
                    b',' if depth == 0 => {
                        end = Some(j);
                        break;
                    }
                    _ => {}
                }
            }
            if let Some(end) = end {
                let member = s[start..end].to_owned();
                text.splice(end..end, format!(",{member}").into_bytes());
            }
        }
    }
}

/// An accepted document reads back as the parsed manifest: no key was
/// ignored, no value coerced. `source_sha` may be absent or null.
/// A normalized relative path under `data/` or `auth/`, by the format's
/// own definition.
fn normalized(path: &str) -> bool {
    let parts: Vec<&str> = path.split('/').collect();
    matches!(parts[0], "data" | "auth")
        && parts
            .iter()
            .all(|c| !c.is_empty() && *c != "." && *c != "..")
        && path.bytes().all(|b| b >= 0x20 && b != 0x7f && b != b'\\')
}

/// The structural rules, checked independently of `validate`: normalized,
/// strictly increasing, distinct paths whose parents are declared.
fn check_structure(m: &Manifest) -> Result<(), TestCaseError> {
    let dirs: Vec<&str> = m.dirs.iter().map(|d| d.path.as_str()).collect();
    let files: Vec<&str> = m.files.iter().map(|f| f.path.as_str()).collect();
    for list in [&dirs, &files] {
        for w in list.windows(2) {
            prop_assert!(
                w[0].as_bytes() < w[1].as_bytes(),
                "{:?} then {:?}",
                w[0],
                w[1]
            );
        }
    }
    for p in dirs.iter().chain(&files) {
        prop_assert!(normalized(p), "accepted path {:?}", p);
        if let Some((parent, _)) = p.rsplit_once('/') {
            prop_assert!(dirs.contains(&parent), "parent of {:?} undeclared", p);
        }
    }
    for f in &files {
        prop_assert!(!dirs.contains(f), "{:?} is both a file and a directory", f);
    }
    Ok(())
}

fn check_exact(text: &[u8], m: &Manifest) -> Result<(), TestCaseError> {
    prop_assert!(m.validate(&Limits::default()).is_ok());
    check_structure(m)?;
    let mut read: Value = serde_json::from_slice(text).unwrap();
    if let Value::Object(o) = &mut read {
        o.entry("source_sha").or_insert(Value::Null);
    }
    prop_assert_eq!(read, serde_json::to_value(m).unwrap());
    let again = m.to_json(&Limits::default()).unwrap();
    prop_assert_eq!(&Manifest::parse(&again, &Limits::default()).unwrap(), m);
    Ok(())
}

fn roundtrip(m: &Manifest) -> Result<(), TestCaseError> {
    let json = m.to_json(&Limits::default()).unwrap();
    let parsed = Manifest::parse(&json, &Limits::default())
        .map_err(|e| TestCaseError::fail(format!("own output refused: {e}")))?;
    prop_assert_eq!(&parsed, m);
    let pretty = serde_json::to_vec_pretty(m).unwrap();
    prop_assert_eq!(&Manifest::parse(&pretty, &Limits::default()).unwrap(), m);
    Ok(())
}

fn parse_any(bytes: &[u8]) -> Result<(), TestCaseError> {
    if let Ok(m) = Manifest::parse(bytes, &Limits::default()) {
        check_exact(bytes, &m)?;
    }
    Ok(())
}

fn edited(m: &Manifest, edits: &[Edit], t: &TextEdit) -> Result<(), TestCaseError> {
    let mut v = serde_json::to_value(m).unwrap();
    for e in edits {
        apply(&mut v, e);
    }
    let mut text = serde_json::to_vec(&v).unwrap();
    apply_text(&mut text, t);
    if let Ok(parsed) = Manifest::parse(&text, &Limits::default()) {
        prop_assert!(
            !matches!(t, TextEdit::DuplicateKey(_)) || text == serde_json::to_vec(&v).unwrap(),
            "a repeated key was accepted: {}",
            String::from_utf8_lossy(&text)
        );
        check_exact(&text, &parsed)?;
    }
    Ok(())
}

proptest! {
    #![proptest_config(cfg(CASES))]

    #[test]
    fn parse_inverts_to_json(f in fixture()) {
        roundtrip(&f.manifest)?;
    }

    #[test]
    fn parse_survives_arbitrary_bytes(b in proptest::collection::vec(any::<u8>(), 0..2048)) {
        parse_any(&b)?;
    }

    #[test]
    fn parse_survives_arbitrary_strings(s in ".{0,512}") {
        parse_any(s.as_bytes())?;
    }

    #[test]
    fn parse_survives_json_like_documents(v in json_like()) {
        parse_any(&serde_json::to_vec(&v).unwrap())?;
    }

    #[test]
    fn an_edited_manifest_is_refused_or_read_exactly(
        f in fixture(),
        e in proptest::collection::vec(edit(), 1..3),
        t in text_edit(),
    ) {
        edited(&f.manifest, &e, &t)?;
    }
}

mod long {
    use super::*;

    proptest! {
        #![proptest_config(cfg(LONG_CASES))]

        #[test]
        #[ignore = "long run"]
        fn parse_inverts_to_json(f in fixture()) {
            roundtrip(&f.manifest)?;
        }

        #[test]
        #[ignore = "long run"]
        fn parse_survives_arbitrary_bytes(b in proptest::collection::vec(any::<u8>(), 0..8192)) {
            parse_any(&b)?;
        }

        #[test]
        #[ignore = "long run"]
        fn parse_survives_json_like_documents(v in json_like()) {
            parse_any(&serde_json::to_vec(&v).unwrap())?;
        }

        #[test]
        #[ignore = "long run"]
        fn an_edited_manifest_is_refused_or_read_exactly(
            f in fixture(),
            e in proptest::collection::vec(edit(), 1..3),
            t in text_edit(),
        ) {
            edited(&f.manifest, &e, &t)?;
        }
    }
}

//! An index name is a name, not a path: whatever `--name` holds, `build`
//! writes under `--output` or refuses.

use std::path::Path;

fn fbin(path: &Path, n: u32, dim: u32) {
    let mut b = Vec::new();
    b.extend_from_slice(&n.to_le_bytes());
    b.extend_from_slice(&dim.to_le_bytes());
    for i in 0..n * dim {
        b.extend_from_slice(&(i as f32).to_le_bytes());
    }
    std::fs::write(path, b).unwrap();
}

#[test]
fn a_name_with_path_components_never_leaves_the_output() {
    let root = tempfile::TempDir::new().unwrap();
    let input = root.path().join("v.fbin");
    fbin(&input, 32, 4);
    let output = root.path().join("out");
    let config = skeg_vector::VamanaConfig::default();
    let built = skeg_cli::build_index(&input, &output, "x/../../../escape", &config);
    assert!(!root.path().join("escape").exists(), "the index was written outside --output (build ok: {})", built.is_ok());
}

#[test]
fn a_plain_name_is_written_under_the_output() {
    let root = tempfile::TempDir::new().unwrap();
    let input = root.path().join("v.fbin");
    fbin(&input, 32, 4);
    let output = root.path().join("out");
    skeg_cli::build_index(&input, &output, "plain", &skeg_vector::VamanaConfig::default()).unwrap();
    assert!(output.join("shard-0").join("vindex-plain").is_dir());
}

#[test]
fn a_refused_name_touches_nothing() {
    let long_ok = "a".repeat(240);
    let long_bad = "a".repeat(241);
    let refused = [
        "", ".", "..", "a..b", "../x", "x/y", "x\\y", "/abs", "a\0b", "a:b", "a b", "è", "a\n",
        long_bad.as_str(),
    ];
    for name in refused {
        let root = tempfile::TempDir::new().unwrap();
        let input = root.path().join("v.fbin");
        fbin(&input, 32, 4);
        let output = root.path().join("out");
        let Err(err) = skeg_cli::build_index(&input, &output, name, &skeg_vector::VamanaConfig::default()) else {
            panic!("name {name:?} must be refused");
        };
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput, "name {name:?}");
        assert!(!output.exists(), "name {name:?} created --output");
        let left: Vec<_> = std::fs::read_dir(root.path()).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(left, vec![std::ffi::OsString::from("v.fbin")], "name {name:?} left files");
    }
    for name in ["a", "A-z_0.9", long_ok.as_str()] {
        let root = tempfile::TempDir::new().unwrap();
        let input = root.path().join("v.fbin");
        fbin(&input, 32, 4);
        let output = root.path().join("out");
        skeg_cli::build_index(&input, &output, name, &skeg_vector::VamanaConfig::default())
            .unwrap_or_else(|e| panic!("name {name:?} refused: {e}"));
        assert!(output.join("shard-0").join(format!("vindex-{name}")).is_dir());
    }
}

#[test]
fn build_index_from_applies_the_same_rule() {
    let root = tempfile::TempDir::new().unwrap();
    let output = root.path().join("out");
    let Err(err) = skeg_cli::build_index_from(vec![0.0; 8], 2, 4, &output, "../x", &skeg_vector::VamanaConfig::default()) else {
        panic!("a path name must be refused");
    };
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    assert!(!output.exists() && !root.path().join("x").exists());
}

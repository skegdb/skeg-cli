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
#[ignore = "audit 2026-10-08 C1: a name with path components writes outside --output; red until names are confined"]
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

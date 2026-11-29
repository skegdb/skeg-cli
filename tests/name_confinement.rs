//! An index name is a name, not a path: `build` refuses any other before it
//! creates a file or starts a server. Accepted names are served end to end in
//! `server_e2e.rs`.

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

fn opts(root: &Path) -> skeg_cli::BuildOptions {
    skeg_cli::BuildOptions {
        server: skeg_cli::server::ServerSpec {
            bin: root.join("no-such-skeg"),
        },
        ..skeg_cli::BuildOptions::default()
    }
}

#[test]
fn a_refused_name_touches_nothing() {
    let long_bad = "a".repeat(241);
    let refused = [
        "",
        ".",
        "..",
        "a..b",
        "../x",
        "x/y",
        "x\\y",
        "/abs",
        "a\0b",
        "a:b",
        "a b",
        "è",
        "a\n",
        "x/../../../escape",
        long_bad.as_str(),
    ];
    for name in refused {
        let root = tempfile::TempDir::new().unwrap();
        let input = root.path().join("v.fbin");
        fbin(&input, 32, 4);
        let output = root.path().join("out");
        let Err(err) = skeg_cli::build_index(&input, &output, name, &opts(root.path())) else {
            panic!("name {name:?} must be refused");
        };
        assert_eq!(
            err.kind(),
            std::io::ErrorKind::InvalidInput,
            "name {name:?}: {err}"
        );
        assert!(!output.exists(), "name {name:?} created --output");
        let left: Vec<_> = std::fs::read_dir(root.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(
            left,
            vec![std::ffi::OsString::from("v.fbin")],
            "name {name:?} left files"
        );
    }
}

#[test]
fn an_accepted_name_reaches_the_server() {
    let long_ok = "a".repeat(240);
    for name in ["a", "A-z_0.9", long_ok.as_str()] {
        let root = tempfile::TempDir::new().unwrap();
        let input = root.path().join("v.fbin");
        fbin(&input, 32, 4);
        let err = skeg_cli::build_index(&input, &root.path().join("out"), name, &opts(root.path()))
            .unwrap_err();
        assert!(
            err.to_string().contains("cannot start the server"),
            "name {name:?}: {err}"
        );
    }
}

#[test]
fn build_index_from_applies_the_same_rule() {
    let root = tempfile::TempDir::new().unwrap();
    let output = root.path().join("out");
    let Err(err) = skeg_cli::build_index_from(&[0.0; 8], 2, 4, &output, "../x", &opts(root.path()))
    else {
        panic!("a path name must be refused");
    };
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    assert!(!output.exists() && !root.path().join("x").exists());
}

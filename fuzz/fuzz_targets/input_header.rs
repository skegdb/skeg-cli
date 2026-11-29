//! `read_vectors` and `read_header` on an arbitrary file. The first byte
//! picks the extension; the rest is the file. An accepted dataset fits in
//! the file.

#![no_main]

use std::path::PathBuf;
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use skeg_cli::{read_header, read_vectors};

fn dir() -> &'static tempfile::TempDir {
    static DIR: OnceLock<tempfile::TempDir> = OnceLock::new();
    DIR.get_or_init(|| tempfile::tempdir().expect("temp dir"))
}

fuzz_target!(|data: &[u8]| {
    let Some((&pick, body)) = data.split_first() else {
        return;
    };
    let ext = ["npy", "fbin", "bin"][usize::from(pick) % 3];
    let path: PathBuf = dir().path().join(format!("d.{ext}"));
    std::fs::write(&path, body).expect("write input");
    if let Ok((values, n, dim)) = read_vectors(&path) {
        assert_eq!(Some(values.len()), n.checked_mul(dim));
        assert!(values.len() * 4 <= body.len());
    }
    if let Ok((offset, _, _)) = read_header(&path) {
        assert!(offset <= body.len());
    }
});

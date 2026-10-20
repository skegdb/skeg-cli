//! `backup::verify` on a tar stream: the input is wrapped in a valid zstd
//! frame, so mutations reach the tar and manifest checks instead of being
//! stopped by the frame checksum.

#![no_main]

use libfuzzer_sys::fuzz_target;
use skeg_cli::backup::{Limits, verify};

fuzz_target!(|data: &[u8]| {
    let bundle = zstd::stream::encode_all(data, 1).expect("in-memory zstd");
    if let Ok(v) = verify(&bundle[..], &Limits::default()) {
        assert!(v.manifest.validate(&Limits::default()).is_ok());
    }
});

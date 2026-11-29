//! `backup::verify` on raw bundle bytes.

#![no_main]

use libfuzzer_sys::fuzz_target;
use skeg_cli::backup::{Limits, verify};

fuzz_target!(|data: &[u8]| {
    if let Ok(v) = verify(data, &Limits::default()) {
        assert!(v.manifest.validate(&Limits::default()).is_ok());
        assert_eq!(v.bundle_bytes, data.len() as u64);
    }
});

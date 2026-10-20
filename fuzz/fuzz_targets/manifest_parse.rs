//! `Manifest::parse`: never panics, and an accepted manifest serializes
//! back to a document that parses to itself.

#![no_main]

use libfuzzer_sys::fuzz_target;
use skeg_cli::backup::{Limits, Manifest};

fuzz_target!(|data: &[u8]| {
    let limits = Limits::default();
    if let Ok(m) = Manifest::parse(data, &limits) {
        let json = m.to_json(&limits).expect("an accepted manifest serializes");
        assert_eq!(
            Manifest::parse(&json, &limits).expect("own output parses"),
            m
        );
    }
});

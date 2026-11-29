//! `args::parse` on an argv split at NUL bytes. The first byte, when odd,
//! sets the password environment variable. An auth error never echoes a
//! long argument that is not part of the fixed help and message text.

#![no_main]

use std::ffi::OsString;

use libfuzzer_sys::fuzz_target;
use skeg_cli::args::{AUTH_USAGE, PASSWORD_ENV, USAGE, parse};

const ENV_VALUE: &str = "env-secret-value-0d4c1e";

fuzz_target!(|data: &[u8]| {
    let Some((&flags, rest)) = data.split_first() else {
        return;
    };
    let args: Vec<String> = rest
        .split(|&b| b == 0)
        .map(|a| String::from_utf8_lossy(a).into_owned())
        .collect();
    let env = |k: &str| (flags & 1 == 1 && k == PASSWORD_ENV).then(|| OsString::from(ENV_VALUE));
    let result = parse(&args, &env);
    if args.first().map(String::as_str) != Some("auth") {
        return;
    }
    if let Err(e) = result {
        assert!(!e.contains(ENV_VALUE), "{e}");
        for a in args.iter().filter(|a| a.len() >= 16) {
            let fixed = AUTH_USAGE.contains(a.as_str()) || USAGE.contains(a.as_str());
            assert!(
                fixed || !e.contains(a.as_str()),
                "{args:?} echoed {a:?}: {e}"
            );
        }
    }
});

//! Where a test's server writes its stderr (its log): kept after the run, pass
//! or fail, in `SKEG_TEST_EVIDENCE_DIR` when set, else in `skeg-cli-test-logs`
//! under the system temp. The path is printed to stderr.

use std::fs::OpenOptions;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::{SystemTime, UNIX_EPOCH};

/// A new log file for `name`, as the server's stderr.
pub fn stderr(name: &str) -> Stdio {
    let dir = std::env::var_os("SKEG_TEST_EVIDENCE_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("skeg-cli-test-logs"));
    std::fs::create_dir_all(&dir).expect("create the server log directory");
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = dir.join(format!("{name}-{}-{nanos}.log", std::process::id()));
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .expect("open the server log");
    eprintln!("server log: {}", path.display());
    Stdio::from(file)
}

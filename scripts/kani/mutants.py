#!/usr/bin/env python3
"""Run each mutant of the proved kernels against the harness it targets.

    python3 scripts/kani/mutants.py [name...]

Each case names, before it runs, the exact set of assertions that must fail.
Cases run one at a time through run.py, which backs the file up, mutates it,
verifies, restores it with cp and checks the restore with cmp.
"""
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
MANIFEST, ARCHIVE, LIMITS = "src/backup/manifest.rs", "src/backup/archive.rs", "src/backup/mod.rs"
SECRET = "src/auth/secret.rs"
PATH_SPEC = "accepted iff the spec holds"

MUTANTS = [
    ("parent-component-allowed", "path_rules", MANIFEST,
     '        if c == b".." {', '        if c == b"..." {',
     ["an accepted path has no empty, . or .. component", PATH_SPEC]),
    ("nul-allowed", "path_rules", MANIFEST,
     "b < 0x20 || b == 0x7f", "b < 0x00 || b == 0x7f",
     ["an accepted path has no NUL", PATH_SPEC]),
    ("auth-prefix-allowed", "path_rules_under_auth", MANIFEST,
     "Kind::File => path == AUTH_STORE.as_bytes() ||", 'Kind::File => path.starts_with(b"auth/auth") ||',
     [PATH_SPEC]),
    ("duplicate-allowed", "order_is_strictly_increasing", MANIFEST,
     "std::cmp::Ordering::Equal => Err(OrderRule::Duplicate),", "std::cmp::Ordering::Equal => Ok(()),",
     ["a duplicate is refused", "accepted iff every pair is in strictly increasing order"]),
    ("files-limit-raised", "restricted_limits_only_tighten", LIMITS,
     "if max_files > MAX_FILES {", "if max_files > MAX_FILES + 1 {",
     ["restricted never raises a limit"]),
    ("total-wraps", "total_size_overflow_is_detected", MANIFEST,
     "|acc, size| acc.checked_add(size)", "|acc, size| Some(acc.wrapping_add(size))",
     ["a total that fits is exact", "overflow is reported iff the sum exceeds u64"]),
    ("auth-group-allowed", "bundle_mode_rules", MANIFEST,
     'path.starts_with("auth/") && mode & 0o077 != 0', 'path.starts_with("auth/") && mode & 0o007 != 0',
     ["an auth file mode is accepted iff owner-only within 0777"]),
    ("secret-group-allowed", "secret_file_mode_rule", SECRET,
     "    mode & 0o077 == 0\n", "    mode & 0o007 == 0\n",
     ["a password file is accepted iff it has no group or other bits"]),
    ("limit-inclusive", "secret_length_limit", SECRET,
     "    len > MAX_SECRET_BYTES\n", "    len >= MAX_SECRET_BYTES\n",
     ["over the limit iff longer than 64 KiB", "an input is refused iff it exceeds 64 KiB"]),
    ("no-sentinel", "secret_length_limit", SECRET,
     "READ_CAP: u64 = MAX_SECRET_BYTES as u64 + 1;", "READ_CAP: u64 = MAX_SECRET_BYTES as u64;",
     ["an input is refused iff it exceeds 64 KiB"]),
    ("all-newlines-stripped", "secret_newline_and_empty", SECRET,
     "    if raw.last() == Some(&b'\\n') {", "    while raw.last() == Some(&b'\\n') {",
     ["only one trailing newline is dropped", "at most one byte is removed",
      "refused iff empty after one newline is dropped"]),
    ("last-nul-ends-name", "name_field_total", ARCHIVE,
     "let end = field.iter().position(|&b| b == 0)", "let end = field.iter().rposition(|&b| b == 0)",
     ["a name is accepted only with zeros after its end", "the name is the bytes before the first NUL"]),
    ("long-name-limit-off-by-one", "long_name_size_is_checked_first", ARCHIVE,
     "if size > limit as u64 + 1 {", "if size > limit as u64 + 2 {",
     ["an accepted long name fits a path and its NUL"]),
    ("empty-long-name-allowed", "long_name_terminator", ARCHIVE,
     "Some((0, name)) => !name.is_empty() && name.iter()", "Some((0, name)) => name.iter()",
     ["accepted iff non-empty with exactly one NUL, at the end"]),
]


def main():
    only = set(sys.argv[1:])
    status = 0
    for name, harness, file, old, new, expect in MUTANTS:
        if only and name not in only:
            continue
        argv = [sys.executable, str(HERE / "run.py"), harness, "--name", name, "--mutant", file, old, new]
        for e in expect:
            argv += ["--expect", e]
        status |= subprocess.run(argv).returncode
    return status


if __name__ == "__main__":
    sys.exit(main())

//! End to end against a real skeg 0.8 binary, named by
//! `SKEG_CLI_TEST_SERVER`. Ignored by default; run with
//! `SKEG_CLI_TEST_SERVER=/path/to/skeg cargo test --test server_e2e -- --ignored`.
//! A run without the variable fails: it is never a silent pass.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use skeg_cli::resp::{self, Conn};
use skeg_cli::server::{Server, ServerSpec};
use skeg_cli::{BuildOptions, build_index, build_index_from};
use skeg_resp3::Frame;

#[path = "support/server_log.rs"]
mod server_log;

const NEEDS: &str = "needs SKEG_CLI_TEST_SERVER=<skeg 0.8 binary>";

fn server_bin() -> PathBuf {
    PathBuf::from(std::env::var_os("SKEG_CLI_TEST_SERVER").expect(NEEDS))
}

fn spec() -> ServerSpec {
    ServerSpec { bin: server_bin() }
}

fn opts() -> BuildOptions {
    BuildOptions {
        server: spec(),
        ..BuildOptions::default()
    }
}

/// Row `i` of a dataset whose rows point in clearly different directions.
#[allow(clippy::cast_precision_loss)]
fn row(i: usize, dim: usize) -> Vec<f32> {
    (0..dim)
        .map(|j| {
            if j == i % dim {
                10.0 + (i / dim) as f32
            } else {
                ((i * 7 + j * 3) % 11) as f32 * 0.01
            }
        })
        .collect()
}

fn rows(n: usize, dim: usize) -> Vec<f32> {
    (0..n).flat_map(|i| row(i, dim)).collect()
}

fn write_fbin(path: &Path, n: usize, dim: usize, data: &[f32]) {
    let mut b = Vec::new();
    b.extend_from_slice(&u32::try_from(n).unwrap().to_le_bytes());
    b.extend_from_slice(&u32::try_from(dim).unwrap().to_le_bytes());
    for x in data {
        b.extend_from_slice(&x.to_le_bytes());
    }
    std::fs::write(path, b).unwrap();
}

fn write_npy(path: &Path, n: usize, dim: usize, data: &[f32]) {
    let dict = format!("{{'descr': '<f4', 'fortran_order': False, 'shape': ({n}, {dim}), }}");
    let pad = (64 - (10 + dict.len() + 1) % 64) % 64;
    let mut b = b"\x93NUMPY\x01\x00".to_vec();
    b.extend_from_slice(&u16::try_from(dict.len() + 1 + pad).unwrap().to_le_bytes());
    b.extend_from_slice(dict.as_bytes());
    b.extend(std::iter::repeat_n(b' ', pad));
    b.push(b'\n');
    for x in data {
        b.extend_from_slice(&x.to_le_bytes());
    }
    std::fs::write(path, b).unwrap();
}

fn f32_bytes(v: &[f32]) -> Vec<u8> {
    v.iter().flat_map(|x| x.to_le_bytes()).collect()
}

/// Path → (size, mode, mtime) of everything under `dir`.
fn inventory(dir: &Path) -> BTreeMap<PathBuf, (u64, u32, i64, i64)> {
    use std::os::unix::fs::MetadataExt;
    let mut out = BTreeMap::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let e = e.unwrap();
            let m = std::fs::symlink_metadata(e.path()).unwrap();
            if m.is_dir() {
                stack.push(e.path());
            }
            out.insert(e.path(), (m.len(), m.mode(), m.mtime(), m.mtime_nsec()));
        }
    }
    out
}

fn search_top(conn: &mut Conn, name: &str, q: &[f32]) -> String {
    let reply = conn
        .ok(
            "VSEARCH",
            &[
                b"SKEG.VSEARCH".to_vec(),
                name.as_bytes().to_vec(),
                b"3".to_vec(),
                b"100".to_vec(),
                f32_bytes(q),
            ],
        )
        .unwrap();
    let Frame::Array(items) = reply else {
        panic!("VSEARCH reply {reply:?}")
    };
    resp::text(&items[0])
}

fn count(conn: &mut Conn, name: &str) -> String {
    let info = conn.ok("INFO", &["SKEG.VINDEX.INFO", name]).unwrap();
    resp::field(&info, "count")
        .map(resp::text)
        .unwrap_or_default()
}

fn cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_skeg-cli"))
        .args(args)
        .output()
        .unwrap()
}

#[test]
#[ignore = "needs SKEG_CLI_TEST_SERVER=<skeg 0.8 binary>"]
fn a_built_store_is_served_writable_and_survives_a_restart() {
    let (n, dim) = (300, 16);
    let root = tempfile::tempdir().unwrap();
    let input = root.path().join("v.fbin");
    write_fbin(&input, n, dim, &rows(n, dim));
    let out = root.path().join("store");
    let stats = build_index(&input, &out, "docs", &opts()).unwrap();
    assert_eq!((stats.n, stats.dim), (n, dim));

    for round in 0..2 {
        let srv = Server::start(&spec(), &out, false).unwrap();
        let mut c = srv.connect().unwrap();
        assert_eq!(
            count(&mut c, "docs"),
            (n + round).to_string(),
            "round {round}"
        );
        for i in [0, 17, 151, n - 1] {
            assert_eq!(
                search_top(&mut c, "docs", &row(i, dim)),
                i.to_string(),
                "round {round} row {i}"
            );
        }
        if round == 0 {
            // Folded into the graph by the build, not left in the delta.
            let list = resp::text(&c.ok("LIST", &["SKEG.VINDEX.LIST"]).unwrap());
            assert!(
                list.contains(&format!(" base={n} ")) && list.contains(" delta=0 "),
                "{list}"
            );
            // A write after the build: the store is a writable 0.8 store.
            let extra = row(n, dim);
            c.ok(
                "VSET",
                &[
                    b"SKEG.VSET".to_vec(),
                    b"docs".to_vec(),
                    n.to_string().into_bytes(),
                    f32_bytes(&extra),
                ],
            )
            .unwrap();
        } else {
            assert_eq!(
                search_top(&mut c, "docs", &row(n, dim)),
                n.to_string(),
                "the write survived the restart"
            );
        }
        drop(c);
        srv.stop().unwrap();
    }
}

#[test]
#[ignore = "needs SKEG_CLI_TEST_SERVER=<skeg 0.8 binary>"]
fn npy_and_in_memory_builds_load_the_same_rows() {
    let (n, dim) = (64, 8);
    let data = rows(n, dim);
    let root = tempfile::tempdir().unwrap();
    let input = root.path().join("v.npy");
    write_npy(&input, n, dim, &data);
    let a = root.path().join("a");
    let b = root.path().join("b");
    build_index(&input, &a, "x", &opts()).unwrap();
    build_index_from(&data, n, dim, &b, "x", &opts()).unwrap();
    for store in [&a, &b] {
        let srv = Server::start(&spec(), store, true).unwrap();
        let mut c = srv.connect().unwrap();
        assert_eq!(count(&mut c, "x"), n.to_string());
        assert_eq!(search_top(&mut c, "x", &row(33, dim)), "33");
        drop(c);
        srv.stop().unwrap();
    }
}

#[test]
#[ignore = "needs SKEG_CLI_TEST_SERVER=<skeg 0.8 binary>"]
fn the_longest_accepted_name_is_built_and_served() {
    let name = "n".repeat(skeg_cli::MAX_INDEX_NAME_LEN);
    let root = tempfile::tempdir().unwrap();
    let out = root.path().join("s");
    build_index_from(&rows(8, 4), 8, 4, &out, &name, &opts()).unwrap();
    let srv = Server::start(&spec(), &out, true).unwrap();
    assert_eq!(count(&mut srv.connect().unwrap(), &name), "8");
    srv.stop().unwrap();
}

#[test]
#[ignore = "needs SKEG_CLI_TEST_SERVER=<skeg 0.8 binary>"]
fn a_failed_build_leaves_its_output_empty() {
    let root = tempfile::tempdir().unwrap();
    // Refused by the server: an unknown vector code.
    let out = root.path().join("bad-kind");
    let bad = BuildOptions {
        kind: Some("no-such-kind".to_owned()),
        ..opts()
    };
    let err = build_index_from(&rows(8, 4), 8, 4, &out, "x", &bad).unwrap_err();
    assert!(err.to_string().contains("SKEG.VINDEX.CREATE"), "{err}");
    assert_eq!(std::fs::read_dir(&out).unwrap().count(), 0);
    // Refused by the CLI mid-load: a NaN in a later batch.
    let mut data = rows(5000, 4);
    data[4500 * 4 + 2] = f32::NAN;
    let out = root.path().join("nan");
    let err = build_index_from(&data, 5000, 4, &out, "x", &opts()).unwrap_err();
    assert!(err.to_string().contains("row 4500, column 2"), "{err}");
    assert_eq!(std::fs::read_dir(&out).unwrap().count(), 0);
}

#[test]
#[ignore = "needs SKEG_CLI_TEST_SERVER=<skeg 0.8 binary>"]
fn build_never_writes_into_a_directory_with_files() {
    let root = tempfile::tempdir().unwrap();
    let out = root.path().join("s");
    std::fs::create_dir(&out).unwrap();
    std::fs::write(out.join("keep"), b"mine").unwrap();
    let before = inventory(&out);
    let err = build_index_from(&rows(8, 4), 8, 4, &out, "x", &opts()).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists, "{err}");
    assert_eq!(inventory(&out), before);
}

#[test]
#[ignore = "needs SKEG_CLI_TEST_SERVER=<skeg 0.8 binary>"]
fn the_operators_skeg_environment_does_not_reach_the_private_server() {
    let root = tempfile::tempdir().unwrap();
    let input = root.path().join("v.fbin");
    write_fbin(&input, 8, 4, &rows(8, 4));
    let out = root.path().join("s");
    let elsewhere = root.path().join("elsewhere");
    let bin = server_bin();
    let o = Command::new(env!("CARGO_BIN_EXE_skeg-cli"))
        .args([
            "build",
            "--input",
            input.to_str().unwrap(),
            "--output",
            out.to_str().unwrap(),
            "--server",
            bin.to_str().unwrap(),
        ])
        .env("SKEG_MODE", "serve")
        .env("SKEG_DATA_DIR", &elsewhere)
        .env("SKEG_TENANT_AUTH", root.path().join("auth.kdb"))
        .env("SKEG_CONFIG", root.path().join("absent.toml"))
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(!elsewhere.exists() && !root.path().join("auth.kdb").exists());
    let srv = Server::start(&spec(), &out, true).unwrap();
    assert_eq!(count(&mut srv.connect().unwrap(), "default"), "8");
    srv.stop().unwrap();
}

#[test]
#[ignore = "needs SKEG_CLI_TEST_SERVER=<skeg 0.8 binary>"]
fn inspect_reports_the_store_and_changes_nothing() {
    let root = tempfile::tempdir().unwrap();
    let out = root.path().join("s");
    build_index_from(&rows(50, 8), 50, 8, &out, "docs", &opts()).unwrap();
    build_index_from(&rows(9, 4), 9, 4, &root.path().join("t"), "other", &opts()).unwrap();
    let before = inventory(&out);
    let report = skeg_cli::inspect::inspect(&out, &spec()).unwrap();
    assert_eq!(inventory(&out), before, "inspect changed the store");
    assert_eq!(report.indexes.len(), 1);
    let i = &report.indexes[0];
    assert_eq!((i.name.as_str(), i.dim, i.vectors), ("docs", 8, 50));
    assert!(report.allocated_bytes > 0 && i.bytes_disk > 0);

    let bin = server_bin();
    let o = cli(&[
        "inspect",
        out.to_str().unwrap(),
        "--server",
        bin.to_str().unwrap(),
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(
        String::from_utf8_lossy(&o.stdout).contains("docs dim=8 kind="),
        "{}",
        String::from_utf8_lossy(&o.stdout)
    );
}

#[test]
#[ignore = "needs SKEG_CLI_TEST_SERVER=<skeg 0.8 binary>"]
fn inspect_reports_a_store_the_server_refuses_and_changes_nothing() {
    let root = tempfile::tempdir().unwrap();
    // The layout an earlier skeg-cli wrote: a registry and no shard lock or
    // value log. Not empty, not servable.
    let dir = root.path().join("old");
    std::fs::create_dir_all(dir.join("shard-0/vindex-docs")).unwrap();
    std::fs::write(
        dir.join("shard-0/vindexes.registry"),
        [1, 0, 0, 0, 4, 0, b'd', b'o', b'c', b's', 8, 0, 0, 0],
    )
    .unwrap();
    let before = inventory(&dir);
    let err = skeg_cli::inspect::inspect(&dir, &spec()).unwrap_err();
    assert!(err.to_string().contains("server stderr"), "{err}");
    assert_eq!(
        inventory(&dir),
        before,
        "inspect changed a store it could not open"
    );
}

#[test]
#[ignore = "needs SKEG_CLI_TEST_SERVER=<skeg 0.8 binary>"]
fn inspect_of_an_empty_directory_creates_no_store() {
    let root = tempfile::tempdir().unwrap();
    let err = skeg_cli::inspect::inspect(root.path(), &spec()).unwrap_err();
    assert!(err.to_string().contains("server stderr"), "{err}");
    assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
}

#[test]
#[ignore = "needs SKEG_CLI_TEST_SERVER=<skeg 0.8 binary>"]
fn stats_reads_a_live_server_and_a_refusal_is_admin_access() {
    let root = tempfile::tempdir().unwrap();
    let out = root.path().join("s");
    build_index_from(&rows(20, 4), 20, 4, &out, "docs", &opts()).unwrap();
    for admin in [true, false] {
        let mut args = vec![
            "--data-dir".to_owned(),
            out.display().to_string(),
            "--addr".to_owned(),
            "127.0.0.1:0".to_owned(),
            "--mode".to_owned(),
            "serve".to_owned(),
        ];
        if admin {
            args.extend(["--admin-channel".to_owned(), "loopback".to_owned()]);
        }
        let live = LiveServer::start(&args);
        let s = skeg_cli::stats::fetch(&live.addr, None);
        if admin {
            let s = s.unwrap();
            assert_eq!(s.info.version, "0.8.0");
            assert!(!s.shards.is_empty());
            assert_eq!(s.vindexes, vec![("docs".to_owned(), 4)]);
        } else {
            assert_eq!(s.unwrap_err().kind(), std::io::ErrorKind::PermissionDenied);
        }
    }
}

/// A server the test starts with its own arguments; killed on drop.
pub struct LiveServer {
    child: std::process::Child,
    pub addr: String,
}

impl LiveServer {
    pub fn start(args: &[String]) -> Self {
        use std::io::BufRead;
        let mut child = Command::new(server_bin())
            .args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(server_log::stderr("server-e2e"))
            .spawn()
            .unwrap();
        let out = child.stdout.take().unwrap();
        let mut lines = std::io::BufReader::new(out).lines();
        let addr = lines
            .by_ref()
            .map_while(Result::ok)
            .find_map(|l| {
                l.split_once(" listening on ")
                    .map(|(_, r)| r.split_whitespace().next().unwrap().to_owned())
            })
            .expect("the server announced no address");
        std::thread::spawn(move || lines.for_each(drop));
        Self { child, addr }
    }
}

impl Drop for LiveServer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

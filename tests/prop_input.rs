//! Dataset inputs for `build` (`.npy`, `.fbin`): arbitrary headers and
//! truncations never panic, are refused when the payload is short, and
//! never drive an allocation larger than the file itself allows.

mod backup_fixture;
mod prop_support;

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use prop_support::{CASES, LONG_CASES};
use proptest::prelude::*;
use proptest::test_runner::Config;
use skeg_cli::server::ServerSpec;
use skeg_cli::{BuildOptions, build_index, read_header, read_vectors};

const REGRESSIONS: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/proptest-regressions/prop_input.txt"
);

fn cfg(cases: u32) -> Config {
    prop_support::config(cases, REGRESSIONS)
}

/// Records the largest single allocation made by the current thread, and
/// refuses any request above [`REFUSE`] so a header-driven allocation shows
/// up as an abort instead of exhausting memory.
struct Tracking;

const REFUSE: usize = 256 << 20;

thread_local! {
    static LARGEST: Cell<usize> = const { Cell::new(0) };
}

fn note(size: usize) {
    let _ = LARGEST.try_with(|l| l.set(l.get().max(size)));
}

// SAFETY: forwards to the system allocator unchanged, apart from refusing
// requests above a fixed size, which `GlobalAlloc` permits.
unsafe impl GlobalAlloc for Tracking {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        note(layout.size());
        if layout.size() > REFUSE {
            return std::ptr::null_mut();
        }
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        note(layout.size());
        if layout.size() > REFUSE {
            return std::ptr::null_mut();
        }
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new: usize) -> *mut u8 {
        note(new);
        if new > REFUSE {
            return std::ptr::null_mut();
        }
        unsafe { System.realloc(ptr, layout, new) }
    }
}

#[global_allocator]
static ALLOC: Tracking = Tracking;

/// The largest single allocation `f` makes on this thread.
fn largest<T>(f: impl FnOnce() -> T) -> (T, usize) {
    LARGEST.with(|l| l.set(0));
    let out = f();
    (out, LARGEST.with(Cell::get))
}

/// What an input claims and how much of it is really there.
#[derive(Clone, Debug)]
enum Input {
    Fbin {
        n: u32,
        dim: u32,
        /// Payload bytes present, in f32 values.
        values: usize,
        cut: Option<usize>,
    },
    Npy {
        version: (u8, u8),
        descr: &'static str,
        fortran: bool,
        shape: String,
        /// Declared header length; `None` writes the real one.
        header_len: Option<u16>,
        values: usize,
        cut: Option<usize>,
        magic_ok: bool,
    },
    Raw(Vec<u8>, bool),
}

fn dim_or_n() -> impl Strategy<Value = u32> {
    prop_oneof![
        4 => 0u32..6,
        1 => Just(u32::MAX),
        1 => Just(1 << 30),
        1 => any::<u32>(),
    ]
}

fn shape() -> impl Strategy<Value = String> {
    let num = prop_oneof![
        4 => (0u64..6).prop_map(|n| n.to_string()),
        1 => Just(u64::MAX.to_string()),
        1 => Just("18446744073709551616".to_owned()),
        1 => Just(u32::MAX.to_string()),
        1 => any::<u64>().prop_map(|n| n.to_string()),
        1 => "[a-z.-]{1,3}",
        1 => Just(String::new()),
    ];
    proptest::collection::vec(num, 0..4).prop_map(|v| format!("({})", v.join(", ")))
}

fn input() -> impl Strategy<Value = Input> {
    prop_oneof![
        3 => (dim_or_n(), dim_or_n(), 0usize..64, proptest::option::of(0usize..300))
            .prop_map(|(n, dim, values, cut)| Input::Fbin { n, dim, values, cut }),
        3 => (
            prop_oneof![4 => Just((1u8, 0u8)), 1 => Just((2, 0)), 1 => any::<(u8, u8)>()],
            proptest::sample::select(&["<f4", ">f4", "<f8", "|u1", "f4"][..]),
            any::<bool>(),
            shape(),
            proptest::option::of(any::<u16>()),
            0usize..64,
            proptest::option::of(0usize..400),
            prop_oneof![9 => Just(true), 1 => Just(false)],
        )
            .prop_map(|(version, descr, fortran, shape, header_len, values, cut, magic_ok)| {
                Input::Npy { version, descr, fortran, shape, header_len, values, cut, magic_ok }
            }),
        1 => (proptest::collection::vec(any::<u8>(), 0..300), any::<bool>())
            .prop_map(|(b, npy)| Input::Raw(b, npy)),
    ]
}

fn payload(values: usize) -> Vec<u8> {
    (0..values).flat_map(|i| (i as f32).to_le_bytes()).collect()
}

fn npy_dict(descr: &str, fortran: bool, shape: &str) -> String {
    let fo = if fortran { "True" } else { "False" };
    format!("{{'descr': '{descr}', 'fortran_order': {fo}, 'shape': {shape}, }}")
}

/// A `.npy` v1.0 header padded so the payload starts on a 64-byte boundary.
fn npy_header(version: (u8, u8), dict: &str, header_len: Option<u16>) -> Vec<u8> {
    let unpadded = 10 + dict.len() + 1;
    let pad = (64 - unpadded % 64) % 64;
    let real = u16::try_from(dict.len() + 1 + pad).unwrap();
    let mut out = b"\x93NUMPY".to_vec();
    out.extend([version.0, version.1]);
    out.extend(header_len.unwrap_or(real).to_le_bytes());
    out.extend(dict.as_bytes());
    out.extend(std::iter::repeat_n(b' ', pad));
    out.push(b'\n');
    out
}

impl Input {
    fn bytes(&self) -> (Vec<u8>, &'static str) {
        match self {
            Self::Fbin {
                n,
                dim,
                values,
                cut,
            } => {
                let mut b = n.to_le_bytes().to_vec();
                b.extend(dim.to_le_bytes());
                b.extend(payload(*values));
                if let Some(c) = cut {
                    b.truncate(*c);
                }
                (b, "fbin")
            }
            Self::Npy {
                version,
                descr,
                fortran,
                shape,
                header_len,
                values,
                cut,
                magic_ok,
            } => {
                let mut b = npy_header(*version, &npy_dict(descr, *fortran, shape), *header_len);
                if !magic_ok {
                    b[1] = b'X';
                }
                b.extend(payload(*values));
                if let Some(c) = cut {
                    b.truncate(*c);
                }
                (b, "npy")
            }
            Self::Raw(b, npy) => (b.clone(), if *npy { "npy" } else { "fbin" }),
        }
    }
}

/// Options whose server binary does not exist: a build gets as far as
/// starting it only once the input has passed every check.
fn no_server(dir: &std::path::Path) -> BuildOptions {
    BuildOptions {
        server: ServerSpec {
            bin: dir.join("no-such-skeg"),
        },
        ..BuildOptions::default()
    }
}

/// Bytes of f32 payload the header claims, if it fits in a `usize`.
fn claimed(n: usize, dim: usize) -> Option<usize> {
    n.checked_mul(dim)?.checked_mul(4)
}

fn check(input: &Input) -> Result<(), TestCaseError> {
    let (bytes, ext) = input.bytes();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(format!("d.{ext}"));
    std::fs::write(&path, &bytes).unwrap();
    let len = bytes.len();
    // A whole-file read, the decoded values (at most the file) and the
    // `.npy` header (at most `u16::MAX`), plus small bookkeeping.
    let bound = 2 * len + usize::from(u16::MAX) + 4096;

    let (vectors, peak) = largest(|| read_vectors(&path));
    prop_assert!(
        peak <= bound,
        "read_vectors allocated {peak} bytes for a {len}-byte file"
    );
    if let Ok((data, n, dim)) = &vectors {
        let need = claimed(*n, *dim);
        prop_assert_eq!(Some(data.len() * 4), need);
        prop_assert!(need.unwrap() <= len, "{n}x{dim} accepted from {len} bytes");
    }

    let (header, peak) = largest(|| read_header(&path));
    prop_assert!(
        peak <= bound,
        "read_header allocated {peak} bytes for a {len}-byte file"
    );
    if let Ok((offset, _, _)) = header {
        prop_assert!(
            offset <= len,
            "payload offset {offset} past a {len}-byte file"
        );
    }

    let out = dir.path().join("out");
    let (built, peak) = largest(|| build_index(&path, &out, "p", &no_server(dir.path())));
    let err = built.expect_err("no server to build with");
    prop_assert!(
        peak <= bound,
        "a refused build allocated {peak} bytes for {len} bytes"
    );
    if err.to_string().contains("cannot start the server") {
        let (offset, n, dim) = read_header(&path).expect("the build read this header");
        let need = claimed(n, dim).and_then(|c| c.checked_add(offset));
        prop_assert!(
            n > 0 && dim > 0,
            "an empty {n}x{dim} dataset reached the server"
        );
        prop_assert!(
            need.is_some_and(|need| need <= len),
            "{n}x{dim} reached the server from {len} bytes"
        );
    }
    let left = std::fs::read_dir(&out).map(|d| d.count()).unwrap_or(0);
    prop_assert_eq!(left, 0, "a failed build left files in its output");
    Ok(())
}

/// A well-framed `.npy` v1.0 file is accepted exactly when it is a 2-D,
/// C-order, little-endian f32 array whose payload is present; the values
/// read are the payload's.
fn npy_conforms(
    version: (u8, u8),
    descr: &str,
    fortran: bool,
    shape: &str,
    values: usize,
) -> Result<(), TestCaseError> {
    let mut bytes = npy_header(version, &npy_dict(descr, fortran, shape), None);
    let offset = bytes.len();
    bytes.extend(payload(values));
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("d.npy");
    std::fs::write(&path, &bytes).unwrap();

    // A tuple: one trailing comma allowed, every element an integer.
    let inner = shape
        .trim()
        .strip_prefix('(')
        .and_then(|r| r.strip_suffix(')'))
        .unwrap_or("x")
        .trim();
    let inner = inner.strip_suffix(',').unwrap_or(inner);
    let dims: Option<Vec<usize>> = inner.split(',').map(|s| s.trim().parse().ok()).collect();
    let two_d = match dims.as_deref() {
        Some(&[n, d]) => claimed(n, d).filter(|&b| b <= values * 4).map(|_| (n, d)),
        _ => None,
    };
    let accept = version == (1, 0) && descr == "<f4" && !fortran && two_d.is_some();

    let got = read_vectors(&path);
    prop_assert_eq!(
        got.is_ok(),
        accept,
        "{} -> {:?}",
        String::from_utf8_lossy(&bytes[..offset]),
        got.as_ref().map(|g| (g.1, g.2))
    );
    if let (Ok((data, n, dim)), Some(want)) = (got, two_d) {
        prop_assert_eq!((n, dim), want);
        prop_assert_eq!(data, (0..n * dim).map(|i| i as f32).collect::<Vec<_>>());
    }
    Ok(())
}

fn conforming() -> impl Strategy<Value = ((u8, u8), &'static str, bool, String, usize)> {
    (
        prop_oneof![4 => Just((1u8, 0u8)), 1 => Just((2, 0)), 1 => Just((3, 0)), 1 => any::<(u8, u8)>()],
        proptest::sample::select(&["<f4", ">f4", "<f8"][..]),
        any::<bool>(),
        shape(),
        0usize..32,
    )
}

proptest! {
    #![proptest_config(cfg(CASES))]

    #[test]
    fn dataset_inputs_are_refused_or_bounded(i in input()) {
        check(&i)?;
    }

    #[test]
    fn npy_reader_conforms_to_the_format(c in conforming()) {
        npy_conforms(c.0, c.1, c.2, &c.3, c.4)?;
    }
}

mod long {
    use super::*;

    proptest! {
        #![proptest_config(cfg(LONG_CASES))]

        #[test]
        #[ignore = "long run"]
        fn dataset_inputs_are_refused_or_bounded(i in input()) {
            check(&i)?;
        }
    }
}

// ---- found by `npy_reader_conforms_to_the_format` ---------------------------

fn read_npy(bytes: &[u8]) -> std::io::Result<(Vec<f32>, usize, usize)> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("d.npy");
    std::fs::write(&path, bytes).unwrap();
    read_vectors(&path)
}

fn with_payload(mut header: Vec<u8>, values: &[f32]) -> Vec<u8> {
    header.extend(values.iter().flat_map(|v| v.to_le_bytes()));
    header
}

/// A version 2.0 file has a 4-byte header length at offset 8 and its
/// header at offset 12; read as version 1.0 the payload starts two bytes
/// early and the values come back shifted.
#[test]
fn an_npy_version_other_than_1_0_is_refused_or_read_correctly() {
    let dict = npy_dict("<f4", false, "(1, 1)");
    let unpadded = 12 + dict.len() + 1;
    let pad = (64 - unpadded % 64) % 64;
    let mut h = b"\x93NUMPY\x02\x00".to_vec();
    h.extend(u32::try_from(dict.len() + 1 + pad).unwrap().to_le_bytes());
    h.extend(dict.as_bytes());
    h.extend(std::iter::repeat_n(b' ', pad));
    h.push(b'\n');
    match read_npy(&with_payload(h, &[1.0])) {
        Err(_) => {}
        Ok((data, n, dim)) => assert_eq!((data, n, dim), (vec![1.0], 1, 1)),
    }
}

/// A Fortran-order array is column-major: read as C order it comes back
/// transposed.
#[test]
fn a_fortran_order_npy_is_refused_or_read_correctly() {
    // The 2x3 matrix [[0, 1, 2], [3, 4, 5]] stored column by column.
    let h = npy_header((1, 0), &npy_dict("<f4", true, "(2, 3)"), None);
    match read_npy(&with_payload(h, &[0.0, 3.0, 1.0, 4.0, 2.0, 5.0])) {
        Err(_) => {}
        Ok((data, n, dim)) => {
            assert_eq!((n, dim), (2, 3));
            assert_eq!(data, vec![0.0, 1.0, 2.0, 3.0, 4.0, 5.0]);
        }
    }
}

/// A non-numeric shape element is skipped, so a 3-element shape is read as
/// a 2-D one.
#[test]
fn an_npy_shape_with_a_non_numeric_element_is_refused() {
    let h = npy_header((1, 0), &npy_dict("<f4", false, "(2, x, 3)"), None);
    assert!(read_npy(&with_payload(h, &[0.0; 6])).is_err());
}

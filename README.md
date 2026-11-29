<p align="center">
  <a href="https://skegdb.com/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://skegdb.com/brand/skeg-logo-color.svg">
      <img src="https://skegdb.com/brand/skeg-logo-black.svg" alt="Skeg" width="320">
    </picture>
  </a>
</p>

# skeg-cli

![Rust](https://img.shields.io/badge/Rust-202020?logo=rust&logoColor=white)

Operator tools for [Skeg](https://github.com/skegdb/skeg) 0.8. Use them to
build a store from vectors, inspect a stopped store, read server counters,
manage logins, or back up and restore a store.

## Install

The CLI has its own version. The examples use `skeg-cli` 0.2.0 and the
Skeg 0.8 `skeg` server binary. Install both and make them available on `PATH`.
Get the server from the [Skeg releases](https://github.com/skegdb/skeg/releases).

```sh
cargo install skeg-cli --version 0.2.0 --locked
skeg-cli --version
skeg --version
```

For prebuilt CLI binaries, see the [release assets](https://github.com/skegdb/skeg-cli/releases)
for Apple Silicon (`aarch64-apple-darwin`) and Linux ARM64
(`aarch64-unknown-linux-gnu`). The `skegdb/tap` Homebrew tap also provides
the `skeg-cli` formula.

## Build and inspect a sample store

With Python 3 and both binaries available, create a scratch directory and
write three four-dimensional vectors in `.fbin` format. `build` assigns IDs
from the zero-based row positions. `inspect` opens the finished store
read-only and reports its indexes.

```sh
work=$(mktemp -d "${TMPDIR:-/tmp}/skeg-cli.XXXXXX")
python3 - "$work/vectors.fbin" <<'PY'
import struct
import sys

vectors = [(1, 0, 0, 0), (0, 1, 0, 0), (0, 0, 1, 0)]
with open(sys.argv[1], "wb") as output:
    output.write(struct.pack("<II", len(vectors), len(vectors[0])))
    for vector in vectors:
        output.write(struct.pack("<4f", *vector))
PY

skeg-cli build --input "$work/vectors.fbin" --output "$work/store" --name docs
skeg-cli inspect "$work/store"
```

Look for `docs` with `dim=4` and `vectors=3` in the inspection report. Skeg
preallocates storage, so even this small example can use several GiB on
disk. Remove the scratch directory when you are done, or keep it to serve
the store. To build again, use a fresh output directory. If the CLI cannot
start `skeg`, check `PATH` or pass the server binary with `--server`.

## Commands

### `build`: load a dataset into a new store

```sh
skeg-cli build --input vectors.npy --output ./data --name docs
skeg --data-dir ./data
```

The private server creates the index (`SKEG.VINDEX.CREATE ... BACKEND
disk`), receives every row (`SKEG.VMSET`, row `i` gets id `i`), folds the
rows into the graph (`SKEG.VINDEX.CONSOLIDATE`), and reports the count,
which must equal the rows sent. The dataset is read in batches and is never
held in memory whole.

`build` and `inspect` start a private server on a free loopback port. The
server binary selected by `--server` determines the store format. The CLI
removes `SKEG_*` environment variables before starting the private server.

| Flag              | Meaning                                                                                 | Default         |
| ----------------- | --------------------------------------------------------------------------------------- | --------------- |
| `--input <FILE>`  | `.npy` (NumPy 1.0, `<f4`, C order) or `.fbin` (`[u32 n][u32 dim][f32 data]`)            | required        |
| `--output <DIR>`  | New data directory: absent or empty                                                      | required        |
| `--name <NAME>`   | Index name, 1-240 bytes of `[A-Za-z0-9._-]`, no `..`                                     | `default`       |
| `--kind <KIND>`   | Vector code (`tq2`, `int8`, `f32`, ...)                                                  | the server's    |
| `--l <L>`         | Query-time search-list size                                                              | the server's    |
| `--server <PATH>` | The skeg 0.8 binary                                                                      | `skeg` on PATH  |

A value that is not finite is refused, naming its row and column. Use a new
or empty output directory. If a build fails after work begins, the CLI
attempts to remove the files it created there.

### `inspect`: what a stopped store holds

```sh
$ skeg-cli inspect ./data
data_dir: ./data
server:   skeg 0.8.0 (read-only)
on disk:  8.41 MiB
indexes:  1
  docs dim=8 kind=tq2 backend=disk vectors=200 disk=63.27 KiB
```

Read through a private `skeg --mode serve`, which only reads. A store that
server cannot open is reported with the server's refusal. `on disk` counts
allocated blocks, so preallocated segments count what they occupy.

### `stats`: a running server's counters

```sh
skeg-cli stats 127.0.0.1:6379
skeg-cli stats 127.0.0.1:6379 --user root --password-file ./root.pw
```

Runs `HELLO 3` (with `AUTH` when `--user` is given), `SKEG.STATS`,
`SKEG.SHARDS` and `SKEG.VINDEX.LIST`. The store-wide figures are the
operator's. A server without `--tenant-auth` answers them only with
`--admin-channel loopback`. A server with it answers them only to its
`--admin-tenant`. A refused login is an error, never retried anonymously.

### `auth`: the logins of an auth store, offline

```sh
skeg-cli auth init --store auth.kdb --admin-user root --admin-tenant ops --password-file root.pw
skeg-cli auth user create --store auth.kdb --user alice --tenant acme --password-stdin < alice.pw
skeg-cli auth user passwd --store auth.kdb --user alice --password-file new.pw
skeg-cli auth user delete --store auth.kdb --user alice
skeg-cli auth user list --store auth.kdb [--tenant acme] [--json]
skeg-cli auth verify --store auth.kdb
```

The server must be stopped. It reads the store at its next start.

- **Passwords:** a password comes only from a file private to its owner
  (0600, not a symlink) or from piped stdin. It is never taken from argv or
  the environment, and it is at most 64 KiB.
- **Argon2id cost:** `--argon2-memory-kib`, `--argon2-iterations`,
  `--argon2-parallelism`. The default is the library's.
- **What is refused:**
  - `init` never overwrites, and `create` is not an upsert.
  - `passwd` and `delete` refuse a user that does not exist.
  - A store others can read, or a symlink, is refused.
  - A store whose records name a user twice, or carry bytes after the
    last record, is refused. The server would keep only one of the two
    users.
- **Lock:** one writer at a time, through `<store>.lock`.
- **Listing:** `list` prints user and tenant id. Tenant names are hashed
  into ids and cannot be recovered. Hashes are never printed.

### `backup`: a verified bundle of a stopped store

```sh
skeg-cli backup create --data-dir ./data --output store.tar.zst --auth-store auth.kdb
skeg-cli backup verify store.tar.zst
skeg-cli backup restore store.tar.zst --data-dir ./restored --auth-store ./restored.kdb
```

The bundle (`skeg-full-backup-v1`) is one zstd frame holding a GNU tar.
`manifest.json` comes first. It records the server version and the SHA-256
of its binary, then every directory and file with size, mode and SHA-256.
After it come only the declared entries under `data/` and `auth/`.

- **`create`:**
  - Takes the shared lock skeg takes on every shard, so it refuses while a
    server has the store open for writing. A read-only server may keep
    running.
  - Refuses a store whose shard has no lock file, rather than creating
    one.
  - Copies the auth store (`--auth-store`, plus its `.quotas`) or nothing
    (`--without-auth`).
  - Fails if a file changes during the copy.
  - Writes privately, verifies the result, and publishes it without
    overwriting.
- **`verify`:** reads the whole bundle and writes nothing.
- **`restore`:**
  - Writes only to new paths, and only with the same server binary the
    bundle was made with.
  - Extracts beside the target and checks every byte again.
  - Starts the staged store read-only with that server, and only then
    publishes it.
  - Keeps zero blocks as holes.

## Library use

The crate is also a library:
- **`build_index`, `build_index_from`, `BuildOptions`:** building a store.
- **`inspect::inspect`:** the inspect report.
- **`stats::fetch`:** a running server's counters.
- **`auth::store`:** the auth store operations.
- **`backup::{verify, extract}` and `backup::ops::{create, restore}`:** bundles.
- **`server::Server`:** the private server, with `resp::Conn` as its client.

## License

Apache-2.0. See [`LICENSE`](LICENSE).

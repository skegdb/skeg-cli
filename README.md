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

Operator tools for Skeg 0.8. Build a store from existing vectors, inspect a
stopped store, read server counters, manage logins and back up or restore data.

## Install

```sh
cargo install skeg-cli --version 0.2.0 --locked
```

Or `brew install skegdb/tap/skeg-cli`, or an archive from the
[releases](https://github.com/skegdb/skeg-cli/releases) for Apple Silicon and
Linux ARM64. `build`, `inspect` and `backup` run the Skeg 0.8 server: `skeg`
on `PATH`, or the binary given with `--server`.

[CLI guide and examples](docs/cli-guide.md) · [Skeg documentation](https://skegdb.com/docs/)

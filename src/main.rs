#![deny(unsafe_code)]

//! `skeg-cli`: the library's dispatch on this process's arguments.

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    ExitCode::from(skeg_cli::dispatch::dispatch(&args).code)
}

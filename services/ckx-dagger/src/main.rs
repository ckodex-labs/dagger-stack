#![forbid(unsafe_code)]
//! Binary entry point for `ckx-dagger`.

use std::io::{self, Write};
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let outcome = ckx_dagger::run_cli(&args);
    if !outcome.stdout.is_empty() {
        let _ = io::stdout().write_all(outcome.stdout.as_bytes());
    }
    if !outcome.stderr.is_empty() {
        let _ = io::stderr().write_all(outcome.stderr.as_bytes());
    }
    ExitCode::from(outcome.exit_code)
}

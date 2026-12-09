//! `jekt-wrap [--] <command> [args...]`: runs a harness that has no hook of its own in a pseudo-terminal and checks
//! the Jekt notices in what is typed into it, before the harness reads them (part 2, section 4.3).
//!
//! What it does with the input is in `jekt_hook::filter`; this is the terminal around it. The verifier is `jekt
//! verify` (`JEKT_BIN`, `JEKT_HOOK_TIMEOUT_MS` as for the hooks). Unix only for now.

use std::process::ExitCode;

#[cfg(unix)]
mod run;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args = match args.first().map(String::as_str) {
        Some("--") => &args[1..],
        _ => &args[..],
    };
    let Some((program, rest)) = args.split_first() else {
        eprintln!("usage: jekt-wrap [--] <command> [args...]");
        return ExitCode::from(64);
    };
    start(program, rest)
}

#[cfg(unix)]
fn start(program: &str, args: &[String]) -> ExitCode {
    run::run(program, args)
}

#[cfg(not(unix))]
fn start(_program: &str, _args: &[String]) -> ExitCode {
    eprintln!("jekt-wrap: only Unix terminals are supported for now");
    ExitCode::from(70)
}

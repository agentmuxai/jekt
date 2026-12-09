#![no_main]
//! Differential fuzz: the same bytes go to jekt-core and to the Go implementation (conformance/go, through the helper
//! `jektdiff`), read as a canonical-JSON input, a wire message, a receipt and a quote. Any difference in the answers is a
//! spec bug or a code bug in one of them. Set `JEKTDIFF_BIN` to the helper's path.
//!
//! Inputs nested deeper than `MAX_COMPARED_DEPTH` are skipped: the draft sets no depth limit (5.3 step 1 only says a
//! receiver MUST bound what it parses), jekt-core stops at 32 and the Go implementation at 64.

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Mutex, OnceLock};

use jekt_core::{canonical, envelope};
use libfuzzer_sys::fuzz_target;

const MAX_COMPARED_DEPTH: usize = 30;

struct Helper {
    _child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

fn helper() -> &'static Mutex<Helper> {
    static HELPER: OnceLock<Mutex<Helper>> = OnceLock::new();
    HELPER.get_or_init(|| {
        let bin = std::env::var("JEKTDIFF_BIN").expect("set JEKTDIFF_BIN to the jektdiff helper");
        let mut child = Command::new(bin)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("start jektdiff");
        let stdin = child.stdin.take().expect("stdin");
        let stdout = BufReader::new(child.stdout.take().expect("stdout"));
        Mutex::new(Helper {
            _child: child,
            stdin,
            stdout,
        })
    })
}

/// How deep `[` and `{` nest in the raw bytes (strings with brackets only make this larger, which skips more).
fn depth(data: &[u8]) -> usize {
    let (mut now, mut max) = (0usize, 0usize);
    for &b in data {
        match b {
            b'[' | b'{' => {
                now += 1;
                max = max.max(now);
            }
            b']' | b'}' => now = now.saturating_sub(1),
            _ => {}
        }
    }
    max
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn rust_answer(data: &[u8]) -> String {
    let Ok(wire) = envelope::parse_wire(data) else {
        // Not parseable: every check on it is a refusal of the same shape.
        return ["err", "malformed", "malformed", "invalid", "invalid"].join("\t");
    };
    let canon = match canonical::canonicalize(&wire) {
        Ok(bytes) => format!("ok:{}", hex(&bytes)),
        Err(_) => "err".to_string(),
    };
    [
        canon,
        jekt_core_fuzz::envelope_result(&wire),
        jekt_core_fuzz::receipt_result(&wire),
        jekt_core_fuzz::quote_result(&wire, true).to_string(),
        jekt_core_fuzz::quote_result(&wire, false).to_string(),
    ]
    .join("\t")
}

fn go_answer(data: &[u8]) -> String {
    let mut h = helper().lock().unwrap();
    h.stdin
        .write_all(&(data.len() as u32).to_be_bytes())
        .and_then(|_| h.stdin.write_all(data))
        .and_then(|_| h.stdin.flush())
        .expect("write to jektdiff");
    let mut line = String::new();
    h.stdout.read_line(&mut line).expect("read from jektdiff");
    line.trim_end_matches(['\n', '\r']).to_string()
}

const CHECKS: [&str; 5] = [
    "canonical",
    "envelope",
    "receipt",
    "quote (tied)",
    "quote (untied)",
];

/// Whether a check's answer is an acceptance (anything else is a refusal or a quote status that trusts nothing).
fn accepts(check: usize, answer: &str) -> bool {
    match check {
        0 => answer.starts_with("ok:"),
        1 => answer.starts_with("ok:"),
        2 => answer == "ok",
        _ => answer.starts_with("person-attested"),
    }
}

/// How two answers to one check differ: not at all, only in which refusal they give (soft), or in the outcome (hard).
enum Difference {
    None,
    Soft,
    Hard,
}

fn compare(check: usize, rust: &str, go: &str) -> Difference {
    if rust == go {
        Difference::None
    } else if !accepts(check, rust) && !accepts(check, go) && check != 3 && check != 4 {
        // Both refuse, with different codes: the draft's order of checks is what decides which code, and the two
        // implementations differ on it. Reported once per pair, never a failure.
        Difference::Soft
    } else {
        Difference::Hard
    }
}

fn short(s: &str) -> String {
    s.chars().take(100).collect()
}

/// Soft differences already reported by this process.
fn seen_soft() -> &'static Mutex<std::collections::HashSet<String>> {
    static SEEN: OnceLock<Mutex<std::collections::HashSet<String>>> = OnceLock::new();
    SEEN.get_or_init(|| Mutex::new(std::collections::HashSet::new()))
}

fuzz_target!(|data: &[u8]| {
    if data.len() > jekt_core::MAX_WIRE_BYTES || depth(data) > MAX_COMPARED_DEPTH {
        return;
    }
    let (rust, go) = (rust_answer(data), go_answer(data));
    let mut hard = Vec::new();
    for (i, ((r, g), name)) in rust.split('\t').zip(go.split('\t')).zip(CHECKS).enumerate() {
        match compare(i, r, g) {
            Difference::None => {}
            Difference::Soft => {
                let pair = format!("{name}: rust {r} | go {g}");
                if seen_soft().lock().unwrap().insert(pair.clone()) {
                    eprintln!(
                        "SOFT {pair}\n  e.g. {}",
                        short(&String::from_utf8_lossy(data))
                    );
                }
            }
            Difference::Hard => hard.push(format!("  {name}: rust {} | go {}", short(r), short(g))),
        }
    }
    if !hard.is_empty() {
        panic!(
            "jekt-core and the Go implementation disagree\ninput: {}\n{}",
            String::from_utf8_lossy(data),
            hard.join("\n")
        );
    }
});

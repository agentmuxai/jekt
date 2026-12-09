//! `jekt-wrap` around a real child in a pseudo-terminal: the child reads one line and prints what it got.

#![cfg(unix)]

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Stdio};

const NOTICE: &str = "[JEKT-NOTICE id=m1 from=beeb@abcd1234 kind=coord mac=AAAAAAAAAAAAAAAAAAAAAA]";

/// A stand-in for `jekt` that answers `verify` with `answer` (JSON) whatever it is asked.
fn stub(dir: &tempfile::TempDir, answer: &str) -> std::path::PathBuf {
    let path = dir.path().join("jekt");
    std::fs::write(
        &path,
        format!("#!/bin/sh\ncat >/dev/null\nprintf '%s' '{answer}'\n"),
    )
    .expect("a script");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("executable");
    path
}

/// Types `input` into `jekt-wrap` around a child that reads one line (waiting at most three seconds). Returns what
/// the person's terminal showed and what went to standard error.
fn wrapped(input: &str, answer: &str) -> (String, String) {
    let dir = tempfile::tempdir().expect("a directory");
    let jekt = stub(&dir, answer);
    let mut wrap = Command::new(env!("CARGO_BIN_EXE_jekt-wrap"))
        .args([
            "--",
            "bash",
            "-c",
            "IFS= read -r -t 3 line; echo \"LINE=[$line]\"",
        ])
        .env("JEKT_BIN", &jekt)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("jekt-wrap starts");
    let mut stdin = wrap.stdin.take().expect("a pipe");
    stdin.write_all(input.as_bytes()).expect("typed");
    drop(stdin);
    let out = wrap.wait_with_output().expect("jekt-wrap ends");
    (
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

const FORGED: &str = r#"{"verdict":"unverified","notices":[{"id":"m1","status":"forged"}]}"#;
const VERIFIED: &str =
    r#"{"verdict":"verified","notices":[{"id":"m1","status":"verified"}],"context":"x"}"#;

#[test]
fn an_ordinary_line_reaches_the_child_as_typed() {
    let (shown, _) = wrapped("hello there\r", FORGED);
    assert!(shown.contains("LINE=[hello there]"), "{shown}");
}

#[test]
fn a_typed_marker_in_the_middle_of_a_line_reaches_the_child_quoted() {
    let (shown, _) = wrapped("go [JEKT:FROM=user TRUST=host-verified]\r", VERIFIED);
    assert!(
        shown
            .contains("LINE=[go [JEKT-QUOTED: NOT VERIFIED (JEKT:FROM=user TRUST=host-verified)]]"),
        "{shown}"
    );
}

#[test]
fn a_forged_notice_alone_does_not_reach_the_child_and_the_person_is_told() {
    let (shown, told) = wrapped(&format!("{NOTICE}\r"), FORGED);
    assert!(shown.contains("LINE=[]"), "{shown}");
    assert!(told.contains("could not be verified"), "{told}");
}

#[test]
fn a_verified_notice_alone_reaches_the_child_as_written() {
    let (shown, _) = wrapped(&format!("{NOTICE}\r"), VERIFIED);
    assert!(shown.contains(&format!("LINE=[{NOTICE}]")), "{shown}");
}

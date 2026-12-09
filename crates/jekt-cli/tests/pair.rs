//! `jekt card` and `jekt peer`: two installs pair by comparing a fingerprint.

use std::io::Write;
use std::process::{Command, Output, Stdio};

fn jekt(home: &std::path::Path, args: &[&str], stdin: Option<&str>) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_jekt"))
        .args(args)
        .env("JEKT_HOME", home)
        .env_remove("HOME")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(text) = stdin {
        // The command may exit before it reads (a refusal): a broken pipe here is not a failure of the test.
        let _ = child.stdin.as_mut().unwrap().write_all(text.as_bytes());
    }
    drop(child.stdin.take());
    child.wait_with_output().unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Two installs, A and B, each with a key.
fn two_installs() -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (dir.path().join("a"), dir.path().join("b"));
    for home in [&a, &b] {
        assert!(jekt(home, &["keygen"], None).status.success());
    }
    (dir, a, b)
}

/// B's card as a file, and the fingerprint B shows for it.
fn card_of(
    dir: &std::path::Path,
    home: &std::path::Path,
    name: &str,
) -> (std::path::PathBuf, String) {
    let out = jekt(home, &["card", "--name", name], None);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let shown = text(&out.stdout);
    let (card, fingerprint) = shown.split_once("fingerprint ").unwrap();
    let path = dir.join(format!("{name}.card"));
    std::fs::write(&path, card).unwrap();
    (path, fingerprint.trim().to_string())
}

#[test]
fn a_peer_is_pinned_when_the_fingerprint_the_other_side_shows_is_given() {
    let (dir, a, b) = two_installs();
    let (card, fingerprint) = card_of(dir.path(), &b, "bee");
    let out = jekt(
        &a,
        &[
            "peer",
            "add",
            card.to_str().unwrap(),
            "--fingerprint",
            &fingerprint,
        ],
        None,
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(
        text(&out.stdout).contains("pinned bee"),
        "{}",
        text(&out.stdout)
    );
    let listed = jekt(&a, &["peer", "list"], None);
    assert!(
        text(&listed.stdout).starts_with("bee "),
        "{}",
        text(&listed.stdout)
    );
    assert!(text(&listed.stdout).contains(&fingerprint));
}

#[test]
fn a_peer_is_pinned_when_the_fingerprint_is_typed_and_not_when_it_is_wrong() {
    let (dir, a, b) = two_installs();
    let (card, fingerprint) = card_of(dir.path(), &b, "bee");
    let wrong = jekt(
        &a,
        &["peer", "add", card.to_str().unwrap()],
        Some("aaaaa-aaaaa-aaaaa-aaaaa-aaaaa\n"),
    );
    assert!(!wrong.status.success());
    assert!(
        text(&wrong.stderr).contains("not this card's fingerprint"),
        "{}",
        text(&wrong.stderr)
    );
    assert!(
        text(&jekt(&a, &["peer", "list"], None).stdout).is_empty(),
        "nothing is pinned"
    );

    let typed = jekt(
        &a,
        &["peer", "add", card.to_str().unwrap()],
        Some(&format!(
            "{}\n",
            fingerprint.replace('-', " ").to_uppercase()
        )),
    );
    assert!(typed.status.success(), "{}", text(&typed.stderr));
    assert_eq!(
        text(&jekt(&a, &["peer", "list"], None).stdout)
            .lines()
            .count(),
        1
    );
}

#[test]
fn answering_yes_is_not_a_fingerprint() {
    let (dir, a, b) = two_installs();
    let (card, _) = card_of(dir.path(), &b, "bee");
    for answer in ["y\n", "yes\n", "\n", ""] {
        let out = jekt(&a, &["peer", "add", card.to_str().unwrap()], Some(answer));
        assert!(!out.status.success(), "{answer:?}");
    }
    assert!(text(&jekt(&a, &["peer", "list"], None).stdout).is_empty());
}

#[test]
fn a_card_on_standard_input_needs_the_fingerprint_on_the_command_line() {
    let (dir, a, b) = two_installs();
    let (card, fingerprint) = card_of(dir.path(), &b, "bee");
    let json = std::fs::read_to_string(&card).unwrap();
    let no_fp = jekt(&a, &["peer", "add", "-"], Some(&json));
    assert!(!no_fp.status.success());
    assert!(
        text(&no_fp.stderr).contains("--fingerprint"),
        "{}",
        text(&no_fp.stderr)
    );
    let with_fp = jekt(
        &a,
        &["peer", "add", "-", "--fingerprint", &fingerprint],
        Some(&json),
    );
    assert!(with_fp.status.success(), "{}", text(&with_fp.stderr));
}

#[test]
fn a_peer_is_not_pinned_twice_and_a_file_that_is_not_a_card_is_refused() {
    let (dir, a, b) = two_installs();
    let (card, fingerprint) = card_of(dir.path(), &b, "bee");
    assert!(jekt(
        &a,
        &[
            "peer",
            "add",
            card.to_str().unwrap(),
            "--fingerprint",
            &fingerprint
        ],
        None
    )
    .status
    .success());
    let again = jekt(
        &a,
        &[
            "peer",
            "add",
            card.to_str().unwrap(),
            "--fingerprint",
            &fingerprint,
        ],
        None,
    );
    assert!(!again.status.success());
    assert!(
        text(&again.stderr).contains("pinned already"),
        "{}",
        text(&again.stderr)
    );
    let junk = dir.path().join("junk.card");
    std::fs::write(&junk, "{\"name\":\"x\"}").unwrap();
    let refused = jekt(
        &a,
        &[
            "peer",
            "add",
            junk.to_str().unwrap(),
            "--fingerprint",
            "aaaaa-aaaaa-aaaaa-aaaaa-aaaaa",
        ],
        None,
    );
    assert!(!refused.status.success());
    assert!(
        text(&refused.stderr).contains("not an identity card"),
        "{}",
        text(&refused.stderr)
    );
}

#[test]
fn a_card_needs_a_key_and_a_name_that_could_be_a_file_name() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("fresh");
    let none = jekt(&home, &["card", "--name", "bee"], None);
    assert!(!none.status.success());
    assert!(
        text(&none.stderr).contains("jekt keygen"),
        "{}",
        text(&none.stderr)
    );
    assert!(jekt(&home, &["keygen"], None).status.success());
    let bad = jekt(&home, &["card", "--name", "../bee"], None);
    assert!(!bad.status.success());
    let named = jekt(&home, &["card", "--name", "bee"], None);
    assert!(named.status.success());
    let out = text(&named.stdout);
    assert!(
        out.lines().next().unwrap().ends_with("\"name\":\"bee\"}"),
        "{out}"
    );
    assert!(
        out.lines().nth(1).unwrap().starts_with("fingerprint "),
        "{out}"
    );
}

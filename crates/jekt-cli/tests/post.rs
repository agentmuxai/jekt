//! `jekt send` and `jekt receive` between two installs, run as the real binary.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

fn jekt(home: &Path, args: &[&str], stdin: Option<&str>) -> Output {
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

fn ok(out: Output) -> String {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn err(out: &Output) -> String {
    assert!(!out.status.success(), "it should have failed");
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// Install `name` with `agent`, in a fresh directory under `dir`.
fn install(dir: &Path, name: &str, agent: &str) -> PathBuf {
    let home = dir.join(name);
    ok(jekt(&home, &["keygen", "--agent", agent], None));
    home
}

/// Each install pins the other by the fingerprint it shows.
fn pair(dir: &Path, a: (&Path, &str), b: (&Path, &str)) {
    for (me, other) in [(a, b), (b, a)] {
        let shown = ok(jekt(other.0, &["card", "--name", other.1], None));
        let (card, fingerprint) = shown.split_once("fingerprint ").unwrap();
        let file = dir.join(format!("{}.card", other.1));
        std::fs::write(&file, card).unwrap();
        ok(jekt(
            me.0,
            &[
                "peer",
                "add",
                file.to_str().unwrap(),
                "--fingerprint",
                fingerprint.trim(),
            ],
            None,
        ));
    }
}

#[test]
fn a_message_goes_from_one_install_to_a_paired_one_as_text_on_a_pipe() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (
        install(dir.path(), "a", "builder"),
        install(dir.path(), "b", "reviewer"),
    );
    pair(dir.path(), (&a, "alpha"), (&b, "bravo"));
    let text = ok(jekt(
        &a,
        &[
            "send",
            "--from",
            "builder",
            "--to",
            "reviewer",
            "--to-peer",
            "bravo",
            "--kind",
            "question",
            "--body",
            "is it ready?",
        ],
        None,
    ));
    assert!(text.starts_with("amx-jekt-v2:{"), "{text}");
    let said = ok(jekt(&b, &["receive"], Some(&text)));
    assert!(
        said.starts_with("received j") && said.trim_end().ends_with("peer-verified (alpha)"),
        "{said}"
    );
    let again = jekt(&b, &["receive"], Some(&text));
    assert!(err(&again).contains("refused replayed"));
}

#[test]
fn a_message_from_an_install_nobody_paired_is_stored_as_self_declared() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (
        install(dir.path(), "a", "builder"),
        install(dir.path(), "b", "reviewer"),
    );
    let text = ok(jekt(
        &a,
        &[
            "send", "--from", "builder", "--to", "reviewer", "--body", "who am I",
        ],
        None,
    ));
    let said = ok(jekt(&b, &["receive"], Some(&text)));
    assert!(said.trim_end().ends_with("self-declared"), "{said}");
}

#[test]
fn an_agent_of_the_same_install_receives_at_once_and_the_text_is_still_printed() {
    let dir = tempfile::tempdir().unwrap();
    let a = install(dir.path(), "a", "builder");
    ok(jekt(&a, &["keygen", "--agent", "reviewer"], None));
    let out = jekt(
        &a,
        &[
            "send",
            "--from",
            "builder",
            "--to",
            "reviewer",
            "--body",
            "next door",
        ],
        None,
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).starts_with("amx-jekt-v2:"));
    let said = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        said.contains("received here, peer-verified (this install)"),
        "{said}"
    );
    assert_eq!(std::fs::read_dir(a.join("inbox/new")).unwrap().count(), 1);
}

#[test]
fn a_recipient_on_another_install_is_not_received_here_even_if_a_local_agent_has_its_name() {
    let dir = tempfile::tempdir().unwrap();
    let (a, b) = (
        install(dir.path(), "a", "builder"),
        install(dir.path(), "b", "builder"),
    );
    pair(dir.path(), (&a, "alpha"), (&b, "bravo"));
    let out = jekt(
        &a,
        &[
            "send",
            "--from",
            "builder",
            "--to",
            "builder",
            "--to-peer",
            "bravo",
            "--body",
            "over there",
        ],
        None,
    );
    assert!(out.status.success());
    assert!(!String::from_utf8_lossy(&out.stderr).contains("received here"));
    assert_eq!(std::fs::read_dir(a.join("inbox/new")).unwrap().count(), 0);
    let said = ok(jekt(
        &b,
        &["receive"],
        Some(&String::from_utf8_lossy(&out.stdout)),
    ));
    assert!(said.trim_end().ends_with("peer-verified (alpha)"), "{said}");
}

#[test]
fn the_text_can_come_from_a_file_or_standard_input_and_a_message_needs_some() {
    let dir = tempfile::tempdir().unwrap();
    let a = install(dir.path(), "a", "builder");
    let file = dir.path().join("body.txt");
    std::fs::write(&file, "from a file\nsecond line").unwrap();
    let from_file = ok(jekt(
        &a,
        &[
            "send",
            "--from",
            "builder",
            "--to",
            "nobody",
            "--body-file",
            file.to_str().unwrap(),
        ],
        None,
    ));
    assert!(
        from_file.contains("from a file\\nsecond line"),
        "{from_file}"
    );
    let piped = ok(jekt(
        &a,
        &[
            "send",
            "--from",
            "builder",
            "--to",
            "nobody",
            "--body-file",
            "-",
        ],
        Some("typed in"),
    ));
    assert!(piped.contains("typed in"), "{piped}");
    let none = jekt(&a, &["send", "--from", "builder", "--to", "nobody"], None);
    assert!(err(&none).contains("--body"));
}

#[test]
fn a_send_with_a_wrong_option_or_an_unknown_agent_or_peer_makes_no_message() {
    let dir = tempfile::tempdir().unwrap();
    let a = install(dir.path(), "a", "builder");
    for args in [
        vec![
            "send", "--from", "builder", "--to", "x", "--body", "b", "--kind", "gossip",
        ],
        vec![
            "send", "--from", "builder", "--to", "x", "--body", "b", "--reply", "maybe",
        ],
        vec![
            "send",
            "--from",
            "builder",
            "--to",
            "x",
            "--body",
            "b",
            "--priority",
            "now",
        ],
        vec![
            "send", "--from", "builder", "--to", "x", "--body", "b", "--tier", "root",
        ],
        vec!["send", "--from", "ghost", "--to", "x", "--body", "b"],
        vec![
            "send",
            "--from",
            "builder",
            "--to",
            "x",
            "--to-peer",
            "nobody",
            "--body",
            "b",
        ],
    ] {
        assert!(!jekt(&a, &args, None).status.success(), "{args:?}");
    }
    assert_eq!(std::fs::read_dir(a.join("outbox")).unwrap().count(), 0);
}

#[test]
fn receive_refuses_what_is_not_a_message_and_a_file_that_is_not_there() {
    let dir = tempfile::tempdir().unwrap();
    let b = install(dir.path(), "b", "reviewer");
    assert!(err(&jekt(&b, &["receive"], Some("hello"))).contains("refused malformed"));
    assert!(err(&jekt(&b, &["receive", "/no/such/file"], None)).contains("cannot read"));
    let fresh = dir.path().join("fresh");
    assert!(err(&jekt(&fresh, &["receive"], Some("x"))).contains("jekt keygen"));
    assert!(std::fs::read_to_string(b.join("log/refusals.log"))
        .unwrap()
        .contains("malformed"));
}

#[test]
fn a_file_or_input_over_the_bound_is_a_size_error_and_not_a_cut_off_text() {
    let dir = tempfile::tempdir().unwrap();
    let a = install(dir.path(), "a", "builder");
    let big = dir.path().join("big.txt");
    std::fs::write(&big, vec![b'x'; 1024 * 1024 + 64]).unwrap();
    let body = jekt(
        &a,
        &[
            "send",
            "--from",
            "builder",
            "--to",
            "nobody",
            "--body-file",
            big.to_str().unwrap(),
        ],
        None,
    );
    assert!(
        err(&body).contains("larger than"),
        "{}",
        String::from_utf8_lossy(&body.stderr)
    );
    let received = jekt(&a, &["receive", big.to_str().unwrap()], None);
    assert!(
        err(&received).contains("larger than"),
        "{}",
        String::from_utf8_lossy(&received.stderr)
    );
    let piped = jekt(&a, &["receive"], Some(&"y".repeat(1024 * 1024 + 64)));
    assert!(err(&piped).contains("larger than"));
    // Multi-byte characters at the cut do not turn a size error into a "not UTF-8" one.
    let wide = "\u{20ac}".repeat(400_000);
    let cut = jekt(
        &a,
        &[
            "send",
            "--from",
            "builder",
            "--to",
            "nobody",
            "--body-file",
            "-",
        ],
        Some(&wide),
    );
    assert!(
        err(&cut).contains("larger than"),
        "{}",
        String::from_utf8_lossy(&cut.stderr)
    );
    assert_eq!(std::fs::read_dir(a.join("outbox")).unwrap().count(), 0);
}

#[test]
fn a_recipient_name_that_is_a_path_is_never_looked_for_among_this_installs_agents() {
    let dir = tempfile::tempdir().unwrap();
    let a = install(dir.path(), "a", "builder");
    // A file that a path-like name would reach from agents/: `agents/../instance.key` is `identity/instance.key`.
    let out = jekt(
        &a,
        &[
            "send",
            "--from",
            "builder",
            "--to",
            "../instance",
            "--body",
            "probe",
        ],
        None,
    );
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!String::from_utf8_lossy(&out.stderr).contains("received here"));
    assert_eq!(std::fs::read_dir(a.join("inbox/new")).unwrap().count(), 0);
    assert!(
        std::fs::read_to_string(a.join("log/refusals.log")).is_err(),
        "nothing was tried locally, so nothing was refused"
    );
}

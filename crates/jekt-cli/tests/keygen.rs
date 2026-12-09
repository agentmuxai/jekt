//! `jekt keygen`, run as the real binary against a temporary profile.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Output};

fn jekt(home: &std::path::Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_jekt"))
        .args(args)
        .env("JEKT_HOME", home)
        .env_remove("HOME")
        .output()
        .unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn keygen_makes_the_install_key_once_and_reports_it_again_without_changing_it() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("jekt");
    let first = jekt(&home, &["keygen"]);
    assert!(first.status.success(), "{}", text(&first.stderr));
    let out = text(&first.stdout);
    let id = out
        .strip_prefix("instance ")
        .and_then(|r| r.strip_suffix(" made\n"))
        .expect(&out)
        .to_string();
    assert_eq!(id.len(), 26);
    let key_before = fs::read(home.join("identity/instance.key")).unwrap();

    let second = jekt(&home, &["keygen"]);
    assert!(second.status.success());
    assert_eq!(text(&second.stdout), format!("instance {id} kept\n"));
    assert_eq!(
        fs::read(home.join("identity/instance.key")).unwrap(),
        key_before
    );
}

#[test]
fn keygen_with_an_agent_makes_its_key_and_certificate_and_will_not_remake_them() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("jekt");
    let first = jekt(&home, &["keygen", "--agent", "builder"]);
    assert!(first.status.success(), "{}", text(&first.stderr));
    let out = text(&first.stdout);
    assert!(
        out.starts_with("instance ") && out.contains("agent builder key "),
        "{out}"
    );
    for file in [
        "identity/agents/builder.key",
        "identity/agents/builder.cert",
        "identity/instance.key",
    ] {
        assert_eq!(
            fs::metadata(home.join(file)).unwrap().permissions().mode() & 0o777,
            0o600,
            "{file}"
        );
    }
    let cert_before = fs::read(home.join("identity/agents/builder.cert")).unwrap();

    let again = jekt(&home, &["keygen", "--agent", "builder"]);
    assert!(!again.status.success());
    assert!(
        text(&again.stderr).contains("has a key already"),
        "{}",
        text(&again.stderr)
    );
    assert_eq!(
        fs::read(home.join("identity/agents/builder.cert")).unwrap(),
        cert_before
    );

    let other = jekt(&home, &["keygen", "--agent", "reviewer"]);
    assert!(other.status.success());
    assert!(text(&other.stdout).starts_with(&format!(
        "instance {}",
        out.split_whitespace().nth(1).unwrap()
    )));
}

#[test]
fn keygen_refuses_an_agent_name_that_is_not_a_file_name_and_makes_no_agent() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("jekt");
    let bad = jekt(&home, &["keygen", "--agent", "../evil"]);
    assert!(!bad.status.success());
    assert!(
        text(&bad.stderr).contains("agent name"),
        "{}",
        text(&bad.stderr)
    );
    assert_eq!(
        fs::read_dir(home.join("identity/agents")).unwrap().count(),
        0
    );
}

#[test]
fn keygen_refuses_a_profile_directory_open_to_others() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("jekt");
    assert!(jekt(&home, &["keygen"]).status.success());
    fs::set_permissions(home.join("identity"), fs::Permissions::from_mode(0o755)).unwrap();
    let refused = jekt(&home, &["keygen", "--agent", "builder"]);
    assert!(!refused.status.success());
    assert!(
        text(&refused.stderr).contains("open to other users"),
        "{}",
        text(&refused.stderr)
    );
    assert!(!home.join("identity/agents/builder.key").exists());
}

#[test]
fn without_a_home_the_command_says_so() {
    let output = Command::new(env!("CARGO_BIN_EXE_jekt"))
        .arg("keygen")
        .env_remove("JEKT_HOME")
        .env_remove("HOME")
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(
        text(&output.stderr).contains("neither JEKT_HOME nor HOME"),
        "{}",
        text(&output.stderr)
    );
}

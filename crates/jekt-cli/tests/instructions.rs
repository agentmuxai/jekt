//! `jekt instructions`, run as the real binary.

use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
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
fn with_no_target_it_prints_the_template() {
    let dir = tempfile::tempdir().unwrap();
    let out = jekt(&dir.path().join("jekt"), &["instructions"]);
    assert!(out.status.success(), "{}", text(&out.stderr));
    let printed = text(&out.stdout);
    assert!(printed.starts_with("<!-- jekt-instructions:begin -->\n"));
    assert!(printed.contains("`[JEKT-NOTICE`") && printed.contains("jekt read <id>"));
    assert!(printed.ends_with("<!-- jekt-instructions:end -->\n"));
}

#[test]
fn a_harness_install_makes_the_file_and_a_second_run_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let work = dir.path().join("work");
    fs::create_dir(&work).unwrap();
    let args = [
        "instructions",
        "--harness",
        "claude-code",
        "--dir",
        work.to_str().unwrap(),
    ];
    let first = jekt(&dir.path().join("jekt"), &args);
    assert!(first.status.success(), "{}", text(&first.stderr));
    assert!(text(&first.stdout).ends_with("CLAUDE.md installed\n"));
    let file = work.join("CLAUDE.md");
    let made = fs::read_to_string(&file).unwrap();
    assert!(made.contains("[JEKT-NOTICE"));
    assert_eq!(
        fs::metadata(&file).unwrap().permissions().mode() & 0o777,
        0o644
    );
    let second = jekt(&dir.path().join("jekt"), &args);
    assert!(text(&second.stdout).ends_with("CLAUDE.md is up to date\n"));
    assert_eq!(fs::read_to_string(&file).unwrap(), made);
}

#[test]
fn the_rest_of_the_file_and_its_mode_are_kept_and_a_stale_block_is_replaced() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("AGENTS.md");
    fs::write(&file, "# Mine\nrule one\n\n<!-- jekt-instructions:begin -->\nold\n<!-- jekt-instructions:end -->\n\n# After\n").unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
    let out = jekt(
        &dir.path().join("jekt"),
        &["instructions", "--file", file.to_str().unwrap()],
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(text(&out.stdout).ends_with("AGENTS.md updated\n"));
    let now = fs::read_to_string(&file).unwrap();
    assert!(now.starts_with("# Mine\nrule one\n\n") && now.ends_with("\n# After\n"));
    assert!(!now.contains("\nold\n") && now.contains("jekt read <id>"));
    assert_eq!(
        fs::metadata(&file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::read_dir(dir.path()).unwrap().count(),
        1,
        "no temporary file is left"
    );
}

#[test]
fn a_link_is_followed_and_the_real_file_changes() {
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("CLAUDE.md");
    fs::write(&real, "x\n").unwrap();
    let link = dir.path().join("AGENTS.md");
    symlink(&real, &link).unwrap();
    let out = jekt(
        &dir.path().join("jekt"),
        &["instructions", "--file", link.to_str().unwrap()],
    );
    assert!(out.status.success(), "{}", text(&out.stderr));
    assert!(fs::symlink_metadata(&link)
        .unwrap()
        .file_type()
        .is_symlink());
    assert!(fs::read_to_string(&real).unwrap().contains("[JEKT-NOTICE"));
}

#[test]
fn a_broken_block_a_directory_and_an_unknown_harness_are_refused_and_nothing_changes() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("jekt");
    let broken = dir.path().join("broken.md");
    fs::write(&broken, "a\n<!-- jekt-instructions:begin -->\nb\n").unwrap();
    let out = jekt(&home, &["instructions", "--file", broken.to_str().unwrap()]);
    assert!(
        !out.status.success() && text(&out.stderr).contains("marker"),
        "{}",
        text(&out.stderr)
    );
    assert_eq!(
        fs::read_to_string(&broken).unwrap(),
        "a\n<!-- jekt-instructions:begin -->\nb\n"
    );
    let out = jekt(
        &home,
        &["instructions", "--file", dir.path().to_str().unwrap()],
    );
    assert!(!out.status.success() && text(&out.stderr).contains("not a regular file"));
    let binary = dir.path().join("bin.md");
    fs::write(&binary, [0xff, 0xfe, 0x00]).unwrap();
    let out = jekt(&home, &["instructions", "--file", binary.to_str().unwrap()]);
    assert!(!out.status.success() && text(&out.stderr).contains("not UTF-8"));
    let out = jekt(&home, &["instructions", "--harness", "no-such"]);
    assert!(!out.status.success() && text(&out.stderr).contains("--file"));
}

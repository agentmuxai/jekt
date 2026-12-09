//! The install's identity and its agents' keys: made once, never replaced, certified by the install.

use std::fs;
use std::os::unix::fs::PermissionsExt;

use jekt_mailbox::{
    check_cert, create_agent, create_instance, create_secret, load_agent, load_instance,
    load_notice_key, valid_agent_name, Error, Home,
};

fn made_home() -> (tempfile::TempDir, Home) {
    let dir = tempfile::tempdir().unwrap();
    let home = Home::at(dir.path().join("jekt"));
    home.ensure().unwrap();
    (dir, home)
}

fn mode(path: &std::path::Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn an_instance_identity_is_made_with_tight_modes_and_loads_back_the_same() {
    let (_guard, home) = made_home();
    let made = create_instance(&home).unwrap();
    for file in ["instance.key", "instance.pub", "notice.key"] {
        assert_eq!(mode(&home.identity_dir().join(file)), 0o600, "{file}");
    }
    let loaded = load_instance(&home).unwrap();
    assert_eq!(loaded.instance_id, made.instance_id);
    assert_eq!(loaded.signing.to_bytes(), made.signing.to_bytes());
    assert_eq!(made.instance_id.len(), 26);
    assert_eq!(load_notice_key(&home).unwrap().len(), 32);
    let public = fs::read_to_string(home.identity_dir().join("instance.pub")).unwrap();
    assert_eq!(
        public,
        jekt_core::keys::b64url(&made.signing.verifying_key().to_bytes())
    );
}

#[test]
fn an_instance_identity_is_never_replaced() {
    let (_guard, home) = made_home();
    let first = create_instance(&home).unwrap();
    assert!(matches!(create_instance(&home), Err(Error::Exists { .. })));
    assert_eq!(
        load_instance(&home).unwrap().signing.to_bytes(),
        first.signing.to_bytes()
    );
}

#[test]
fn two_installs_get_different_keys_and_a_key_is_not_all_zeros() {
    let (_g1, a) = made_home();
    let (_g2, b) = made_home();
    let ia = create_instance(&a).unwrap();
    let ib = create_instance(&b).unwrap();
    assert_ne!(ia.signing.to_bytes(), ib.signing.to_bytes());
    assert_ne!(ia.signing.to_bytes(), [0u8; 32]);
    assert_ne!(load_notice_key(&a).unwrap(), load_notice_key(&b).unwrap());
}

#[test]
fn an_agent_gets_a_key_and_a_certificate_the_install_vouches_for() {
    let (_guard, home) = made_home();
    let instance = create_instance(&home).unwrap();
    let agent = create_agent(&home, &instance, "builder", 1_790_000_000).unwrap();
    assert_eq!(mode(&home.agents_dir().join("builder.key")), 0o600);
    assert_eq!(mode(&home.agents_dir().join("builder.cert")), 0o600);
    let loaded = load_agent(&home, "builder").unwrap();
    assert_eq!(loaded.signing.to_bytes(), agent.signing.to_bytes());
    assert_eq!(loaded.cert, agent.cert);
    let value = loaded.cert.to_value();
    assert!(check_cert(
        &value,
        &instance.signing.verifying_key(),
        "builder",
        &loaded.key_id
    )
    .is_some());
    assert_eq!(loaded.cert.instance, instance.instance_id);
    assert_eq!(loaded.cert.issued, 1_790_000_000);
}

#[test]
fn an_agent_is_never_replaced_and_a_second_agent_is_its_own() {
    let (_guard, home) = made_home();
    let instance = create_instance(&home).unwrap();
    let first = create_agent(&home, &instance, "builder", 1).unwrap();
    assert!(matches!(
        create_agent(&home, &instance, "builder", 2),
        Err(Error::Exists { .. })
    ));
    assert_eq!(
        load_agent(&home, "builder").unwrap().signing.to_bytes(),
        first.signing.to_bytes()
    );
    assert_eq!(
        load_agent(&home, "builder").unwrap().cert.issued,
        1,
        "the first certificate is the one kept"
    );
    let other = create_agent(&home, &instance, "reviewer", 3).unwrap();
    assert_ne!(other.key_id, first.key_id);
}

#[test]
fn an_agent_name_that_could_name_another_file_is_refused() {
    let (_guard, home) = made_home();
    let instance = create_instance(&home).unwrap();
    for bad in [
        "",
        ".hidden",
        "..",
        "../x",
        "a/b",
        "has space",
        "nul\0",
        &"x".repeat(65),
    ] {
        assert!(!valid_agent_name(bad), "{bad:?}");
        assert!(
            matches!(create_agent(&home, &instance, bad, 1), Err(Error::BadName)),
            "{bad:?}"
        );
        assert!(
            matches!(load_agent(&home, bad), Err(Error::BadName)),
            "{bad:?}"
        );
    }
    for good in ["builder", "a", "Agent-2.x_y", &"x".repeat(64)] {
        assert!(valid_agent_name(good), "{good:?}");
    }
    assert_eq!(fs::read_dir(home.agents_dir()).unwrap().count(), 0);
}

#[test]
fn a_key_file_that_is_not_a_key_or_is_open_to_others_does_not_load() {
    let (_guard, home) = made_home();
    create_instance(&home).unwrap();
    let key = home.identity_dir().join("instance.key");
    fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        load_instance(&home),
        Err(Error::InsecureMode { .. })
    ));
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&key, "not a key").unwrap();
    assert!(matches!(load_instance(&home), Err(Error::BadKey { .. })));
    fs::write(home.identity_dir().join("notice.key"), [1u8; 7]).unwrap();
    fs::set_permissions(
        home.identity_dir().join("notice.key"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    assert!(matches!(load_notice_key(&home), Err(Error::BadKey { .. })));
}

#[test]
fn create_secret_leaves_an_existing_file_alone_and_no_temp_file_behind() {
    let (_guard, home) = made_home();
    let path = home.identity_dir().join("x.key");
    create_secret(&path, b"first").unwrap();
    assert!(matches!(
        create_secret(&path, b"second"),
        Err(Error::Exists { .. })
    ));
    assert_eq!(fs::read(&path).unwrap(), b"first");
    assert_eq!(mode(&path), 0o600);
    let names: Vec<_> = fs::read_dir(home.identity_dir())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert!(
        names
            .iter()
            .all(|n| !n.ends_with(".new") && !n.ends_with(".tmp")),
        "{names:?}"
    );
}

#[test]
fn a_run_that_died_before_the_key_is_redone_whole_and_a_repeat_writes_nothing() {
    let (_guard, home) = made_home();
    // What a run that died after the notice key and the public file, before the key, leaves behind.
    fs::write(home.identity_dir().join("notice.key"), [5u8; 32]).unwrap();
    fs::write(home.identity_dir().join("instance.pub"), "stale").unwrap();
    let made = create_instance(&home).unwrap();
    assert_eq!(load_instance(&home).unwrap().instance_id, made.instance_id);
    assert_ne!(
        load_notice_key(&home).unwrap(),
        [5u8; 32],
        "the leftover notice key was replaced"
    );
    let public = fs::read_to_string(home.identity_dir().join("instance.pub")).unwrap();
    assert_eq!(
        public,
        jekt_core::keys::b64url(&made.signing.verifying_key().to_bytes())
    );

    let (notice, pub_before) = (load_notice_key(&home).unwrap(), public);
    assert!(matches!(create_instance(&home), Err(Error::Exists { .. })));
    assert_eq!(
        load_notice_key(&home).unwrap(),
        notice,
        "a refused repeat leaves the notice key alone"
    );
    assert_eq!(
        fs::read_to_string(home.identity_dir().join("instance.pub")).unwrap(),
        pub_before
    );
}

#[test]
fn an_agent_run_that_died_before_the_key_is_redone_and_a_repeat_keeps_the_certificate() {
    let (_guard, home) = made_home();
    let instance = create_instance(&home).unwrap();
    fs::write(home.agents_dir().join("builder.cert"), "{\"half\":true}").unwrap();
    let agent = create_agent(&home, &instance, "builder", 7).unwrap();
    assert_eq!(load_agent(&home, "builder").unwrap().cert, agent.cert);
    let cert_before = fs::read(home.agents_dir().join("builder.cert")).unwrap();
    assert!(matches!(
        create_agent(&home, &instance, "builder", 8),
        Err(Error::Exists { .. })
    ));
    assert_eq!(
        fs::read(home.agents_dir().join("builder.cert")).unwrap(),
        cert_before
    );
}

#[test]
fn many_runs_at_one_moment_make_one_identity() {
    let (_guard, home) = made_home();
    let home = std::sync::Arc::new(home);
    let handles: Vec<_> = (0..12)
        .map(|_| {
            let home = std::sync::Arc::clone(&home);
            std::thread::spawn(move || create_instance(&home).map(|i| i.instance_id))
        })
        .collect();
    let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
    let made: Vec<_> = results.iter().filter_map(|r| r.as_ref().ok()).collect();
    assert_eq!(made.len(), 1, "{results:?}");
    assert!(
        results
            .iter()
            .filter(|r| matches!(r, Err(Error::Exists { .. })))
            .count()
            == 11,
        "{results:?}"
    );
    assert_eq!(load_instance(&home).unwrap().instance_id, *made[0]);
}

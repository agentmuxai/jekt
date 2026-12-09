//! What the fuzz targets share: the vectors' fixed keys and clock, and a profile directory made once per process.

use std::path::PathBuf;
use std::sync::OnceLock;

use ed25519_dalek::{SigningKey, VerifyingKey};
use jekt_mailbox::{create_agent, create_instance, write_secret, Home};

/// The clock every check runs at (the vectors' `now`).
pub const NOW: i64 = 1_790_000_000;
/// The agent of this install that messages are addressed to in the vectors.
pub const LOCAL_AGENT: &str = "bob";

/// The vectors' `sender_instance` key: the key a certificate is checked under.
pub fn sender_instance_key() -> VerifyingKey {
    SigningKey::from_bytes(&[3; 32]).verifying_key()
}

/// A profile of its own in the temporary directory, made on first use: an instance, and the agent `bob`.
pub fn home() -> &'static Home {
    static HOME: OnceLock<Home> = OnceLock::new();
    HOME.get_or_init(|| {
        let root: PathBuf =
            std::env::temp_dir().join(format!("jekt-mailbox-fuzz-{}", std::process::id()));
        let home = Home::at(root);
        home.ensure().expect("the profile directories");
        let instance = create_instance(&home).expect("an instance");
        create_agent(&home, &instance, LOCAL_AGENT, NOW).expect("an agent");
        // The vectors' notice key, so that the seeded notice lines have MACs that check.
        let key: Vec<u8> = (0..32).collect();
        write_secret(&home.identity_dir().join("notice.key"), &key).expect("the notice key");
        home
    })
}

/// Empty the inbox and the replay marks, so that a long run does not fill the disk with stored messages.
pub fn clear_inbox(home: &Home) {
    for dir in [
        home.inbox_dir().join("new"),
        home.inbox_dir().join("cur"),
        home.receipts_dir().join("seen"),
    ] {
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
}

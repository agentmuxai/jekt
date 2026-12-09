#![no_main]
//! The certificate check never panics; a certificate it accepts is for the agent and key asked about, and checks again
//! when written out and read back.

use jekt_mailbox::check_cert;
use libfuzzer_sys::fuzz_target;

const AGENT: &str = "alice";
const AGENT_KEY_ID: &str = "NHUPmL1Z_PyUbaRaqr6TO-FUpLUJThxKv0KGZQXzyX4";

fuzz_target!(|data: &[u8]| {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(data) else {
        return;
    };
    let instance = jekt_mailbox_fuzz::sender_instance_key();
    if let Some(cert) = check_cert(&value, &instance, AGENT, AGENT_KEY_ID) {
        assert_eq!(cert.agent, AGENT);
        assert_eq!(cert.key, AGENT_KEY_ID);
        assert_eq!(
            check_cert(&cert.to_value(), &instance, AGENT, AGENT_KEY_ID),
            Some(cert)
        );
    }
});

//! The certificate an install makes for one of its agents' keys (part 2 of the v2 draft, section 2): who the agent is,
//! which key is its own (the key id, and the public key itself, which a receiver needs to check a signature), and that
//! the install vouches for it. It rides beside a message and is checked on its own
//! against the install key a person pinned; no envelope signature covers it.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use jekt_core::canonical::canonicalize;
use jekt_core::keys::{b64url, b64url_decode, instance_id, key_id};
use serde_json::{json, Value};

/// The domain of a certificate signature: these bytes and a line feed come before the canonical certificate.
pub const CERT_DOMAIN: &str = "amx-jekt-v2-cert";

/// A certificate: `instance` vouches that `key` is the key of `agent`, as of `issued`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cert {
    pub instance: String,
    pub agent: String,
    pub key: String,
    /// The agent's 32-byte public key, unpadded base64url; `key` is its id.
    pub public: String,
    pub issued: i64,
    /// Unpadded base64url of the instance key's signature.
    pub sig: String,
}

impl Cert {
    /// The certificate as a JSON object: `instance`, `agent`, `key`, `public`, `issued` and `sig`.
    pub fn to_value(&self) -> Value {
        json!({
            "instance": self.instance,
            "agent": self.agent,
            "key": self.key,
            "public": self.public,
            "issued": self.issued,
            "sig": self.sig,
        })
    }
}

/// The bytes a certificate is signed over, or `None` when `issued` is beyond 2^53 - 1 (it has no canonical form).
fn signed_bytes(
    instance: &str,
    agent: &str,
    key: &str,
    public: &str,
    issued: i64,
) -> Option<Vec<u8>> {
    let body = json!({ "instance": instance, "agent": agent, "key": key, "public": public, "issued": issued });
    let canonical = canonicalize(&body).ok()?;
    let mut bytes = Vec::with_capacity(CERT_DOMAIN.len() + 1 + canonical.len());
    bytes.extend_from_slice(CERT_DOMAIN.as_bytes());
    bytes.push(b'\n');
    bytes.extend_from_slice(&canonical);
    Some(bytes)
}

/// The certificate `instance_key` makes for `agent`, whose own public key is `agent_public`.
pub fn make_cert(
    instance_key: &SigningKey,
    agent: &str,
    agent_public: &[u8; 32],
    issued: i64,
) -> Cert {
    let instance = instance_id(&instance_key.verifying_key().to_bytes());
    let key = key_id(agent_public);
    let public = b64url(agent_public);
    let signature = instance_key.sign(
        &signed_bytes(&instance, agent, &key, &public, issued)
            .expect("`issued` is a time in seconds, within 2^53 - 1"),
    );
    Cert {
        instance,
        agent: agent.to_string(),
        key,
        public,
        issued,
        sig: b64url(&signature.to_bytes()),
    }
}

/// Check a certificate received as JSON: exactly its six members, made by `instance_public` (its `instance` must be
/// the id of that key), for `agent` and for the key whose id is `agent_key_id`, with a `public` that is a 32-byte key
/// whose id is `key`. Gives the certificate, or `None`.
pub fn check_cert(
    value: &Value,
    instance_public: &VerifyingKey,
    agent: &str,
    agent_key_id: &str,
) -> Option<Cert> {
    let members = value.as_object()?;
    if members.len() != 6 {
        return None;
    }
    let text = |name: &str| members.get(name)?.as_str().map(str::to_string);
    let cert = Cert {
        instance: text("instance")?,
        agent: text("agent")?,
        key: text("key")?,
        public: text("public")?,
        issued: members.get("issued")?.as_i64()?,
        sig: text("sig")?,
    };
    if cert.instance != instance_id(&instance_public.to_bytes())
        || cert.agent != agent
        || cert.key != agent_key_id
    {
        return None;
    }
    let public: [u8; 32] = b64url_decode(&cert.public)?.try_into().ok()?;
    if key_id(&public) != cert.key {
        return None;
    }
    let sig_bytes: [u8; 64] = b64url_decode(&cert.sig)?.try_into().ok()?;
    let bytes = signed_bytes(
        &cert.instance,
        &cert.agent,
        &cert.key,
        &cert.public,
        cert.issued,
    )?;
    instance_public
        .verify_strict(&bytes, &Signature::from_bytes(&sig_bytes))
        .ok()?;
    Some(cert)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    #[test]
    fn a_certificate_checks_for_its_agent_key_and_instance_only() {
        let instance = key(1);
        let agent = key(2);
        let agent_public = agent.verifying_key().to_bytes();
        let cert = make_cert(&instance, "builder", &agent_public, 1_790_000_000);
        let value = cert.to_value();
        let instance_public = instance.verifying_key();
        let agent_key = key_id(&agent_public);
        assert_eq!(
            check_cert(&value, &instance_public, "builder", &agent_key),
            Some(cert)
        );
        assert_eq!(
            check_cert(&value, &instance_public, "reviewer", &agent_key),
            None,
            "another agent name"
        );
        assert_eq!(
            check_cert(&value, &instance_public, "builder", &key_id(&[9; 32])),
            None,
            "another key"
        );
        assert_eq!(
            check_cert(&value, &key(3).verifying_key(), "builder", &agent_key),
            None,
            "another instance"
        );
    }

    #[test]
    fn a_certificate_with_an_issue_time_beyond_2_to_the_53_does_not_check() {
        let instance = key(1);
        let agent_public = key(2).verifying_key().to_bytes();
        let agent_key = key_id(&agent_public);
        let mut value = make_cert(&instance, "builder", &agent_public, 100).to_value();
        for beyond in [17_900_000_178_996_400_i64, i64::MAX, i64::MIN] {
            value["issued"] = json!(beyond);
            assert_eq!(
                check_cert(&value, &instance.verifying_key(), "builder", &agent_key),
                None
            );
        }
    }

    #[test]
    fn a_changed_certificate_or_one_with_an_extra_member_does_not_check() {
        let instance = key(1);
        let agent_public = key(2).verifying_key().to_bytes();
        let agent_key = key_id(&agent_public);
        let value = make_cert(&instance, "builder", &agent_public, 100).to_value();
        let public = instance.verifying_key();
        let mut later = value.clone();
        later["issued"] = json!(101);
        assert_eq!(check_cert(&later, &public, "builder", &agent_key), None);
        let mut extra = value.clone();
        extra["note"] = json!("x");
        assert_eq!(check_cert(&extra, &public, "builder", &agent_key), None);
        let mut other_public = value.clone();
        other_public["public"] = json!(b64url(&key(9).verifying_key().to_bytes()));
        assert_eq!(
            check_cert(&other_public, &public, "builder", &agent_key),
            None,
            "a public key whose id is not `key`"
        );
        let mut flipped = value.clone();
        let mut sig = b64url_decode(flipped["sig"].as_str().unwrap()).unwrap();
        sig[0] ^= 1;
        flipped["sig"] = json!(b64url(&sig));
        assert_eq!(check_cert(&flipped, &public, "builder", &agent_key), None);
        assert_eq!(
            check_cert(&json!("not an object"), &public, "builder", &agent_key),
            None
        );
    }

    #[test]
    fn a_certificate_is_not_a_signature_for_anything_else() {
        // The domain keeps a certificate signature from being an envelope signature over the same bytes.
        let instance = key(1);
        let agent_public = key(2).verifying_key().to_bytes();
        let cert = make_cert(&instance, "builder", &agent_public, 100);
        let body = json!({ "instance": cert.instance, "agent": "builder", "key": cert.key, "public": cert.public, "issued": 100 });
        let bare = canonicalize(&body).unwrap();
        let sig: [u8; 64] = b64url_decode(&cert.sig).unwrap().try_into().unwrap();
        assert!(instance
            .verifying_key()
            .verify_strict(&bare, &Signature::from_bytes(&sig))
            .is_err());
    }
}

use ed25519_dalek::SigningKey;
use jekt_core::keys::{b64url, b64url_decode, instance_id, key_id};

use crate::cert::{make_cert, Cert};
use crate::error::Error;
use crate::random::random_bytes;
use crate::secret::{create_secret, read_secret};
use crate::Home;

/// The install: its key, its id, and the key of the notice lines (part 2, section 3.3).
#[derive(Debug)]
pub struct InstanceIdentity {
    pub signing: SigningKey,
    pub instance_id: String,
}

/// An agent of this install: its key and the certificate the install made for it.
#[derive(Debug)]
pub struct AgentIdentity {
    pub name: String,
    pub signing: SigningKey,
    pub key_id: String,
    pub cert: Cert,
}

/// An agent name is a file name here, so: 1 to 64 characters of `A-Z a-z 0-9 . _ -`, not starting with a dot.
pub fn valid_agent_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Make the install's identity: `identity/instance.key` (the seed), `instance.pub` and `notice.key` (32 random bytes).
/// An identity that is there is never replaced ([`Error::Exists`]).
pub fn create_instance(home: &Home) -> Result<InstanceIdentity, Error> {
    let dir = home.identity_dir();
    let seed: [u8; 32] = random_bytes()?;
    let signing = SigningKey::from_bytes(&seed);
    create_secret(&dir.join("instance.key"), b64url(&seed).as_bytes())?;
    // A second file that is only public, written the same way so a half-made identity is never mistaken for a whole one:
    // the key goes first, and a notice key or public file left over from a failed run is replaced by the next.
    let public = signing.verifying_key().to_bytes();
    crate::secret::write_secret(&dir.join("instance.pub"), b64url(&public).as_bytes())?;
    crate::secret::write_secret(&dir.join("notice.key"), &random_bytes::<32>()?)?;
    Ok(InstanceIdentity {
        instance_id: instance_id(&public),
        signing,
    })
}

/// The install's identity, from `identity/instance.key`.
pub fn load_instance(home: &Home) -> Result<InstanceIdentity, Error> {
    let path = home.identity_dir().join("instance.key");
    let signing = load_signing_key(&path)?;
    Ok(InstanceIdentity {
        instance_id: instance_id(&signing.verifying_key().to_bytes()),
        signing,
    })
}

/// The 32 bytes that key the notice lines.
pub fn load_notice_key(home: &Home) -> Result<[u8; 32], Error> {
    let path = home.identity_dir().join("notice.key");
    read_secret(&path)?
        .try_into()
        .map_err(|_| Error::BadKey { path })
}

/// Make an agent's key and the certificate the install makes for it, as `identity/agents/<name>.key` and `.cert`.
/// An agent that is there is never replaced.
pub fn create_agent(
    home: &Home,
    instance: &InstanceIdentity,
    name: &str,
    issued: i64,
) -> Result<AgentIdentity, Error> {
    if !valid_agent_name(name) {
        return Err(Error::BadName);
    }
    let dir = home.agents_dir();
    let seed: [u8; 32] = random_bytes()?;
    let signing = SigningKey::from_bytes(&seed);
    let public = signing.verifying_key().to_bytes();
    let cert = make_cert(&instance.signing, name, &public, issued);
    create_secret(&dir.join(format!("{name}.key")), b64url(&seed).as_bytes())?;
    if let Err(e) = crate::secret::write_secret(
        &dir.join(format!("{name}.cert")),
        cert.to_value().to_string().as_bytes(),
    ) {
        let _ = std::fs::remove_file(dir.join(format!("{name}.key")));
        return Err(e);
    }
    Ok(AgentIdentity {
        name: name.to_string(),
        key_id: key_id(&public),
        signing,
        cert,
    })
}

/// An agent's key, from `identity/agents/<name>.key`, with its certificate as written.
pub fn load_agent(home: &Home, name: &str) -> Result<AgentIdentity, Error> {
    if !valid_agent_name(name) {
        return Err(Error::BadName);
    }
    let dir = home.agents_dir();
    let signing = load_signing_key(&dir.join(format!("{name}.key")))?;
    let cert_path = dir.join(format!("{name}.cert"));
    let cert_value: serde_json::Value =
        serde_json::from_slice(&read_secret(&cert_path)?).map_err(|_| Error::BadKey {
            path: cert_path.clone(),
        })?;
    let text = |field: &str| {
        cert_value
            .get(field)
            .and_then(|v| v.as_str())
            .map(str::to_string)
    };
    let cert = (|| {
        Some(Cert {
            instance: text("instance")?,
            agent: text("agent")?,
            key: text("key")?,
            issued: cert_value.get("issued")?.as_i64()?,
            sig: text("sig")?,
        })
    })()
    .ok_or(Error::BadKey { path: cert_path })?;
    Ok(AgentIdentity {
        name: name.to_string(),
        key_id: key_id(&signing.verifying_key().to_bytes()),
        signing,
        cert,
    })
}

fn load_signing_key(path: &std::path::Path) -> Result<SigningKey, Error> {
    let text = String::from_utf8(read_secret(path)?).map_err(|_| Error::BadKey {
        path: path.to_path_buf(),
    })?;
    let seed: [u8; 32] = b64url_decode(text.trim())
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| Error::BadKey {
            path: path.to_path_buf(),
        })?;
    Ok(SigningKey::from_bytes(&seed))
}

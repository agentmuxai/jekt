//! Key and instance identifiers, as v1 defines them.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use sha2::{Digest, Sha256};

/// A key's identifier: the SHA-256 of its 32-byte public key, unpadded base64url (43 characters).
pub fn key_id(public_key: &[u8; 32]) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(public_key))
}

/// An instance's identifier: the first 16 bytes of the SHA-256 of its public key, in lower-case base32 without padding
/// (26 characters).
pub fn instance_id(public_key: &[u8; 32]) -> String {
    let digest = Sha256::digest(public_key);
    base32_lower_nopad(&digest[..16])
}

/// Unpadded base64url of `bytes`.
pub fn b64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// The bytes of an unpadded base64url string, if it is one written the one canonical way.
pub fn b64url_decode(text: &str) -> Option<Vec<u8>> {
    let bytes = URL_SAFE_NO_PAD.decode(text).ok()?;
    (URL_SAFE_NO_PAD.encode(&bytes) == text).then_some(bytes)
}

/// The unpadded base64url SHA-256 of `bytes`.
pub fn sha256_b64url(bytes: &[u8]) -> String {
    b64url(&Sha256::digest(bytes))
}

fn base32_lower_nopad(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut out = String::new();
    let mut buffer: u32 = 0;
    let mut bits = 0;
    for &byte in bytes {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buffer >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buffer << (5 - bits)) & 31) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifiers_have_the_documented_lengths() {
        let key = [7u8; 32];
        assert_eq!(key_id(&key).len(), 43);
        let id = instance_id(&key);
        assert_eq!(id.len(), 26);
        assert!(id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b)));
    }

    #[test]
    fn the_instance_id_matches_the_v1_vector() {
        // The seed 0x01..=0x20 has the public key whose v1 instance id is "mw3am46w5weex4a4fqrc3avnua".
        let seed: [u8; 32] = std::array::from_fn(|i| (i + 1) as u8);
        let public = ed25519_dalek::SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes();
        assert_eq!(instance_id(&public), "mw3am46w5weex4a4fqrc3avnua");
    }

    #[test]
    fn base64url_decodes_only_the_canonical_spelling() {
        assert_eq!(b64url_decode("AQID"), Some(vec![1, 2, 3]));
        assert_eq!(b64url_decode("AQID="), None, "padding is not written");
        assert_eq!(b64url_decode("AQJ"), None, "non-canonical trailing bits");
    }
}

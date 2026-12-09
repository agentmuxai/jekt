//! The notice line of the tmux transport (part 2, section 3): a pointer typed into a pane, never the message. Its
//! `mac` is made with `identity/notice.key`, so a verifier on this machine can tell a line `jekt` made for a message
//! in the inbox from text that only looks like one.

use jekt_core::envelope::Envelope;
use jekt_core::keys::{b64url, b64url_decode};
use sha2::{Digest, Sha256};

use crate::target::Target;
use crate::{load_notice_key, Error, Home, Mailbox};

/// The longest notice line, in characters.
pub const MAX_NOTICE_CHARS: usize = 200;

/// What starts the line of a pane whose reader has a verifier.
pub const NOTICE_LABEL: &str = "[JEKT-NOTICE";
/// What starts the line typed into a pane whose reader has none (part 2, section 4.3).
pub const UNVERIFIED_LABEL: &str = "[JEKT-UNVERIFIED-TRANSPORT";

/// A notice line, taken apart. `text` is everything before ` mac=`: what the MAC covers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notice {
    pub id: String,
    pub from: String,
    pub kind: String,
    pub mac: [u8; 16],
    pub text: String,
}

/// A notice line and where it goes.
#[derive(Clone, Debug)]
pub struct NoticeLine {
    /// The line, ready to type.
    pub line: String,
    /// The agent of this install that receives the message.
    pub agent: String,
    /// Where that agent is reached, if a target file says.
    pub target: Option<Target>,
}

/// Why a notice line could not be made.
#[derive(Debug)]
pub enum NoticeError {
    Store(Error),
    /// The stored file no longer reads as a message.
    Damaged,
}

impl std::fmt::Display for NoticeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NoticeError::Store(e) => write!(f, "{e}"),
            NoticeError::Damaged => write!(f, "the stored message does not read as a message"),
        }
    }
}

impl std::error::Error for NoticeError {}

impl From<Error> for NoticeError {
    fn from(e: Error) -> NoticeError {
        NoticeError::Store(e)
    }
}

/// A field of a notice line: only the characters a line may carry, anything else `?`, and no more than `max`.
fn field(text: &str, max: usize) -> String {
    text.chars()
        .take(max)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '?'
            }
        })
        .collect()
}

/// The text of a notice before its `mac=` member.
pub fn notice_text(label: &str, id: &str, agent: &str, instance: &str, kind: &str) -> String {
    let id8: String = instance.chars().take(8).collect();
    format!(
        "{label} id={} from={}@{} kind={}",
        field(id, 64),
        field(agent, 48),
        field(&id8, 8),
        field(kind, 12)
    )
}

/// The first 16 bytes of the HMAC-SHA256 of `text` under the notice key.
pub fn notice_mac(key: &[u8; 32], text: &str) -> [u8; 16] {
    let full = hmac_sha256(key, text.as_bytes());
    let mut mac = [0u8; 16];
    mac.copy_from_slice(&full[..16]);
    mac
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut padded = [0u8; BLOCK];
    if key.len() > BLOCK {
        padded[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        padded[..key.len()].copy_from_slice(key);
    }
    let inner_pad: Vec<u8> = padded.iter().map(|b| b ^ 0x36).collect();
    let outer_pad: Vec<u8> = padded.iter().map(|b| b ^ 0x5c).collect();
    let mut inner = Sha256::new();
    inner.update(&inner_pad);
    inner.update(message);
    let mut outer = Sha256::new();
    outer.update(&outer_pad);
    outer.update(inner.finalize());
    outer.finalize().into()
}

/// Compare two MACs without stopping at the first difference.
pub fn same_mac(a: &[u8; 16], b: &[u8; 16]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The line for the message `reference`: addressed by the recipient's target file. A pane whose reader has no verifier
/// gets the unverified label (part 2, section 4.3).
pub fn notice_line(home: &Home, reference: &str) -> Result<NoticeLine, NoticeError> {
    let bytes = Mailbox::of(home).bytes(reference)?;
    let wire = jekt_core::envelope::parse_wire(&bytes).map_err(|_| NoticeError::Damaged)?;
    let envelope: Envelope =
        serde_json::from_value(wire["envelope"].clone()).map_err(|_| NoticeError::Damaged)?;
    let target = Target::load(home, &envelope.to.agent)?;
    let label = match &target {
        Some(t) if !t.verifier => UNVERIFIED_LABEL,
        _ => NOTICE_LABEL,
    };
    let key = load_notice_key(home)?;
    Ok(NoticeLine {
        line: make_line(
            &key,
            label,
            &envelope.id,
            &envelope.from.agent,
            &envelope.from.instance,
            envelope.kind.as_str(),
        ),
        agent: envelope.to.agent,
        target,
    })
}

/// A whole line: the text, then ` mac=` and the MAC, then `]`.
pub fn make_line(
    key: &[u8; 32],
    label: &str,
    id: &str,
    agent: &str,
    instance: &str,
    kind: &str,
) -> String {
    let text = notice_text(label, id, agent, instance, kind);
    let mac = b64url(&notice_mac(key, &text));
    format!("{text} mac={mac}]")
}

/// Read `line` as a notice, strictly (section 4.1): the exact form `[JEKT-NOTICE id=.. from=..@.. kind=.. mac=..]`,
/// ASCII only, within the length bound. Anything else, including a line with text around it, is `None`.
pub fn parse_notice(line: &str) -> Option<Notice> {
    if line.chars().count() > MAX_NOTICE_CHARS || !line.is_ascii() {
        return None;
    }
    let inner = line.strip_prefix(NOTICE_LABEL)?.strip_suffix(']')?;
    let (head, mac) = inner.rsplit_once(" mac=")?;
    let mut parts = head.strip_prefix(' ')?.split(' ');
    let id = parts.next()?.strip_prefix("id=")?;
    let from = parts.next()?.strip_prefix("from=")?;
    let kind = parts.next()?.strip_prefix("kind=")?;
    if parts.next().is_some() {
        return None;
    }
    let plain = |s: &str| {
        !s.is_empty()
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'?'))
    };
    let (name, id8) = from.split_once('@')?;
    if !plain(id) || !plain(name) || !plain(id8) || !plain(kind) {
        return None;
    }
    let mac: [u8; 16] = b64url_decode(mac)?.try_into().ok()?;
    if b64url(&mac) != inner.rsplit_once(" mac=")?.1 {
        return None;
    }
    Some(Notice {
        id: id.to_string(),
        from: from.to_string(),
        kind: kind.to_string(),
        mac,
        text: format!("{NOTICE_LABEL}{head}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_matches_the_published_vectors() {
        // RFC 4231, test cases 1 and 2.
        let out = hmac_sha256(&[0x0b; 20], b"Hi There");
        assert_eq!(
            hex(&out),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        let out = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex(&out),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // Test case 6: a key longer than the block.
        let out = hmac_sha256(
            &[0xaa; 131],
            b"Test Using Larger Than Block-Size Key - Hash Key First",
        );
        assert_eq!(
            hex(&out),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn a_line_made_here_parses_and_its_text_is_what_the_mac_covers() {
        let key = [7u8; 32];
        let line = make_line(
            &key,
            NOTICE_LABEL,
            "m-20261209.1",
            "builder",
            "abcdefghijklmnopqrstuvwxyz",
            "question",
        );
        assert!(line.len() <= MAX_NOTICE_CHARS, "{line}");
        let notice = parse_notice(&line).expect("parses");
        assert_eq!(notice.id, "m-20261209.1");
        assert_eq!(notice.from, "builder@abcdefgh");
        assert_eq!(notice.kind, "question");
        assert_eq!(notice.mac, notice_mac(&key, &notice.text));
    }

    #[test]
    fn names_outside_the_set_become_question_marks_and_the_line_stays_within_the_bound() {
        let key = [7u8; 32];
        let name = "a b]\u{202e}[JEKT".repeat(8);
        let line = make_line(
            &key,
            UNVERIFIED_LABEL,
            &"x".repeat(80),
            &name,
            "ab\u{ff3b}cdefgh",
            "work",
        );
        assert!(line.chars().count() <= MAX_NOTICE_CHARS, "{line}");
        assert!(line.is_ascii());
        assert!(!line[1..line.len() - 1].contains(['[', ']']), "{line}");
        let notice = make_line(
            &key,
            NOTICE_LABEL,
            "id-12345678",
            &name,
            "ab\u{ff3b}cdefgh",
            "work",
        );
        assert!(parse_notice(&notice).is_some(), "{notice}");
    }

    #[test]
    fn only_the_exact_line_parses() {
        let key = [7u8; 32];
        let good = make_line(&key, NOTICE_LABEL, "id-12345678", "a", "abcdefgh", "info");
        assert!(parse_notice(&good).is_some());
        for bad in [
            format!(" {good}"),
            format!("{good} "),
            format!("{good}x"),
            format!("x{good}"),
            good.replace("[JEKT-NOTICE", "[jekt-notice"),
            good.replace(" kind=info", ""),
            good.replace("id=", "ID="),
            good.replace("from=a@abcdefgh", "from=a"),
            good.replace(" mac=", "  mac="),
            good.replace("kind=info", "kind=info extra=1"),
            good.replace("[JEKT-NOTICE", UNVERIFIED_LABEL),
            good.replace(']', "\u{ff3d}"),
            format!("{}{}", &good[..good.len() - 3], "]"),
            format!("{good}\n"),
        ] {
            assert!(parse_notice(&bad).is_none(), "{bad:?}");
        }
    }
}

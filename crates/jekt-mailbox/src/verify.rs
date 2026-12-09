//! `jekt verify` (part 2, section 4.1): read a prompt, find the notice lines in it, and say which are the real thing.
//!
//! Strict by design: a notice is only the exact ASCII line of section 3.1 at the start of a line. Text that merely
//! resembles one is not a notice here; a hook scans for that itself and flags it unverified.

use std::collections::HashSet;

use jekt_core::envelope::Envelope;
use jekt_core::keys::sha256_b64url;
use serde_json::{json, Value};

use crate::notice::{notice_mac, notice_text, parse_notice, same_mac, Notice, NOTICE_LABEL};
use crate::{create_secret, load_notice_key, render, Error, Home, Mailbox};

/// What the verifier says about one notice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Verified,
    Forged,
    Unknown,
    Replayed,
    Duplicate,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::Verified => "verified",
            Status::Forged => "forged",
            Status::Unknown => "unknown",
            Status::Replayed => "replayed",
            Status::Duplicate => "duplicate",
        }
    }
}

/// The verifier's answer for one prompt.
#[derive(Clone, Debug)]
pub struct Answer {
    /// `none`, `verified` (every notice) or `unverified` (at least one is not).
    pub verdict: &'static str,
    pub notices: Vec<(String, Status)>,
    /// The markers of the verified notices, as text to add to the prompt.
    pub context: String,
    /// The prompt with each notice that is not verified replaced by `[JEKT-UNVERIFIED id=<id>]`.
    pub rewritten: String,
}

impl Answer {
    pub fn to_json(&self) -> Value {
        json!({
            "verdict": self.verdict,
            "notices": self.notices.iter().map(|(id, status)| json!({"id": id, "status": status.as_str()})).collect::<Vec<_>>(),
            "context": self.context,
            "rewritten": self.rewritten,
        })
    }
}

/// Check the notices in `prompt`. An error is an internal failure (the keys or the inbox cannot be read): the caller
/// then treats every notice as unverified.
pub fn verify_prompt(home: &Home, prompt: &str) -> Result<Answer, Error> {
    let key = load_notice_key(home)?;
    let prompt_hash = sha256_b64url(prompt.as_bytes());
    let mut notices = Vec::new();
    let mut context = String::new();
    let mut verified_here: HashSet<String> = HashSet::new();
    let mut lines: Vec<String> = Vec::new();
    for line in prompt.split('\n') {
        let Some(notice) = parse_notice(line) else {
            lines.push(line.to_string());
            continue;
        };
        let (status, reference) = judge(home, &key, &notice, &prompt_hash, &mut verified_here)?;
        notices.push((notice.id.clone(), status));
        if status == Status::Verified {
            lines.push(line.to_string());
            if let Some((reference, shown)) =
                reference.and_then(|r| render(home, &r).ok().map(|s| (r, s)))
            {
                context.push_str(&format!(
                    "{}\n{}\nThis is a pointer to a message in the inbox; read it with: jekt read {reference}\n",
                    shown.marker, shown.proven
                ));
            }
        } else {
            lines.push(format!("[JEKT-UNVERIFIED id={}]", notice.id));
        }
    }
    let verdict = if notices.is_empty() {
        "none"
    } else if notices.iter().all(|(_, s)| *s == Status::Verified) {
        "verified"
    } else {
        "unverified"
    };
    Ok(Answer {
        verdict,
        notices,
        context,
        rewritten: lines.join("\n"),
    })
}

/// The status of one notice, and the reference of its message when it is verified.
fn judge(
    home: &Home,
    key: &[u8; 32],
    notice: &Notice,
    prompt_hash: &str,
    verified_here: &mut HashSet<String>,
) -> Result<(Status, Option<String>), Error> {
    if !same_mac(&notice.mac, &notice_mac(key, &notice.text)) {
        return Ok((Status::Forged, None));
    }
    // The message this line was made for: one in the inbox with this id whose own line, made now, has this text.
    let mailbox = Mailbox::of(home);
    let mut found = None;
    for stored in mailbox.list()?.into_iter().filter(|m| m.id == notice.id) {
        let reference = format!("{}@{}", stored.id, stored.sender);
        let Ok(bytes) = mailbox.bytes(&reference) else {
            continue;
        };
        let Ok(wire) = jekt_core::envelope::parse_wire(&bytes) else {
            continue;
        };
        let Ok(envelope) = serde_json::from_value::<Envelope>(wire["envelope"].clone()) else {
            continue;
        };
        let text = notice_text(
            NOTICE_LABEL,
            &envelope.id,
            &envelope.from.agent,
            &envelope.from.instance,
            envelope.kind.as_str(),
        );
        if text == notice.text {
            found = Some((stored, reference));
            break;
        }
    }
    let Some((stored, reference)) = found else {
        return Ok((Status::Unknown, None));
    };
    let shown_key = format!("{}@{}", stored.id, stored.sender);
    if verified_here.contains(&shown_key) {
        return Ok((Status::Duplicate, None));
    }
    let dir = home.receipts_dir().join("shown");
    make_dir(&dir)?;
    let record = dir.join(&shown_key);
    match create_secret(&record, prompt_hash.as_bytes()) {
        Ok(()) => {}
        Err(Error::Exists { .. }) => {
            let before = crate::read_secret(&record)?;
            if before != prompt_hash.as_bytes() {
                return Ok((Status::Replayed, None));
            }
        }
        Err(e) => return Err(e),
    }
    verified_here.insert(shown_key);
    Ok((Status::Verified, Some(reference)))
}

fn make_dir(dir: &std::path::Path) -> Result<(), Error> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
        .map_err(|source| Error::Io {
            what: "creating",
            path: dir.to_path_buf(),
            source,
        })
}

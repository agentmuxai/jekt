use std::io::{BufRead, Read, Write};
use std::time::{SystemTime, UNIX_EPOCH};

use jekt_mailbox::{
    list_peers, load_instance, pin_peer, require_sealed, same_fingerprint, set_require_sealed,
    unpin_peer, valid_agent_name, Card, Home, Peer,
};

/// `jekt card [--name NAME]`: the card on the first lines of standard output as JSON, then its fingerprint.
pub fn card(home: &Home, name: Option<&str>, out: &mut dyn Write) -> Result<(), String> {
    let instance = load_instance(home).map_err(|e| format!("{e} (run `jekt keygen` first)"))?;
    let name = match name {
        Some(name) => name.to_string(),
        None => host_name().ok_or("no host name to put on the card; give one with --name")?,
    };
    let card = Card::new(&name, &instance.signing.verifying_key()).map_err(|e| e.to_string())?;
    writeln!(out, "{}", card.to_json()).map_err(|e| e.to_string())?;
    writeln!(out, "fingerprint {}", card.fingerprint()).map_err(|e| e.to_string())
}

/// `jekt peer add CARD [--fingerprint FP]`.
///
/// The card in `text`. `jekt card > FILE` writes the card and then a `fingerprint ...` line, so a file may be the card
/// line alone or the card line followed by exactly that one line. The fingerprint line is never read: the person types
/// the fingerprint the other computer shows, and a line travelling in the same file proves nothing.
fn card_line(text: &[u8]) -> Option<&[u8]> {
    let end = text.iter().position(|b| *b == b'\n').unwrap_or(text.len());
    let (card, rest) = text.split_at(end);
    let rest = rest.strip_prefix(b"\n").unwrap_or(rest);
    let rest = rest.strip_suffix(b"\n").unwrap_or(rest);
    let after_card_ok = rest.is_empty()
        || (rest.starts_with(b"fingerprint ")
            && !rest.contains(&b'\n')
            && rest[b"fingerprint ".len()..]
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-'));
    after_card_ok.then_some(card)
}

/// Shows the card and its fingerprint, and pins the peer only when the person has typed the fingerprint the OTHER
/// computer shows for its card: typing it (not answering yes) is the proof that someone compared. With `--fingerprint`
/// the typed value is the one given.
pub fn add(
    home: &Home,
    source: &str,
    fingerprint: Option<&str>,
    input: &mut dyn BufRead,
    out: &mut dyn Write,
) -> Result<(), String> {
    let mut text = Vec::new();
    if source == "-" {
        input
            .take(64 * 1024)
            .read_to_end(&mut text)
            .map_err(|e| e.to_string())?;
    } else {
        let file = std::fs::File::open(source).map_err(|e| format!("cannot read {source}: {e}"))?;
        file.take(64 * 1024)
            .read_to_end(&mut text)
            .map_err(|e| format!("cannot read {source}: {e}"))?;
    }
    let card = card_line(&text)
        .and_then(Card::parse)
        .ok_or("that is not an identity card (or its id is not its key's)")?;
    let shown = card.fingerprint();
    writeln!(out, "name {}", card.name).map_err(|e| e.to_string())?;
    writeln!(out, "instance {}", card.instance).map_err(|e| e.to_string())?;
    writeln!(out, "fingerprint {shown}").map_err(|e| e.to_string())?;
    let typed = match fingerprint {
        Some(typed) => typed.to_string(),
        None => {
            if source == "-" {
                return Err(
                    "the card came from standard input, so give the fingerprint with --fingerprint"
                        .into(),
                );
            }
            eprintln!("Type the fingerprint the other computer shows for its card:");
            let mut line = String::new();
            input.read_line(&mut line).map_err(|e| e.to_string())?;
            line
        }
    };
    if !same_fingerprint(&typed, &shown) {
        return Err("that is not this card's fingerprint; the peer is not pinned".into());
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    home.ensure().map_err(|e| e.to_string())?;
    pin_peer(home, &card, "card, fingerprint confirmed", now).map_err(|e| match e {
        jekt_mailbox::Error::Exists { .. } => pinned_already(home, &card),
        other => other.to_string(),
    })?;
    writeln!(out, "pinned {} ({})", card.name, card.instance).map_err(|e| e.to_string())
}

/// What to say about a card whose install is pinned: when the card has changed, both fingerprints and the way to
/// pin the new one.
fn pinned_already(home: &Home, card: &Card) -> String {
    let pinned = list_peers(home)
        .ok()
        .and_then(|peers| peers.into_iter().find(|p| p.card.instance == card.instance));
    match pinned {
        Some(pinned) if pinned.card != *card => format!(
            "{} is pinned already with another card (pinned fingerprint {}, this card {}); it is not replaced. \
             To pin this card, run `jekt peer remove {}` first",
            card.instance,
            pinned.card.fingerprint(),
            card.fingerprint(),
            card.instance
        ),
        _ => format!("{} is pinned already; it is not pinned again", card.instance),
    }
}

/// The one pinned peer `wanted` names: its install id, or its name when only one pinned peer has it.
pub fn find(home: &Home, wanted: &str) -> Result<Peer, String> {
    let mut found: Vec<Peer> = list_peers(home)
        .map_err(|e| e.to_string())?
        .into_iter()
        .filter(|p| p.card.instance == wanted || p.card.name == wanted)
        .collect();
    if found.len() > 1 {
        let ids: Vec<&str> = found.iter().map(|p| p.card.instance.as_str()).collect();
        return Err(format!(
            "more than one pinned peer is named {wanted}; give the install id instead: {}",
            ids.join(", ")
        ));
    }
    found
        .pop()
        .ok_or_else(|| format!("no pinned peer named {wanted}; see `jekt peer list`"))
}

/// `jekt peer remove PEER`: forget a pinned peer, saying which one and its fingerprint.
pub fn remove(home: &Home, wanted: &str, out: &mut dyn Write) -> Result<(), String> {
    let peer = find(home, wanted)?;
    unpin_peer(home, &peer.card.instance).map_err(|e| e.to_string())?;
    writeln!(
        out,
        "removed {} ({}) fingerprint {}",
        peer.card.name,
        peer.card.instance,
        peer.card.fingerprint()
    )
    .map_err(|e| e.to_string())
}

/// `jekt config require-sealed [on|off]`: set it, or say what it is.
pub fn config_require_sealed(
    home: &Home,
    value: Option<bool>,
    out: &mut dyn Write,
) -> Result<(), String> {
    if let Some(on) = value {
        set_require_sealed(home, on).map_err(|e| e.to_string())?;
    }
    let now = require_sealed(home).map_err(|e| e.to_string())?;
    writeln!(out, "require-sealed {}", if now { "on" } else { "off" }).map_err(|e| e.to_string())
}

/// `jekt peer list`: one line per pinned peer.
pub fn list(home: &Home, out: &mut dyn Write) -> Result<(), String> {
    for peer in list_peers(home).map_err(|e| e.to_string())? {
        writeln!(
            out,
            "{} {} {}",
            peer.card.name,
            peer.card.instance,
            peer.card.fingerprint()
        )
        .map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// This computer's host name in the characters a card name may have, if it has one.
fn host_name() -> Option<String> {
    let raw = std::fs::read_to_string("/proc/sys/kernel/hostname")
        .or_else(|_| std::fs::read_to_string("/etc/hostname"))
        .ok()?;
    let name: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .take(64)
        .collect();
    let name = name.trim_start_matches('.').to_string();
    valid_agent_name(&name).then_some(name)
}

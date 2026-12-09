use std::collections::HashMap;
use std::io::Write;

use jekt_mailbox::{render, Home, Mailbox};

/// `jekt read MESSAGE`: the marker, a line saying what was proven, any warning, and the text. The marker and the proof
/// are this install's own; only the text after the blank line is the sender's, made safe to show. The message is then
/// moved out of the unread.
pub fn read(home: &Home, reference: &str, out: &mut dyn Write) -> Result<(), String> {
    let shown = render(home, reference).map_err(|e| e.to_string())?;
    writeln!(out, "{}", shown.marker).map_err(|e| e.to_string())?;
    writeln!(out, "{}", shown.proven).map_err(|e| e.to_string())?;
    if !shown.warning.is_empty() {
        writeln!(out, "{}", shown.warning).map_err(|e| e.to_string())?;
    }
    writeln!(out).map_err(|e| e.to_string())?;
    writeln!(out, "{}", shown.body).map_err(|e| e.to_string())?;
    Mailbox::of(home)
        .mark_read(reference)
        .map_err(|e| e.to_string())
}

/// `jekt inbox [--all]`: one line per message, `<reference> <created> <kind> <trust>`, oldest first. The reference is
/// the id, or `<id>@<sender>` where two messages share an id.
pub fn list(home: &Home, all: bool, out: &mut dyn Write) -> Result<(), String> {
    let stored = Mailbox::of(home).list().map_err(|e| e.to_string())?;
    let mut count: HashMap<&str, usize> = HashMap::new();
    for message in &stored {
        *count.entry(message.id.as_str()).or_default() += 1;
    }
    for message in stored.iter().filter(|m| all || !m.read) {
        let reference = if count[message.id.as_str()] > 1 {
            format!("{}@{}", message.id, message.sender)
        } else {
            message.id.clone()
        };
        let (kind, trust) = match render(home, &reference) {
            Ok(shown) => (field(&shown.marker, "KIND"), field(&shown.marker, "TRUST")),
            Err(_) => ("?".to_string(), "damaged".to_string()),
        };
        let state = if message.read { "read" } else { "unread" };
        writeln!(
            out,
            "{reference} {} {kind} {trust} {state}",
            message.created
        )
        .map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// The value of `NAME=` in a marker.
fn field(marker: &str, name: &str) -> String {
    marker
        .trim_matches(|c| c == '[' || c == ']')
        .split(' ')
        .find_map(|f| f.strip_prefix(&format!("{name}=")))
        .unwrap_or("?")
        .to_string()
}

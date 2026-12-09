//! The input filter of the generic wrapper, for a harness that has no hook.
//!
//! A wrapper runs the harness in a pseudo-terminal of its own and reads what comes to the pane (typing, a paste, a
//! line another process writes) before the harness does. [`Filter`] is the part that decides what goes on: it has no
//! terminal in it, so it is the same on every system and can be tested with plain bytes.
//!
//! What it does, for the line being typed and for a bracketed paste:
//! - Text that cannot start a notice goes on at once, so typing, editing and echo are not delayed.
//! - From a bracket (or a look-alike of one, or an invisible character) the line is held while it could still turn
//!   out to be a notice or a marker ([`could_become`]); `[text` is released at the `t`.
//! - When a held line ends, or a paste ends, [`rewrite`] asks the verifier once. A verified notice goes on as it was
//!   written; every other finding goes on in its labelled, sanitised form; a line that is only unverified notices is
//!   not passed on at all, and the person is told.
//!
//! The result does not depend on how the bytes were split into reads.
//!
//! A line edited with cursor or editing keys after a bracket was typed cannot be followed, so its end is not passed
//! on and the person is told to clear the line (the harness's buffer is not known to the filter).
//!
//! Limits: an escape sequence inside a held line is dropped, a paste over [`MAX_PASTE`] is not passed on, and a
//! joined word with no bracket (`jekt-notice id=...`) is not held. A harness with its own `UserPromptSubmit`-style
//! hook should use that hook, which sees the whole prompt; this is for the rest.

use crate::policy::{rewrite, Rewrite};
use crate::scan::{could_become, opens, scan};
use crate::verifier::{Answer, Failure};

/// The most of one paste that is read; more is not passed on.
pub const MAX_PASTE: usize = 8 * 1024 * 1024;
/// The most of a typed line that is held for checking; a line that goes past it is not submitted.
pub const MAX_HELD: usize = 64 * 1024;
/// The most of a line that is remembered; past it the line is no longer known.
const MAX_LINE: usize = 1024 * 1024;
/// How much of a held line is looked at again for each character typed. Whether a line can still turn out to be a
/// notice is settled in the first few characters (a bracket, two spaces, `jekt` and a word), so past this nothing
/// changes and the check is not repeated.
const SETTLED: usize = 256;
/// Said to the person when a line was too long to check.
const TOO_LONG: &str =
    "Jekt: this line is too long to check for a Jekt notice or marker, so it was not submitted.";

/// Said to the person when a line that held a bracket was edited with keys the filter cannot follow.
const EDITED: &str = "Jekt: this line was edited with cursor or editing keys and holds a bracket, so it cannot be checked. It was not submitted. Delete the line and send one without a bracket; after that a line with a bracket goes through again.";
/// Said to the person when a Jekt-looking form was already passed on, by editing, before it could be held.
const FORWARDED: &str = "Jekt: this line holds text that looks like a Jekt notice or marker and was typed before it could be checked. It was not submitted: delete that text and try again.";

const PASTE_BEGIN: &[u8] = b"\x1b[200~";
const PASTE_END: &[u8] = b"\x1b[201~";

/// What the filter produces.
#[derive(Debug, PartialEq, Eq)]
pub enum Out {
    /// Bytes for the harness.
    Forward(Vec<u8>),
    /// A line for the person, not for the harness.
    Tell(String),
}

/// Runs the verifier.
pub type Verify<'a> = &'a dyn Fn(&str) -> Result<Answer, Failure>;

/// What is at the front of some bytes.
enum Front {
    Char(char, usize),
    Invalid,
    Incomplete,
}

/// The first character of `buf`, or why there is none yet.
fn front(buf: &[u8]) -> Front {
    let take = &buf[..buf.len().min(4)];
    let valid = match std::str::from_utf8(take) {
        Ok(s) => s,
        Err(e) if e.valid_up_to() > 0 => {
            std::str::from_utf8(&take[..e.valid_up_to()]).unwrap_or_default()
        }
        Err(e) if e.error_len().is_none() => return Front::Incomplete,
        Err(_) => return Front::Invalid,
    };
    match valid.chars().next() {
        Some(c) => Front::Char(c, c.len_utf8()),
        None => Front::Invalid,
    }
}

/// How long the escape sequence at the front of `rest` is, or `None` when more bytes are needed. A control byte
/// (a carriage return, a line feed, another escape) inside a sequence ends it before that byte, as a terminal's own
/// parser runs it: the byte is then read as it would be anywhere else.
fn escape_len(rest: &[u8]) -> Option<usize> {
    match *rest.get(1)? {
        b'[' => {
            for (i, &c) in rest.iter().enumerate().skip(2) {
                if c < 0x20 {
                    return Some(i);
                }
                if (0x40..=0x7e).contains(&c) || i > 64 {
                    return Some(i + 1);
                }
            }
            None
        }
        b'O' => match rest.get(2) {
            None => None,
            Some(&c) if c < 0x20 => Some(2),
            Some(_) => Some(3),
        },
        _ => Some(2),
    }
}

/// Collects the filter's output, joining neighbouring bytes.
#[derive(Default)]
struct Sink(Vec<Out>);

impl Sink {
    fn forward(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        if let Some(Out::Forward(last)) = self.0.last_mut() {
            last.extend_from_slice(bytes);
        } else {
            self.0.push(Out::Forward(bytes.to_vec()));
        }
    }

    fn tell(&mut self, text: String) {
        self.0.push(Out::Tell(text));
    }
}

/// The state of the input filter.
#[derive(Default)]
pub struct Filter {
    /// Bytes read but not yet understood (a cut-off character or escape sequence).
    pending: Vec<u8>,
    /// The text of the current line so far, all of it, including what has already gone on.
    line: String,
    /// Where the held part of `line` starts, when a part is held.
    held_from: Option<usize>,
    /// A key moved the cursor or edited the line in a way the filter does not follow, so `line` may not be what the
    /// harness holds.
    unknown: bool,
    /// An opener (a bracket, a look-alike of one, an invisible character) was typed on this line.
    suspicious: bool,
    /// The held line went past [`MAX_HELD`]: it is dropped, and so is the rest of the line.
    overflow: bool,
    /// Byte ranges of `line` that came from a paste that was checked (and rewritten where it had to be). What
    /// `scan` flags inside one is a label this filter wrote, or a verified notice: not a form that slipped past.
    checked: Vec<(usize, usize)>,
    /// The paste being read.
    paste: Option<Vec<u8>>,
    /// Bytes of the paste already looked through for its end.
    paste_seen: usize,
    /// The paste is over the limit; bytes are dropped until it ends.
    paste_over: bool,
}

impl Filter {
    pub fn new() -> Self {
        Self::default()
    }

    /// The harness's next input, `bytes`. `verify` runs the verifier.
    pub fn feed(&mut self, bytes: &[u8], verify: Verify<'_>) -> Vec<Out> {
        let mut sink = Sink::default();
        let mut buf = std::mem::take(&mut self.pending);
        buf.extend_from_slice(bytes);
        let mut at = 0;
        while at < buf.len() {
            if self.paste.is_some() {
                match self.read_paste(&buf[at..], &mut sink, verify) {
                    Some(used) => at += used,
                    None => {
                        at = buf.len();
                    }
                }
                continue;
            }
            let rest = &buf[at..];
            let b = rest[0];
            if b == 0x1b {
                if PASTE_BEGIN.starts_with(rest) && rest.len() < PASTE_BEGIN.len() {
                    break;
                }
                if rest.starts_with(PASTE_BEGIN) {
                    at += PASTE_BEGIN.len();
                    self.paste = Some(Vec::new());
                    self.paste_seen = 0;
                    self.paste_over = false;
                    continue;
                }
                let Some(len) = escape_len(rest) else { break };
                if is_enter(&rest[..len]) {
                    // Enter, written as an escape sequence (the keypad, or a terminal that reports keys in full):
                    // the line ends here like it does with a carriage return.
                    self.end_line(&rest[..len], &mut sink, verify);
                } else if self.held_from.is_none() && !self.overflow {
                    sink.forward(&rest[..len]);
                    self.unknown |= moves_cursor(&rest[..len]);
                }
                at += len;
            } else if b < 0x20 || b == 0x7f {
                self.control(b, &mut sink, verify);
                at += 1;
            } else {
                match front(rest) {
                    Front::Incomplete => break,
                    Front::Char(c, n) => {
                        self.text(c, &rest[..n], &mut sink);
                        at += n;
                    }
                    Front::Invalid => {
                        self.text('\u{FFFD}', &rest[..1], &mut sink);
                        at += 1;
                    }
                }
            }
        }
        self.pending = buf[at..].to_vec();
        sink.0
    }

    /// Nothing has been read for a moment: an escape sequence that is still incomplete was the Escape key, so it goes
    /// on.
    pub fn idle(&mut self) -> Vec<Out> {
        let mut sink = Sink::default();
        if self.paste.is_none() && self.held_from.is_none() {
            let pending = std::mem::take(&mut self.pending);
            sink.forward(&pending);
        }
        sink.0
    }

    /// Passes on the held part as it was typed and stops holding.
    fn release(&mut self, sink: &mut Sink) {
        if let Some(from) = self.held_from.take() {
            sink.forward(&self.line.as_bytes()[from..]);
        }
    }

    /// A character of text. `raw` is the bytes it came as.
    fn text(&mut self, c: char, raw: &[u8], sink: &mut Sink) {
        if self.overflow {
            return;
        }
        if let Some(from) = self.held_from {
            let held = self.line.len() - from;
            if held > MAX_HELD {
                self.line.truncate(from);
                self.clamp_checked();
                self.held_from = None;
                self.overflow = true;
                return;
            }
            if held > SETTLED {
                self.line.push(c);
                return;
            }
            let mut candidate = self.line[from..].to_string();
            candidate.push(c);
            if could_become(&candidate) {
                self.line.push(c);
                return;
            }
            self.release(sink);
        }
        if opens(c) {
            self.suspicious = true;
            self.held_from = Some(self.line.len());
            self.line.push(c);
        } else {
            self.line.push(c);
            sink.forward(raw);
            if self.line.len() > MAX_LINE {
                // Too long to remember: what the harness holds is no longer known.
                self.line.clear();
                self.checked.clear();
                self.unknown = true;
            }
        }
    }

    /// A control byte: a line end, a backspace, or something that abandons the line.
    fn control(&mut self, b: u8, sink: &mut Sink, verify: Verify<'_>) {
        if self.overflow && !matches!(b, b'\r' | b'\n' | 0x03 | 0x15 | 0x1a) {
            return;
        }
        match b {
            b'\r' | b'\n' => self.end_line(&[b], sink, verify),
            0x08 | 0x7f => {
                self.line.pop();
                self.clamp_checked();
                match self.held_from {
                    Some(from) if self.line.len() <= from => self.held_from = None,
                    Some(_) => {}
                    None => sink.forward(&[b]),
                }
            }
            b'\t' => self.text('\t', &[b], sink),
            // Ctrl-C, Ctrl-U, Ctrl-Z: what was held is dropped. They may leave text in the harness's line (Ctrl-U kills
            // only back to the cursor), so a line that was edited stays unknown.
            0x03 | 0x15 | 0x1a => {
                self.abandon_line();
                sink.forward(&[b]);
            }
            // Any other control key edits the harness's line in a way that is not followed.
            _ => {
                if self.held_from.is_none() {
                    sink.forward(&[b]);
                    self.unknown = true;
                }
            }
        }
    }

    /// The line is over or abandoned: nothing is known about the next one.
    fn reset_line(&mut self) {
        self.held_from = None;
        self.line.clear();
        self.checked.clear();
        self.overflow = false;
        self.unknown = false;
        self.suspicious = false;
    }

    /// The line is dropped, but the harness may still hold text of it: what is known about edits stays.
    fn abandon_line(&mut self) {
        let unknown = self.unknown;
        self.reset_line();
        self.unknown = unknown;
    }

    /// Something was not passed on (a blocked line, a paste, a line that was too long): what had already gone on
    /// stays in the harness's line, so `line` keeps it, and so do `unknown` and `suspicious`.
    fn drop_unsent(&mut self, from: usize) {
        self.held_from = None;
        self.overflow = false;
        self.line.truncate(from);
        self.clamp_checked();
    }

    /// Keeps the checked ranges inside `line` after it got shorter.
    fn clamp_checked(&mut self) {
        let len = self.line.len();
        self.checked.retain_mut(|r| {
            r.1 = r.1.min(len);
            r.0 < r.1
        });
    }

    /// `line` with every flagged form that lies wholly inside a checked range blanked out (same length), so that
    /// the labels this filter wrote, and verified notices, are not judged again. A form that starts in a checked
    /// range and goes on past it is not blanked.
    fn masked(&self) -> String {
        if self.checked.is_empty() {
            return self.line.clone();
        }
        let mut out = String::with_capacity(self.line.len());
        let mut at = 0;
        for f in scan(&self.line) {
            if self.checked.iter().any(|r| r.0 <= f.start && f.end <= r.1) && f.start >= at {
                out.push_str(&self.line[at..f.start]);
                out.push_str(&"x".repeat(f.end - f.start));
                at = f.end;
            }
        }
        out.push_str(&self.line[at..]);
        out
    }

    /// Whether a Jekt-looking form that starts with an opener lies in the part of the line before `from`, which
    /// has already gone on and cannot be quoted any more.
    fn unretractable(&self, masked: &str, from: usize) -> bool {
        scan(masked)
            .iter()
            .any(|f| f.start < from && masked[f.start..].chars().next().is_some_and(opens))
    }

    /// A line ended with `terminator`.
    fn end_line(&mut self, terminator: &[u8], sink: &mut Sink, verify: Verify<'_>) {
        if self.overflow {
            sink.tell(TOO_LONG.to_string());
            self.drop_unsent(self.line.len());
            return;
        }
        let held = self.held_from.take();
        let from = held.unwrap_or(self.line.len());
        // A line that held a bracket and was then edited with keys that are not followed is not known: it is not
        // submitted, and what was held is dropped. The same when editing let a form past the hold.
        if self.unknown && self.suspicious {
            self.line.truncate(from);
            self.clamp_checked();
            sink.tell(EDITED.to_string());
            return;
        }
        let masked = self.masked();
        if self.unretractable(&masked, from) {
            self.line.truncate(from);
            self.clamp_checked();
            sink.tell(FORWARDED.to_string());
            return;
        }
        if held.is_some() {
            match rewrite(&masked, from, verify) {
                Rewrite::Untouched => sink.forward(&self.line.as_bytes()[from..]),
                Rewrite::Replace(text) => sink.forward(text.as_bytes()),
                Rewrite::Block(reason) => {
                    sink.tell(reason);
                    self.drop_unsent(from);
                    return;
                }
            }
        }
        self.reset_line();
        sink.forward(terminator);
    }

    /// Reads paste bytes from `rest`; returns how many bytes were used, or `None` for all of them when the paste
    /// goes on.
    fn read_paste(&mut self, rest: &[u8], sink: &mut Sink, verify: Verify<'_>) -> Option<usize> {
        let paste = self.paste.as_mut()?;
        let before = paste.len();
        if self.paste_over {
            // Only the end marker matters: look for it across the join of two reads.
            paste.extend_from_slice(rest);
            let from = self.paste_seen.saturating_sub(PASTE_END.len());
            let found = find(&paste[from..], PASTE_END).map(|i| from + i);
            return match found {
                Some(i) => {
                    let used = (i + PASTE_END.len()).saturating_sub(before);
                    self.paste = None;
                    self.paste_over = false;
                    self.paste_too_large(sink);
                    Some(used)
                }
                None => {
                    // Keep only the tail that could begin the marker.
                    let keep = paste.len().min(PASTE_END.len() - 1);
                    let tail = paste[paste.len() - keep..].to_vec();
                    *paste = tail;
                    self.paste_seen = paste.len();
                    None
                }
            };
        }
        paste.extend_from_slice(rest);
        let from = self.paste_seen.saturating_sub(PASTE_END.len());
        match find(&paste[from..], PASTE_END).map(|i| from + i) {
            Some(i) => {
                let used = (i + PASTE_END.len()).saturating_sub(before);
                let body: Vec<u8> = paste[..i].to_vec();
                self.paste = None;
                self.finish_paste(&body, sink, verify);
                Some(used)
            }
            None => {
                self.paste_seen = paste.len();
                if paste.len() > MAX_PASTE {
                    let keep = paste.len().min(PASTE_END.len() - 1);
                    let tail = paste[paste.len() - keep..].to_vec();
                    *paste = tail;
                    self.paste_seen = paste.len();
                    self.paste_over = true;
                }
                None
            }
        }
    }

    /// A paste over the limit ended: it is not passed on, and the line stays as the harness holds it.
    fn paste_too_large(&mut self, sink: &mut Sink) {
        let from = self.held_from.take().unwrap_or(self.line.len());
        self.drop_unsent(from);
        sink.tell(
            "Jekt: a paste was too large to check, so it was not sent to the agent.".to_string(),
        );
    }

    /// A paste ended; `body` is what was pasted.
    fn finish_paste(&mut self, body: &[u8], sink: &mut Sink, verify: Verify<'_>) {
        if body.len() > MAX_PASTE {
            // The end of the paste came in the same read as the byte that went over the limit.
            self.paste_too_large(sink);
            return;
        }
        if self.overflow {
            sink.tell(TOO_LONG.to_string());
            return;
        }
        let pasted = String::from_utf8_lossy(body).into_owned();
        // An opener that arrives in a paste counts as one that was typed: where the harness put the paste is not
        // known once the cursor has moved.
        if pasted.chars().any(opens) {
            self.suspicious = true;
        }
        let from = self.held_from.take().unwrap_or(self.line.len());
        let masked = self.masked();
        // A form that was typed and has already gone on cannot be quoted: the paste is not applied either, so that
        // cutting the line at the paste's last line break cannot hide it.
        if self.unretractable(&masked, from) {
            self.line.truncate(from);
            self.clamp_checked();
            sink.tell(FORWARDED.to_string());
            return;
        }
        let prompt = format!("{masked}{pasted}");
        // What goes on before the paste (text that was being typed) and inside it.
        let (before, inside): (Vec<u8>, Vec<u8>) = match rewrite(&prompt, from, verify) {
            Rewrite::Block(reason) => {
                sink.tell(reason);
                self.drop_unsent(from);
                return;
            }
            Rewrite::Replace(text) => (Vec::new(), text.into_bytes()),
            Rewrite::Untouched => (self.line.as_bytes()[from..].to_vec(), body.to_vec()),
        };
        sink.forward(&before);
        sink.forward(PASTE_BEGIN);
        sink.forward(&inside);
        sink.forward(PASTE_END);
        let delivered = format!(
            "{}{}",
            String::from_utf8_lossy(&before),
            String::from_utf8_lossy(&inside)
        );
        // The line goes on from the end of the paste, as the harness now holds it, so that a notice typed after it
        // is judged by what is before it. Everything from `from` on was checked.
        let full = format!("{}{delivered}", &self.line[..from]);
        let start = full.rfind(['\n', '\r']).map_or(0, |i| i + 1);
        let mut ranges: Vec<(usize, usize)> = self
            .checked
            .iter()
            .filter(|r| r.1 > start)
            .map(|r| (r.0.saturating_sub(start), r.1 - start))
            .collect();
        ranges.push((from.saturating_sub(start), full.len() - start));
        self.line = full[start..].to_string();
        self.checked = ranges;
    }
}

/// Whether the escape sequence `seq` may move the cursor or change the line: every key report (arrow keys, Home,
/// End, Delete, a Ctrl or Alt key in any of the terminal's encodings, such as `ESC [ 97 ; 5 u`) except the few that
/// are known to report something else (focus, a mouse event, a cursor position, device attributes).
fn moves_cursor(seq: &[u8]) -> bool {
    match seq.get(1).copied() {
        Some(b'[') => !matches!(
            seq.last().copied(),
            Some(b'I' | b'O' | b'M' | b'm' | b'R' | b'c')
        ),
        Some(_) => true,
        None => false,
    }
}

/// Whether the escape sequence `seq` is the Enter key: the keypad's (`ESC O M`), Alt-Enter (`ESC` and a carriage
/// return), or a key report for Enter (`ESC [ 13 u`, with modifiers `ESC [ 13 ; 2 u`, or `ESC [ 27 ; 2 ; 13 ~`).
fn is_enter(seq: &[u8]) -> bool {
    match seq {
        b"\x1bOM" | b"\x1b\r" | b"\x1b\n" => true,
        [0x1b, b'[', params @ .., last] if matches!(*last, b'u' | b'~') => {
            let params = std::str::from_utf8(params).unwrap_or("");
            let mut fields = params.split(';');
            let first = fields.next().unwrap_or("").split(':').next();
            if *last == b'u' {
                first == Some("13")
            } else {
                first == Some("27")
                    && fields
                        .nth(1)
                        .is_some_and(|f| f.split(':').next() == Some("13"))
            }
        }
        _ => false,
    }
}

/// Where `needle` first occurs in `hay`.
fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
#[path = "filter_tests.rs"]
mod tests;

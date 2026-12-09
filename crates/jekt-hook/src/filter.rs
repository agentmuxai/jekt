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
//! Limits: an escape sequence inside a held line is dropped, a paste over [`MAX_PASTE`] is not passed on, and a
//! joined word with no bracket (`jekt-notice id=...`) is not held. A harness with its own `UserPromptSubmit`-style
//! hook should use that hook, which sees the whole prompt; this is for the rest.

use crate::policy::{rewrite, Rewrite};
use crate::scan::{could_become, opens};
use crate::verifier::{Answer, Failure};

/// The most of one paste that is read; more is not passed on.
pub const MAX_PASTE: usize = 8 * 1024 * 1024;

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

/// How long the escape sequence at the front of `rest` is, or `None` when more bytes are needed.
fn escape_len(rest: &[u8]) -> Option<usize> {
    match *rest.get(1)? {
        b'[' => {
            for (i, &c) in rest.iter().enumerate().skip(2) {
                if (0x40..=0x7e).contains(&c) || i > 64 {
                    return Some(i + 1);
                }
            }
            None
        }
        b'O' => (rest.len() >= 3).then_some(3),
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
                if self.held_from.is_none() {
                    sink.forward(&rest[..len]);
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
        if let Some(from) = self.held_from {
            let mut candidate = self.line[from..].to_string();
            candidate.push(c);
            if could_become(&candidate) {
                self.line.push(c);
                return;
            }
            self.release(sink);
        }
        if opens(c) {
            self.held_from = Some(self.line.len());
            self.line.push(c);
        } else {
            self.line.push(c);
            sink.forward(raw);
        }
    }

    /// A control byte: a line end, a backspace, or something that abandons the line.
    fn control(&mut self, b: u8, sink: &mut Sink, verify: Verify<'_>) {
        match b {
            b'\r' | b'\n' => self.end_line(b, sink, verify),
            0x08 | 0x7f => {
                self.line.pop();
                match self.held_from {
                    Some(from) if self.line.len() <= from => self.held_from = None,
                    Some(_) => {}
                    None => sink.forward(&[b]),
                }
            }
            b'\t' => self.text('\t', &[b], sink),
            _ => {
                // Ctrl-C, Ctrl-U and the like: the line is abandoned, and what was held with it.
                self.held_from = None;
                self.line.clear();
                sink.forward(&[b]);
            }
        }
    }

    /// A line ended with `terminator`.
    fn end_line(&mut self, terminator: u8, sink: &mut Sink, verify: Verify<'_>) {
        if let Some(from) = self.held_from.take() {
            match rewrite(&self.line, from, verify) {
                Rewrite::Untouched => sink.forward(&self.line.as_bytes()[from..]),
                Rewrite::Replace(text) => sink.forward(text.as_bytes()),
                Rewrite::Block(reason) => {
                    sink.tell(reason);
                    self.line.clear();
                    return;
                }
            }
        }
        self.line.clear();
        sink.forward(&[terminator]);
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
                    self.held_from = None;
                    self.line.clear();
                    sink.tell(
                        "Jekt: a paste was too large to check, so it was not sent to the agent."
                            .to_string(),
                    );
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

    /// A paste ended; `body` is what was pasted.
    fn finish_paste(&mut self, body: &[u8], sink: &mut Sink, verify: Verify<'_>) {
        let pasted = String::from_utf8_lossy(body).into_owned();
        let from = self.held_from.take().unwrap_or(self.line.len());
        let prompt = format!("{}{pasted}", self.line);
        let result = rewrite(&prompt, from, verify);
        match result {
            Rewrite::Block(reason) => {
                sink.tell(reason);
                self.line.clear();
                return;
            }
            Rewrite::Replace(text) => {
                sink.forward(PASTE_BEGIN);
                sink.forward(text.as_bytes());
                sink.forward(PASTE_END);
            }
            Rewrite::Untouched => {
                sink.forward(&self.line.as_bytes()[from..]);
                sink.forward(PASTE_BEGIN);
                sink.forward(body);
                sink.forward(PASTE_END);
            }
        }
        // The line goes on from the end of the paste, so a notice typed after it is judged by what is before it.
        self.line = match prompt.rfind(['\n', '\r']) {
            Some(i) => prompt[i + 1..].to_string(),
            None => prompt,
        };
    }
}

/// Where `needle` first occurs in `hay`.
fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
#[path = "filter_tests.rs"]
mod tests;

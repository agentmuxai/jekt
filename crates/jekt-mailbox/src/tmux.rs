//! Typing a notice line into a tmux pane (part 2, section 3.1). The line goes in as a bracketed paste, so a pane's
//! reader gets it as pasted text; Enter follows only when the target's file says `submit`. Nothing the sender wrote
//! is ever typed: the line is made here from a fixed form.

use std::io::Write;
use std::process::{Command, Stdio};

use crate::target::Pane;

/// Why the line did not reach the pane.
#[derive(Debug)]
pub enum TypeError {
    /// `tmux` could not be started.
    Missing(String),
    /// `tmux` refused, with what it said.
    Refused(String),
}

impl std::fmt::Display for TypeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TypeError::Missing(why) => write!(f, "tmux could not be started ({why})"),
            TypeError::Refused(why) => write!(f, "tmux refused: {why}"),
        }
    }
}

impl std::error::Error for TypeError {}

fn tmux() -> Command {
    // `JEKT_TMUX` names the tmux program (the default is `tmux` on the path); tests point it at a private server.
    Command::new(std::env::var_os("JEKT_TMUX").unwrap_or_else(|| "tmux".into()))
}

fn run(mut command: Command, input: Option<&[u8]>) -> Result<(), TypeError> {
    command
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .map_err(|e| TypeError::Missing(e.to_string()))?;
    if let (Some(bytes), Some(mut stdin)) = (input, child.stdin.take()) {
        // A broken pipe is tmux refusing early; its exit status says so below.
        let _ = stdin.write_all(bytes);
    }
    let output = child
        .wait_with_output()
        .map_err(|e| TypeError::Missing(e.to_string()))?;
    if output.status.success() {
        Ok(())
    } else {
        let said = String::from_utf8_lossy(&output.stderr);
        Err(TypeError::Refused(said.trim().chars().take(200).collect()))
    }
}

/// Type `line` into `pane` as a bracketed paste, and press Enter after it when `submit` is set. `line` must be one
/// line of plain characters; anything else is refused before tmux is run.
pub fn type_line(pane: &Pane, line: &str, submit: bool) -> Result<(), TypeError> {
    if line.is_empty()
        || line.len() > crate::notice::MAX_NOTICE_CHARS
        || !line.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
    {
        return Err(TypeError::Refused(
            "the line is not one short line of plain characters".to_string(),
        ));
    }
    let buffer = format!("jekt-{}", crate::secret::unique());
    let mut load = tmux();
    load.args(["load-buffer", "-b", &buffer, "-"]);
    run(load, Some(line.as_bytes()))?;
    // `-p` pastes bracketed when the pane asked for it; `-d` drops the buffer; `-r` keeps the text as it is.
    let mut paste = tmux();
    paste.args([
        "paste-buffer",
        "-p",
        "-d",
        "-r",
        "-b",
        &buffer,
        "-t",
        &pane.exact(),
    ]);
    if let Err(e) = run(paste, None) {
        let mut drop = tmux();
        drop.args(["delete-buffer", "-b", &buffer]);
        let _ = run(drop, None);
        return Err(e);
    }
    if submit {
        let mut enter = tmux();
        enter.args(["send-keys", "-t", &pane.exact(), "Enter"]);
        run(enter, None)?;
    }
    Ok(())
}

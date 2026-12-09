use std::io::{Read, Write};

use jekt_mailbox::{notice_line, type_line, verify_prompt, Home, Pane, Target, MAX_NOTICE_CHARS};

/// The most of a prompt `jekt verify` reads.
const MAX_PROMPT_BYTES: u64 = 4 * 1024 * 1024;

/// `jekt verify`: read a prompt on standard input and print one JSON object (part 2, section 4.1). The exit status is
/// 0 when it answered; a prompt that is not UTF-8, or keys that cannot be read, are failures and exit non-zero.
pub fn verify(home: &Home, input: &mut dyn Read, out: &mut dyn Write) -> Result<(), String> {
    let mut bytes = Vec::new();
    input
        .take(MAX_PROMPT_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > MAX_PROMPT_BYTES {
        return Err("the prompt is too long".to_string());
    }
    let prompt = String::from_utf8(bytes).map_err(|_| "the prompt is not UTF-8".to_string())?;
    let answer = verify_prompt(home, &prompt).map_err(|e| e.to_string())?;
    writeln!(out, "{}", answer.to_json()).map_err(|e| e.to_string())
}

/// `jekt notice MESSAGE`: print the notice line for a message in the inbox (what `jekt notify` would type).
pub fn notice(home: &Home, reference: &str, out: &mut dyn Write) -> Result<(), String> {
    let made = notice_line(home, reference).map_err(|e| e.to_string())?;
    debug_assert!(made.line.chars().count() <= MAX_NOTICE_CHARS);
    writeln!(out, "{}", made.line).map_err(|e| e.to_string())
}

/// What happened when a message was announced.
pub enum Announced {
    /// Typed into the pane.
    Typed(String),
    /// The agent has no tmux target: the message waits in the mailbox.
    Mailbox,
}

/// Type the notice for a stored message into its recipient's pane, if the recipient's target is a tmux pane.
pub fn announce(home: &Home, reference: &str) -> Result<Announced, String> {
    let made = notice_line(home, reference).map_err(|e| e.to_string())?;
    let Some(target) = made.target else {
        return Ok(Announced::Mailbox);
    };
    let Some(pane) = target.tmux else {
        return Ok(Announced::Mailbox);
    };
    type_line(&pane, &made.line, target.submit).map_err(|e| e.to_string())?;
    Ok(Announced::Typed(format!(
        "{} in {}",
        made.agent,
        pane.spec()
    )))
}

/// `jekt notify MESSAGE`: type the notice line of a message into its recipient's pane.
pub fn notify(home: &Home, reference: &str, out: &mut dyn Write) -> Result<(), String> {
    match announce(home, reference)? {
        Announced::Typed(where_) => writeln!(out, "typed the notice into {where_}"),
        Announced::Mailbox => writeln!(out, "no tmux target for the recipient: nothing typed"),
    }
    .map_err(|e| e.to_string())
}

/// `jekt target set AGENT [--tmux SESSION:WINDOW.PANE] [--submit] [--verifier]`; without `--tmux` the agent is reached
/// by the mailbox alone.
pub fn target_set(
    home: &Home,
    agent: &str,
    tmux: Option<&str>,
    submit: bool,
    verifier: bool,
    out: &mut dyn Write,
) -> Result<(), String> {
    let pane = match tmux {
        Some(spec) => Some(Pane::parse(spec).map_err(|e| e.to_string())?),
        None => None,
    };
    if pane.is_none() && submit {
        return Err("--submit only means something for a tmux pane".to_string());
    }
    let target = Target {
        tmux: pane,
        submit,
        verifier,
    };
    target.save(home, agent).map_err(|e| e.to_string())?;
    writeln!(out, "{}", describe(agent, &target)).map_err(|e| e.to_string())
}

/// `jekt target rm AGENT`.
pub fn target_remove(home: &Home, agent: &str, out: &mut dyn Write) -> Result<(), String> {
    let removed = Target::remove(home, agent).map_err(|e| e.to_string())?;
    writeln!(
        out,
        "{agent}: {}",
        if removed {
            "target removed"
        } else {
            "no target"
        }
    )
    .map_err(|e| e.to_string())
}

/// `jekt target list`.
pub fn target_list(home: &Home, out: &mut dyn Write) -> Result<(), String> {
    for (agent, target) in Target::list(home).map_err(|e| e.to_string())? {
        writeln!(out, "{}", describe(&agent, &target)).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn describe(agent: &str, target: &Target) -> String {
    let place = match &target.tmux {
        Some(p) => format!("tmux {}", p.spec()),
        None => "mailbox".to_string(),
    };
    format!(
        "{agent}: {place}{}{}",
        if target.submit { " submit" } else { "" },
        if target.verifier {
            " verifier"
        } else {
            " no-verifier"
        }
    )
}

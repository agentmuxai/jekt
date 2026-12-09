//! Where an agent of this install is reached (part 2, section 2): `targets/<name>.json`, either a tmux pane or the
//! mailbox alone, and whether a verifier reads what is typed there.

use serde_json::{json, Value};

use crate::{read_secret, valid_agent_name, write_secret, Error, Home};

/// A tmux pane by its session, window and pane. Each part is checked to be plain: no spaces, no leading `-`, nothing a
/// command line could take for something else.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pane {
    pub session: String,
    pub window: String,
    pub pane: String,
}

impl Pane {
    /// The pane the way tmux's `-t` names it: `session:window.pane`, as written in the target file.
    pub fn spec(&self) -> String {
        format!("{}:{}.{}", self.session, self.window, self.pane)
    }

    /// The same pane for tmux's `-t`, with the session (and a window given by name) matched exactly. tmux otherwise
    /// takes the closest session whose name starts with the one given, which would put a notice in another agent's
    /// pane when this one's session is gone.
    pub fn exact(&self) -> String {
        let by_index_or_id =
            self.window.bytes().all(|b| b.is_ascii_digit()) || self.window.starts_with('@');
        let window = if by_index_or_id {
            self.window.clone()
        } else {
            format!("={}", self.window)
        };
        format!("={}:{}.{}", self.session, window, self.pane)
    }
}

/// Where one agent is reached.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub tmux: Option<Pane>,
    /// Press Enter after the notice (never a key sequence the sender chose).
    pub submit: bool,
    /// A verifier runs where the pane's reader sees what is typed. Without one the line is labelled unverified.
    pub verifier: bool,
}

/// Why a target could not be read or made.
#[derive(Debug)]
pub enum TargetError {
    Store(Error),
    /// The file or the arguments do not describe a target.
    Invalid(&'static str),
}

impl std::fmt::Display for TargetError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TargetError::Store(e) => write!(f, "{e}"),
            TargetError::Invalid(why) => write!(f, "{why}"),
        }
    }
}

impl std::error::Error for TargetError {}

impl From<Error> for TargetError {
    fn from(e: Error) -> TargetError {
        TargetError::Store(e)
    }
}

fn plain_part(text: &str) -> bool {
    (1..=64).contains(&text.len())
        && !text.starts_with('-')
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'%' | b'@'))
}

impl Pane {
    pub fn new(session: &str, window: &str, pane: &str) -> Result<Pane, TargetError> {
        if ![session, window, pane].iter().all(|p| plain_part(p)) {
            return Err(TargetError::Invalid(
                "a tmux session, window and pane are letters, digits and . _ - % @ only, and do not start with -",
            ));
        }
        Ok(Pane {
            session: session.to_string(),
            window: window.to_string(),
            pane: pane.to_string(),
        })
    }

    /// Read `session:window.pane` (the window and pane default to `0`).
    pub fn parse(spec: &str) -> Result<Pane, TargetError> {
        let (session, rest) = spec.split_once(':').unwrap_or((spec, "0"));
        let (window, pane) = rest.split_once('.').unwrap_or((rest, "0"));
        Pane::new(session, window, pane)
    }
}

impl Target {
    /// The target of `agent`, or `None` when no file says: the message is then in the mailbox only.
    pub fn load(home: &Home, agent: &str) -> Result<Option<Target>, Error> {
        if !valid_agent_name(agent) {
            return Ok(None);
        }
        let path = home.targets_dir().join(format!("{agent}.json"));
        if std::fs::symlink_metadata(&path).is_err() {
            return Ok(None);
        }
        let bytes = read_secret(&path)?;
        // A file that does not read is no target: the message stays in the mailbox and nothing is typed anywhere.
        Ok(parse(&bytes).ok())
    }

    pub fn save(&self, home: &Home, agent: &str) -> Result<(), TargetError> {
        if !valid_agent_name(agent) {
            return Err(TargetError::Invalid("not a valid agent name"));
        }
        let mut value = match &self.tmux {
            Some(p) => {
                json!({"tmux": {"session": p.session, "window": p.window, "pane": p.pane}})
            }
            None => json!({"mailbox": true}),
        };
        if self.submit {
            value["submit"] = json!(true);
        }
        if self.verifier {
            value["verifier"] = json!(true);
        }
        write_secret(
            &home.targets_dir().join(format!("{agent}.json")),
            value.to_string().as_bytes(),
        )?;
        Ok(())
    }

    pub fn remove(home: &Home, agent: &str) -> Result<bool, TargetError> {
        if !valid_agent_name(agent) {
            return Err(TargetError::Invalid("not a valid agent name"));
        }
        match std::fs::remove_file(home.targets_dir().join(format!("{agent}.json"))) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(TargetError::Store(Error::Io {
                what: "removing",
                path: home.targets_dir().join(format!("{agent}.json")),
                source: e,
            })),
        }
    }

    /// Every agent that has a target file, with its target.
    pub fn list(home: &Home) -> Result<Vec<(String, Target)>, Error> {
        let mut all = Vec::new();
        let Ok(entries) = std::fs::read_dir(home.targets_dir()) else {
            return Ok(all);
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if let Some(agent) = name.strip_suffix(".json") {
                if let Some(target) = Target::load(home, agent)? {
                    all.push((agent.to_string(), target));
                }
            }
        }
        all.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(all)
    }
}

fn parse(bytes: &[u8]) -> Result<Target, TargetError> {
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|_| TargetError::Invalid("the target file is not JSON"))?;
    let flag = |name: &str| value.get(name).and_then(Value::as_bool).unwrap_or(false);
    let tmux = match value.get("tmux") {
        Some(t) => {
            let part = |name: &str, default: &'static str| {
                t.get(name).and_then(Value::as_str).unwrap_or(default)
            };
            Some(Pane::new(
                part("session", ""),
                part("window", "0"),
                part("pane", "0"),
            )?)
        }
        None => None,
    };
    if tmux.is_none() && !flag("mailbox") {
        return Err(TargetError::Invalid(
            "the target names neither tmux nor the mailbox",
        ));
    }
    Ok(Target {
        tmux,
        submit: flag("submit"),
        verifier: flag("verifier"),
    })
}

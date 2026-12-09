use std::io::{BufRead, Read, Write};
use std::time::{SystemTime, UNIX_EPOCH};

use jekt_core::envelope::{Kind, Priority, Reply, Tier};
use jekt_mailbox::{list_peers, load_instance, valid_agent_name, Chain, Draft, Home};

/// What `jekt send` was told, as the command line gives it.
#[derive(clap::Args)]
pub struct SendArgs {
    /// The sending agent of this install.
    #[arg(long)]
    pub from: String,
    /// The agent that receives it.
    #[arg(long)]
    pub to: String,
    /// The pinned peer (by name) the receiving agent is on. Without it, an agent of this install with that name also
    /// receives the message here at once.
    #[arg(long)]
    pub to_peer: Option<String>,
    /// work, info, question, result or status.
    #[arg(long, default_value = "info")]
    pub kind: String,
    /// none, optional or required (default: what the kind implies).
    #[arg(long)]
    pub reply: Option<String>,
    /// normal or urgent.
    #[arg(long, default_value = "normal")]
    pub priority: String,
    /// info, coord or sensitive.
    #[arg(long, default_value = "info")]
    pub tier: String,
    /// An opaque reference, such as a task number.
    #[arg(long)]
    pub task: Option<String>,
    /// The id of the first message of the conversation.
    #[arg(long)]
    pub thread: Option<String>,
    /// The id of the message this one answers.
    #[arg(long)]
    pub in_reply_to: Option<String>,
    /// Seconds from now after which it must not be delivered (at most seven days).
    #[arg(long)]
    pub expires: Option<i64>,
    /// The text of the message.
    #[arg(long, conflicts_with = "body_file")]
    pub body: Option<String>,
    /// A file holding the text (`-` reads standard input).
    #[arg(long)]
    pub body_file: Option<String>,
}

/// `jekt send`: make and sign the message, write it to the outbox, print the carriage text on standard output and say on
/// standard error what was made. An agent of this install that has the recipient's name receives it here too, unless
/// `--to-peer` says the recipient is on another install.
pub fn send(
    home: &Home,
    args: SendArgs,
    input: &mut dyn BufRead,
    out: &mut dyn Write,
) -> Result<(), String> {
    let body = match (args.body, args.body_file.as_deref()) {
        (Some(text), _) => text,
        (None, Some(path)) => read_text(path, input)?,
        (None, None) => return Err("give the text with --body or --body-file".into()),
    };
    let mut draft = Draft::new(&args.to, parse_kind(&args.kind)?, &body);
    draft.reply = args.reply.as_deref().map(parse_reply).transpose()?;
    draft.priority = parse_priority(&args.priority)?;
    draft.tier = parse_tier(&args.tier)?;
    draft.task = args.task;
    draft.thread = args.thread;
    draft.in_reply_to = args.in_reply_to;
    draft.expires_in = args.expires;
    if let Some(peer) = &args.to_peer {
        let found = list_peers(home)
            .map_err(|e| e.to_string())?
            .into_iter()
            .find(|p| &p.card.name == peer);
        let found =
            found.ok_or_else(|| format!("no pinned peer named {peer}; see `jekt peer list`"))?;
        draft.to_instance = Some(found.card.instance);
    }
    let now = clock();
    let sent = jekt_mailbox::send(home, &args.from, &draft, now).map_err(|e| e.to_string())?;
    writeln!(out, "{}", sent.carriage_text()).map_err(|e| e.to_string())?;
    eprintln!("jekt: made {} from {}", sent.id, args.from);
    // The name goes into a path, so it is checked as an agent name first: a recipient name that is not one is never an
    // agent of this install.
    let here = args.to_peer.is_none()
        && valid_agent_name(&args.to)
        && home.agents_dir().join(format!("{}.key", args.to)).is_file();
    if here {
        match jekt_mailbox::receive(home, sent.wire.as_bytes(), now) {
            Ok(got) => {
                eprintln!("jekt: received here, {}", describe(&got.chain));
                announce_to_pane(home, &got.id, &got.sender);
            }
            Err(refusal) => {
                return Err(format!(
                    "the message was made and printed above, but this install refused it for its own agent: {}",
                    refusal.code()
                ))
            }
        }
    }
    Ok(())
}

/// `jekt receive [FILE]`: check a message and store it; one line says the id and how far it was proven.
pub fn receive(
    home: &Home,
    file: Option<&str>,
    input: &mut dyn BufRead,
    out: &mut dyn Write,
) -> Result<(), String> {
    load_instance(home).map_err(|e| format!("{e} (run `jekt keygen` first)"))?;
    let bytes = match file {
        None => read_input("-", input)?,
        Some(path) => read_input(path, input)?,
    };
    match jekt_mailbox::receive(home, &bytes, clock()) {
        Ok(got) => {
            writeln!(out, "received {} {}", got.id, describe(&got.chain))
                .map_err(|e| e.to_string())?;
            announce_to_pane(home, &got.id, &got.sender);
            Ok(())
        }
        Err(refusal) => Err(format!("refused {}", refusal.code())),
    }
}

/// Type the notice for a stored message into the recipient's tmux pane, when its target file names one. The message is
/// stored either way: a pane that cannot be reached is said on standard error and is not a failure.
fn announce_to_pane(home: &Home, id: &str, sender: &str) {
    match crate::notify::announce(home, &format!("{id}@{sender}")) {
        Ok(crate::notify::Announced::Typed(where_)) => {
            eprintln!("jekt: typed the notice for {id} into {where_}")
        }
        Ok(crate::notify::Announced::Mailbox) => {}
        Err(why) => eprintln!("jekt: the message is stored, but its notice was not typed: {why}"),
    }
}

fn describe(chain: &Chain) -> String {
    match chain {
        Chain::PeerVerified { by } => format!("peer-verified ({by})"),
        Chain::Unverified => "unverified".to_string(),
        Chain::SelfDeclared => "self-declared".to_string(),
    }
}

fn clock() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// All of `source`, up to the bound of one message; more than that is an error and not a cut-off text.
fn read_capped(source: &mut dyn Read, what: &str) -> Result<Vec<u8>, String> {
    let limit = jekt_mailbox::MAX_MESSAGE_BYTES;
    let mut bytes = Vec::new();
    source
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("cannot read {what}: {e}"))?;
    if bytes.len() > limit {
        return Err(format!("{what} is larger than {limit} bytes"));
    }
    Ok(bytes)
}

fn read_input(path: &str, input: &mut dyn BufRead) -> Result<Vec<u8>, String> {
    if path == "-" {
        return read_capped(input, "standard input");
    }
    let mut file = std::fs::File::open(path).map_err(|e| format!("cannot read {path}: {e}"))?;
    read_capped(&mut file, path)
}

fn read_text(path: &str, input: &mut dyn BufRead) -> Result<String, String> {
    String::from_utf8(read_input(path, input)?).map_err(|_| format!("{path} is not UTF-8 text"))
}

fn parse_kind(text: &str) -> Result<Kind, String> {
    Ok(match text {
        "work" => Kind::Work,
        "info" => Kind::Info,
        "question" => Kind::Question,
        "result" => Kind::Result,
        "status" => Kind::Status,
        other => {
            return Err(format!(
                "kind is work, info, question, result or status, not {other:?}"
            ))
        }
    })
}

fn parse_reply(text: &str) -> Result<Reply, String> {
    Ok(match text {
        "none" => Reply::Never,
        "optional" => Reply::Optional,
        "required" => Reply::Required,
        other => {
            return Err(format!(
                "reply is none, optional or required, not {other:?}"
            ))
        }
    })
}

fn parse_priority(text: &str) -> Result<Priority, String> {
    Ok(match text {
        "normal" => Priority::Normal,
        "urgent" => Priority::Urgent,
        other => return Err(format!("priority is normal or urgent, not {other:?}")),
    })
}

fn parse_tier(text: &str) -> Result<Tier, String> {
    Ok(match text {
        "info" => Tier::Info,
        "coord" => Tier::Coord,
        "sensitive" => Tier::Sensitive,
        other => return Err(format!("tier is info, coord or sensitive, not {other:?}")),
    })
}

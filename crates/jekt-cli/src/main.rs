//! `jekt`: the standalone Jekt command. This build has `keygen`, `card`, `peer`, `send`, `receive`, `read` and `inbox`; the tmux transport and `verify` follow.
//!
//! Every command works on the profile directory `~/.agents/jekt`, or the one `JEKT_HOME` names. Errors go to standard
//! error with a non-zero exit status; what a command reports goes to standard output, one fact per line.

mod inbox;
mod keygen;
mod pair;
mod post;

use std::process::ExitCode;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "jekt",
    version,
    about = "Send and receive Jekt messages that say who sent them and how far that was proven"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Make this install's key (once), and with --agent the key and certificate of one agent.
    Keygen {
        /// The agent to make a key for. Without it, only the install's own key is made, if it is not there yet.
        #[arg(long)]
        agent: Option<String>,
    },
    /// Show this install's identity card and its fingerprint, to give to a person who pairs another computer with it.
    Card {
        /// A name for this install on the card (default: the host name).
        #[arg(long)]
        name: Option<String>,
    },
    /// Make and sign a message from one of this install's agents. The text a carrier moves is printed on standard output.
    Send(Box<post::SendArgs>),
    /// Check a message that arrived (carriage text or a wire file; standard input by default) and store it in the inbox.
    Receive {
        /// The file to read (`-`, or nothing, is standard input).
        file: Option<String>,
    },
    /// Show a message: the marker this install computes, what was proven, and the text. Reading moves it out of the unread.
    Read {
        /// The message id, or `id@sender` when two messages have the same id (see `jekt inbox`).
        message: String,
    },
    /// List the messages in the inbox, oldest first: unread ones, or all with --all.
    Inbox {
        #[arg(long)]
        all: bool,
    },
    /// The peers (other installs) this install trusts.
    Peer {
        #[command(subcommand)]
        command: PeerCommand,
    },
}

#[derive(Subcommand)]
enum PeerCommand {
    /// Pin another install from its card, once its fingerprint is confirmed.
    Add {
        /// The card file (`-` reads it from standard input).
        card: String,
        /// The fingerprint the other computer shows for its card. Without it, you are asked to type it.
        #[arg(long)]
        fingerprint: Option<String>,
    },
    /// List the pinned peers.
    List,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = jekt_mailbox::Home::from_env()
        .map_err(|e| e.to_string())
        .and_then(|home| match cli.command {
            Command::Keygen { agent } => {
                keygen::run(&home, agent.as_deref(), &mut std::io::stdout())
            }
            Command::Send(args) => post::send(
                &home,
                *args,
                &mut std::io::stdin().lock(),
                &mut std::io::stdout(),
            ),
            Command::Receive { file } => post::receive(
                &home,
                file.as_deref(),
                &mut std::io::stdin().lock(),
                &mut std::io::stdout(),
            ),
            Command::Read { message } => inbox::read(&home, &message, &mut std::io::stdout()),
            Command::Inbox { all } => inbox::list(&home, all, &mut std::io::stdout()),
            Command::Card { name } => pair::card(&home, name.as_deref(), &mut std::io::stdout()),
            Command::Peer {
                command: PeerCommand::Add { card, fingerprint },
            } => pair::add(
                &home,
                &card,
                fingerprint.as_deref(),
                &mut std::io::stdin().lock(),
                &mut std::io::stdout(),
            ),
            Command::Peer {
                command: PeerCommand::List,
            } => pair::list(&home, &mut std::io::stdout()),
        });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("jekt: {message}");
            ExitCode::FAILURE
        }
    }
}

//! `jekt`: the standalone Jekt command. This build has `keygen`, `card`, `peer`, `config`, `send`, `receive`, `read`, `inbox`, `target`, `notice`, `notify`, `instructions` and `verify`.
//!
//! Every command works on the profile directory `~/.agents/jekt`, or the one `JEKT_HOME` names. Errors go to standard
//! error with a non-zero exit status; what a command reports goes to standard output, one fact per line.

mod inbox;
mod instructions;
mod keygen;
mod notify;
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
    /// Read a prompt on standard input and say which Jekt notice lines in it are real, as one JSON object.
    Verify,
    /// Print the notice line for a message in the inbox (the line the tmux transport types into a pane).
    Notice {
        /// The message id, or `id@sender`.
        message: String,
    },
    /// Type the notice line for a message into its recipient's tmux pane.
    Notify {
        /// The message id, or `id@sender`.
        message: String,
    },
    /// Where each agent of this install is reached: a tmux pane or the mailbox alone.
    Target {
        #[command(subcommand)]
        command: TargetCommand,
    },
    /// Print the instruction file text that tells an agent what a Jekt notice is, or install it in the file a harness reads.
    Instructions {
        /// Install in this harness's instruction file (claude-code, codex, gemini-cli or opencode).
        #[arg(long)]
        harness: Option<String>,
        /// Install in this file (for a harness not listed).
        #[arg(long)]
        file: Option<std::path::PathBuf>,
        /// The folder a harness's file is in (default: the current folder).
        #[arg(long, requires = "harness")]
        dir: Option<std::path::PathBuf>,
    },
    /// This install's settings.
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    /// The peers (other installs) this install trusts.
    Peer {
        #[command(subcommand)]
        command: PeerCommand,
    },
}

#[derive(Subcommand)]
enum TargetCommand {
    /// Set where an agent is reached.
    Set {
        agent: String,
        /// A tmux pane, as `session:window.pane`. A window or pane left out is the first tmux has (1, where its
        /// configuration numbers from 1). Without it the agent is reached by the mailbox alone.
        #[arg(long)]
        tmux: Option<String>,
        /// Press Enter after the notice line.
        #[arg(long)]
        submit: bool,
        /// A verifier (a harness hook running `jekt verify`) reads what is typed in the pane. Without it the line is
        /// labelled unverified and messages are shown no higher than self-declared.
        #[arg(long)]
        verifier: bool,
    },
    /// Forget an agent's target.
    Rm { agent: String },
    /// List the targets.
    List,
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
    /// Forget a pinned peer (to pin its new card after it changed, or to stop trusting it).
    Remove {
        /// Its name, or its install id.
        peer: String,
    },
}

#[derive(Subcommand)]
enum ConfigCommand {
    /// Whether a message that would leave this computer must be sealed (on by default). Without a value, say what it is.
    RequireSealed {
        #[arg(value_parser = ["on", "off"])]
        value: Option<String>,
    },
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
            Command::Verify => {
                notify::verify(&home, &mut std::io::stdin().lock(), &mut std::io::stdout())
            }
            Command::Notice { message } => notify::notice(&home, &message, &mut std::io::stdout()),
            Command::Notify { message } => notify::notify(&home, &message, &mut std::io::stdout()),
            Command::Target {
                command:
                    TargetCommand::Set {
                        agent,
                        tmux,
                        submit,
                        verifier,
                    },
            } => notify::target_set(
                &home,
                &agent,
                tmux.as_deref(),
                submit,
                verifier,
                &mut std::io::stdout(),
            ),
            Command::Target {
                command: TargetCommand::Rm { agent },
            } => notify::target_remove(&home, &agent, &mut std::io::stdout()),
            Command::Target {
                command: TargetCommand::List,
            } => notify::target_list(&home, &mut std::io::stdout()),
            Command::Instructions { harness, file, dir } => instructions::run(
                harness.as_deref(),
                file.as_deref(),
                dir.as_deref(),
                &mut std::io::stdout(),
            ),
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
            Command::Peer {
                command: PeerCommand::Remove { peer },
            } => pair::remove(&home, &peer, &mut std::io::stdout()),
            Command::Config {
                command: ConfigCommand::RequireSealed { value },
            } => {
                pair::config_require_sealed(&home, value.map(|v| v == "on"), &mut std::io::stdout())
            }
        });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("jekt: {message}");
            ExitCode::FAILURE
        }
    }
}

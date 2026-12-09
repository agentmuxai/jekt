//! `jekt`: the standalone Jekt command. This build has `keygen`; pairing, sending, reading and the inbox follow.
//!
//! Every command works on the profile directory `~/.agents/jekt`, or the one `JEKT_HOME` names. Errors go to standard
//! error with a non-zero exit status; what a command reports goes to standard output, one fact per line.

mod keygen;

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
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = jekt_mailbox::Home::from_env()
        .map_err(|e| e.to_string())
        .and_then(|home| match cli.command {
            Command::Keygen { agent } => {
                keygen::run(&home, agent.as_deref(), &mut std::io::stdout())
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

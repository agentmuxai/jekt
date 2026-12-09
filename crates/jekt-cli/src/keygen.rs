use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

use jekt_mailbox::{create_agent, create_instance, load_instance, Error, Home};

/// `jekt keygen [--agent NAME]`.
///
/// The install's key is made when it is not there; one that is there is kept and reported. With `agent`, a key and a
/// certificate are made for that agent; an agent that is there is an error and is not touched.
pub fn run(home: &Home, agent: Option<&str>, out: &mut dyn Write) -> Result<(), String> {
    home.ensure().map_err(|e| e.to_string())?;
    let (instance, fresh) = match create_instance(home) {
        Ok(instance) => (instance, true),
        Err(Error::Exists { .. }) => (load_instance(home).map_err(|e| e.to_string())?, false),
        Err(e) => return Err(e.to_string()),
    };
    let state = if fresh { "made" } else { "kept" };
    writeln!(out, "instance {} {state}", instance.instance_id).map_err(|e| e.to_string())?;
    if let Some(name) = agent {
        let issued = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64);
        let made = create_agent(home, &instance, name, issued).map_err(|e| match e {
            Error::Exists { .. } => format!("agent {name} has a key already; it is not replaced"),
            other => other.to_string(),
        })?;
        writeln!(out, "agent {name} key {} made", made.key_id).map_err(|e| e.to_string())?;
    }
    Ok(())
}

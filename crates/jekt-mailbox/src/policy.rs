//! This install's settings, in `config.json` at the root of the profile.
//!
//! `require_sealed` (part 5, section 3): whether a message that would cross a carrier this install does not run may go
//! plain. It is on unless the file says `false`. A file that cannot be read or understood is an error, never "off".

use std::fs;

use serde_json::{json, Value};

use crate::error::{io, Error};
use crate::secret::{read_secret, write_secret};
use crate::Home;

const FILE: &str = "config.json";

/// Whether a message that would leave this install must be sealed.
pub fn require_sealed(home: &Home) -> Result<bool, Error> {
    Ok(match config(home)?.get("require_sealed") {
        None => true,
        Some(Value::Bool(on)) => *on,
        Some(_) => return Err(bad(home)),
    })
}

/// Set `require_sealed`, keeping any other member of the file.
pub fn set_require_sealed(home: &Home, on: bool) -> Result<(), Error> {
    home.ensure()?;
    let mut config = config(home)?;
    config.insert("require_sealed".to_string(), json!(on));
    write_secret(
        &home.root().join(FILE),
        Value::Object(config).to_string().as_bytes(),
    )
}

fn config(home: &Home) -> Result<serde_json::Map<String, Value>, Error> {
    let path = home.root().join(FILE);
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Default::default()),
        Err(e) => return Err(io("reading", &path)(e)),
        Ok(_) => {}
    }
    match serde_json::from_slice(&read_secret(&path)?) {
        Ok(Value::Object(members)) => Ok(members),
        _ => Err(bad(home)),
    }
}

fn bad(home: &Home) -> Error {
    Error::BadConfig {
        path: home.root().join(FILE),
    }
}

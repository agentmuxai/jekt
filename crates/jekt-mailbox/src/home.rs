use std::fs;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::{Path, PathBuf};

use crate::error::{io, Error};

/// The directories of the profile, relative to the root, in the order they are made.
const DIRS: [&str; 10] = [
    "identity",
    "identity/agents",
    "peers",
    "targets",
    "inbox",
    "inbox/tmp",
    "inbox/new",
    "inbox/cur",
    "outbox",
    "receipts",
];

/// The `~/.agents/jekt` tree (or the directory `JEKT_HOME` names).
#[derive(Debug, Clone)]
pub struct Home {
    root: PathBuf,
}

impl Home {
    /// The tree at `root`; nothing is made or read until [`Home::ensure`].
    pub fn at(root: impl Into<PathBuf>) -> Home {
        Home { root: root.into() }
    }

    /// `JEKT_HOME` when set and not empty, else `$HOME/.agents/jekt`.
    pub fn from_env() -> Result<Home, Error> {
        if let Some(dir) = std::env::var_os("JEKT_HOME").filter(|v| !v.is_empty()) {
            return Ok(Home::at(dir));
        }
        let home = std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .ok_or(Error::NoHome)?;
        Ok(Home::at(Path::new(&home).join(".agents").join("jekt")))
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn identity_dir(&self) -> PathBuf {
        self.root.join("identity")
    }

    pub fn agents_dir(&self) -> PathBuf {
        self.root.join("identity").join("agents")
    }

    pub fn peers_dir(&self) -> PathBuf {
        self.root.join("peers")
    }

    pub fn targets_dir(&self) -> PathBuf {
        self.root.join("targets")
    }

    pub fn inbox_dir(&self) -> PathBuf {
        self.root.join("inbox")
    }

    pub fn outbox_dir(&self) -> PathBuf {
        self.root.join("outbox")
    }

    pub fn receipts_dir(&self) -> PathBuf {
        self.root.join("receipts")
    }

    /// Make the tree with mode 0700, or check the one that is there: a directory open to its group or to others is
    /// refused, never repaired (a mode someone loosened on purpose is theirs to tighten).
    pub fn ensure(&self) -> Result<(), Error> {
        make_private_dir(&self.root)?;
        for dir in DIRS {
            make_private_dir(&self.root.join(dir))?;
        }
        Ok(())
    }
}

fn make_private_dir(path: &Path) -> Result<(), Error> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => check_mode(path, meta.mode(), 0o077),
        Ok(_) => Err(Error::Io {
            what: "not a directory:",
            path: path.to_path_buf(),
            source: std::io::Error::from(std::io::ErrorKind::AlreadyExists),
        }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(path)
                .map_err(io("making", path))?;
            // The mode of a new directory is cut by the umask; the profile asks for exactly 0700.
            let meta = fs::metadata(path).map_err(io("reading", path))?;
            check_mode(path, meta.mode(), 0o077)
        }
        Err(e) => Err(io("reading", path)(e)),
    }
}

pub(crate) fn check_mode(path: &Path, mode: u32, forbidden: u32) -> Result<(), Error> {
    if mode & forbidden != 0 {
        return Err(Error::InsecureMode {
            path: path.to_path_buf(),
            mode,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jekt_home_wins_and_the_default_is_under_dot_agents() {
        // Each case sets and clears its own variables, so run them in one test to avoid racing other tests.
        std::env::set_var("JEKT_HOME", "/tmp/somewhere");
        assert_eq!(
            Home::from_env().unwrap().root(),
            Path::new("/tmp/somewhere")
        );
        std::env::set_var("JEKT_HOME", "");
        std::env::set_var("HOME", "/home/someone");
        assert_eq!(
            Home::from_env().unwrap().root(),
            Path::new("/home/someone/.agents/jekt")
        );
        std::env::remove_var("JEKT_HOME");
        assert_eq!(
            Home::from_env().unwrap().root(),
            Path::new("/home/someone/.agents/jekt")
        );
        std::env::remove_var("HOME");
        assert!(matches!(Home::from_env(), Err(Error::NoHome)));
    }
}

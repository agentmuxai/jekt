use std::fmt;
use std::path::PathBuf;

/// Why a mailbox or secret operation failed.
#[derive(Debug)]
pub enum Error {
    /// A file system call failed; `what` says which step.
    Io {
        what: &'static str,
        path: PathBuf,
        source: std::io::Error,
    },
    /// A directory or secret file is open to its group or to others. Nothing is read from it.
    InsecureMode { path: PathBuf, mode: u32 },
    /// A message id outside `A-Z a-z 0-9 . _ -` or outside 8 to 64 characters (it names a file, so it is checked first).
    BadId,
    /// A `created` time before 1970: the file name `<created>-<id>.json` must read back the same way.
    BadTime,
    /// A path with no parent directory or no file name that is text.
    BadPath { path: PathBuf },
    /// A key or certificate file that is there already: it is never replaced.
    Exists { path: PathBuf },
    /// An agent name that could not be a file name: 1 to 64 characters of `A-Z a-z 0-9 . _ -`, not starting with a dot.
    BadName,
    /// A key file whose text is not a key, or a certificate that does not check.
    BadKey { path: PathBuf },
    /// A message with this id is already in the inbox.
    Duplicate,
    /// More than one message has this id (from different senders); name the sender: `<id>@<sender>`.
    Ambiguous,
    /// No message with this id.
    NotFound,
    /// A message larger than [`crate::MAX_MESSAGE_BYTES`].
    TooLarge,
    /// A `config.json` that is not what [`crate::require_sealed`] reads.
    BadConfig { path: PathBuf },
    /// No home directory: neither `JEKT_HOME` nor `HOME` is set.
    NoHome,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io { what, path, source } => write!(f, "{what} {}: {source}", path.display()),
            Error::InsecureMode { path, mode } => write!(
                f,
                "{} is open to other users (mode {:o}); it must be 0700 for a directory and 0600 for a file",
                path.display(),
                mode & 0o777
            ),
            Error::BadId => write!(f, "a message id is 8 to 64 characters of A-Z a-z 0-9 . _ -"),
            Error::BadTime => write!(f, "a message's created time cannot be before 1970"),
            Error::BadPath { path } => write!(f, "{} has no parent directory or no file name that is text", path.display()),
            Error::Exists { path } => write!(f, "{} is there already; it is not replaced", path.display()),
            Error::BadName => write!(f, "an agent name is 1 to 64 characters of A-Z a-z 0-9 . _ -, and does not start with a dot"),
            Error::BadKey { path } => write!(f, "{} is not a valid key file", path.display()),
            Error::Duplicate => write!(f, "a message with this id is already in the inbox"),
            Error::Ambiguous => write!(f, "more than one message has this id; add the sender, as id@sender (see `jekt inbox`)"),
            Error::NotFound => write!(f, "no message with this id"),
            Error::TooLarge => write!(f, "the message is larger than {} bytes", crate::MAX_MESSAGE_BYTES),
            Error::BadConfig { path } => write!(f, "{} is not a valid settings file", path.display()),
            Error::NoHome => write!(f, "neither JEKT_HOME nor HOME is set"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

pub(crate) fn io<'a>(
    what: &'static str,
    path: &'a std::path::Path,
) -> impl FnOnce(std::io::Error) -> Error + 'a {
    move |source| Error::Io {
        what,
        path: path.to_path_buf(),
        source,
    }
}

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use crate::error::{io, Error};
use crate::{Home, MAX_MESSAGE_BYTES};

/// A message in the inbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stored {
    /// The message id, which is the sender's own and unique only per sender.
    pub id: String,
    /// A short token for the sender (see [`Mailbox::deliver`]); the same id from another sender is another message.
    pub sender: String,
    /// When the sender made it, as the file name records it.
    pub created: i64,
    /// Where it is now: `new` (not read yet) or `cur` (read).
    pub read: bool,
    pub path: PathBuf,
}

/// The inbox: `inbox/tmp`, `inbox/new` and `inbox/cur`. A message is written under `tmp` and moved by rename into
/// `new`, so a reader never sees half a file; `read` moves it to `cur`. A lock file serialises the steps that look
/// before they move, so two writers of one id and sender cannot both win.
///
/// A message is named by its **reference**: `<id>` when only one message has that id, else `<id>@<sender>`. Ids are
/// unique per sender (the specification), so two senders may use one id; a reference that fits two messages is
/// [`Error::Ambiguous`] and the caller adds the sender.
#[derive(Debug, Clone)]
pub struct Mailbox {
    dir: PathBuf,
}

impl Mailbox {
    /// The inbox of `home`; the tree must exist (see [`Home::ensure`]).
    pub fn of(home: &Home) -> Mailbox {
        Mailbox {
            dir: home.inbox_dir(),
        }
    }

    /// Store `wire` (the bytes of one message) as `<created>-<id>@<sender>.json` in `new`. `sender` is a token the caller
    /// makes for the sender (1 to 16 characters of `a-z 0-9`). A repeat of an id from the same sender that is in `new`
    /// or in `cur` is [`Error::Duplicate`] and changes nothing; the same id from another sender is another message.
    pub fn deliver(
        &self,
        created: i64,
        id: &str,
        sender: &str,
        wire: &[u8],
    ) -> Result<Stored, Error> {
        check_id(id)?;
        check_sender(sender)?;
        if created < 0 {
            return Err(Error::BadTime);
        }
        if wire.len() > MAX_MESSAGE_BYTES {
            return Err(Error::TooLarge);
        }
        let name = file_name(created, id, sender);
        let _lock = self.lock()?;
        if !self.matches(id, Some(sender))?.is_empty() {
            return Err(Error::Duplicate);
        }
        let tmp = self
            .dir
            .join("tmp")
            .join(format!("{name}.{}", crate::secret::unique()));
        let new = self.dir.join("new").join(&name);
        let result = (|| {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)
                .map_err(io("creating", &tmp))?;
            file.write_all(wire).map_err(io("writing", &tmp))?;
            file.sync_all().map_err(io("syncing", &tmp))?;
            fs::rename(&tmp, &new).map_err(io("renaming to", &new))
        })();
        if let Err(e) = result {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        sync_dir(&self.dir.join("new"));
        Ok(Stored {
            id: id.to_string(),
            sender: sender.to_string(),
            created,
            read: false,
            path: new,
        })
    }

    /// Every message, oldest first (by the time in the file name, then by id and sender); `new` and `cur` together.
    pub fn list(&self) -> Result<Vec<Stored>, Error> {
        // Under the lock, so a message being marked read is seen once, in `new` or in `cur`, never in both.
        let _lock = self.lock()?;
        let mut all = Vec::new();
        for (sub, read) in [("new", false), ("cur", true)] {
            let dir = self.dir.join(sub);
            for entry in fs::read_dir(&dir).map_err(io("listing", &dir))? {
                let entry = entry.map_err(io("listing", &dir))?;
                let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                    continue;
                };
                if let Some((created, id, sender)) = parse_name(&name) {
                    all.push(Stored {
                        id,
                        sender,
                        created,
                        read,
                        path: entry.path(),
                    });
                }
            }
        }
        all.sort_by(|a, b| (a.created, &a.id, &a.sender).cmp(&(b.created, &b.id, &b.sender)));
        Ok(all)
    }

    /// The message a reference names (`<id>` or `<id>@<sender>`), if the inbox has it.
    pub fn find(&self, reference: &str) -> Result<Option<Stored>, Error> {
        let (id, sender) = split_ref(reference)?;
        let _lock = self.lock()?;
        self.one(id, sender)
    }

    /// The bytes of the message a reference names. It stays where it is.
    pub fn bytes(&self, reference: &str) -> Result<Vec<u8>, Error> {
        let (id, sender) = split_ref(reference)?;
        // Looked up and read under one lock: a `mark_read` in between would move the file away from the path found.
        let _lock = self.lock()?;
        let stored = self.one(id, sender)?.ok_or(Error::NotFound)?;
        read_message_file(&stored.path)
    }

    /// Move the message a reference names from `new` to `cur`. A message already in `cur` stays there.
    pub fn mark_read(&self, reference: &str) -> Result<(), Error> {
        let (id, sender) = split_ref(reference)?;
        let _lock = self.lock()?;
        let stored = self.one(id, sender)?.ok_or(Error::NotFound)?;
        if stored.read {
            return Ok(());
        }
        let name = stored
            .path
            .file_name()
            .expect("a stored message has a file name")
            .to_owned();
        let to = self.dir.join("cur").join(name);
        fs::rename(&stored.path, &to).map_err(io("renaming to", &to))
    }

    /// The one message that has `id` (and `sender`, when given); two or more is [`Error::Ambiguous`]. Called with the lock held.
    fn one(&self, id: &str, sender: Option<&str>) -> Result<Option<Stored>, Error> {
        let mut found = self.matches(id, sender)?;
        match found.len() {
            0 => Ok(None),
            1 => Ok(found.pop()),
            _ => Err(Error::Ambiguous),
        }
    }

    /// Every message with `id` (and `sender`, when given). Called with the lock held.
    fn matches(&self, id: &str, sender: Option<&str>) -> Result<Vec<Stored>, Error> {
        let mut found = Vec::new();
        for (sub, read) in [("new", false), ("cur", true)] {
            let dir = self.dir.join(sub);
            for entry in fs::read_dir(&dir).map_err(io("listing", &dir))? {
                let entry = entry.map_err(io("listing", &dir))?;
                let Some((created, found_id, found_sender)) =
                    entry.file_name().to_str().and_then(parse_name)
                else {
                    continue;
                };
                if found_id == id && sender.is_none_or(|s| s == found_sender) {
                    found.push(Stored {
                        id: found_id,
                        sender: found_sender,
                        created,
                        read,
                        path: entry.path(),
                    });
                }
            }
        }
        Ok(found)
    }

    fn lock(&self) -> Result<File, Error> {
        let path = self.dir.join(".lock");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&path)
            .map_err(io("opening", &path))?;
        file.lock().map_err(io("locking", &path))?;
        Ok(file)
    }
}

/// An id names a file, so it is checked before anything else: 8 to 64 characters of `A-Z a-z 0-9 . _ -`, and not
/// made only of dots.
fn check_id(id: &str) -> Result<(), Error> {
    let ok = (8..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && id.bytes().any(|b| b != b'.');
    if ok {
        Ok(())
    } else {
        Err(Error::BadId)
    }
}

/// A sender token names part of a file, so: 1 to 16 characters of `a-z 0-9`.
fn check_sender(sender: &str) -> Result<(), Error> {
    let ok = (1..=16).contains(&sender.len())
        && sender
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    if ok {
        Ok(())
    } else {
        Err(Error::BadId)
    }
}

/// A reference, `<id>` or `<id>@<sender>`, into its parts, checked before it names a file.
fn split_ref(reference: &str) -> Result<(&str, Option<&str>), Error> {
    let (id, sender) = match reference.split_once('@') {
        Some((id, sender)) => (id, Some(sender)),
        None => (reference, None),
    };
    check_id(id)?;
    if let Some(sender) = sender {
        check_sender(sender)?;
    }
    Ok((id, sender))
}

fn file_name(created: i64, id: &str, sender: &str) -> String {
    format!("{created}-{id}@{sender}.json")
}

/// `<created>-<id>@<sender>.json` back into its parts; `None` for any other name (a stray file is not a message).
fn parse_name(name: &str) -> Option<(i64, String, String)> {
    let stem = name.strip_suffix(".json")?;
    let (created, rest) = stem.split_once('-')?;
    let (id, sender) = rest.rsplit_once('@')?;
    let created: i64 = created.parse().ok()?;
    check_id(id).ok()?;
    check_sender(sender).ok()?;
    Some((created, id.to_string(), sender.to_string()))
}

/// Make the rename durable. Best effort: a directory that cannot be opened for sync is not a failed delivery.
fn sync_dir(dir: &Path) {
    if let Ok(file) = File::open(dir) {
        let _ = file.sync_all();
    }
}

/// Read a message file: a regular file (not a link, a pipe or a device, which could point anywhere or block the reader
/// while it holds the inbox lock) of at most [`MAX_MESSAGE_BYTES`].
fn read_message_file(path: &Path) -> Result<Vec<u8>, Error> {
    use std::io::Read;
    let meta = fs::symlink_metadata(path).map_err(io("reading", path))?;
    if !meta.file_type().is_file() {
        return Err(Error::BadPath {
            path: path.to_path_buf(),
        });
    }
    if meta.len() > MAX_MESSAGE_BYTES as u64 {
        return Err(Error::TooLarge);
    }
    // `O_NOFOLLOW` and `O_NONBLOCK` so that a file swapped for a link or a pipe after the check is still not followed
    // or waited for.
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(io("reading", path))?;
    let mut bytes = Vec::new();
    file.take(MAX_MESSAGE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(io("reading", path))?;
    if bytes.len() > MAX_MESSAGE_BYTES {
        return Err(Error::TooLarge);
    }
    Ok(bytes)
}

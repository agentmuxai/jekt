use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use crate::error::{io, Error};
use crate::{Home, MAX_MESSAGE_BYTES};

/// A message in the inbox.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stored {
    /// The message id.
    pub id: String,
    /// When the sender made it, as the file name records it.
    pub created: i64,
    /// Where it is now: `new` (not read yet) or `cur` (read).
    pub read: bool,
    pub path: PathBuf,
}

/// The inbox: `inbox/tmp`, `inbox/new` and `inbox/cur`. A message is written under `tmp` and moved by rename into
/// `new`, so a reader never sees half a file; `read` moves it to `cur`. A lock file serialises the steps that look
/// before they move, so two writers of one id cannot both win.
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

    /// Store `wire` (the bytes of one message) as `<created>-<id>.json` in `new`. A repeat of an id that is in `new` or
    /// in `cur` is [`Error::Duplicate`] and changes nothing.
    pub fn deliver(&self, created: i64, id: &str, wire: &[u8]) -> Result<Stored, Error> {
        check_id(id)?;
        if created < 0 {
            return Err(Error::BadTime);
        }
        if wire.len() > MAX_MESSAGE_BYTES {
            return Err(Error::TooLarge);
        }
        let name = file_name(created, id);
        let _lock = self.lock()?;
        if self.find_path(id)?.is_some() {
            return Err(Error::Duplicate);
        }
        let tmp = self
            .dir
            .join("tmp")
            .join(format!("{name}.{}", std::process::id()));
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
            created,
            read: false,
            path: new,
        })
    }

    /// Every message, oldest first (by the time in the file name, then by id); `new` and `cur` together.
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
                if let Some((created, id)) = parse_name(&name) {
                    all.push(Stored {
                        id,
                        created,
                        read,
                        path: entry.path(),
                    });
                }
            }
        }
        all.sort_by(|a, b| (a.created, &a.id).cmp(&(b.created, &b.id)));
        Ok(all)
    }

    /// The message `id`, if the inbox has it.
    pub fn find(&self, id: &str) -> Result<Option<Stored>, Error> {
        check_id(id)?;
        let _lock = self.lock()?;
        Ok(self.find_path(id)?.map(|(path, read)| {
            let created = path
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(parse_name)
                .map_or(0, |(c, _)| c);
            Stored {
                id: id.to_string(),
                created,
                read,
                path,
            }
        }))
    }

    /// The bytes of message `id`. It stays where it is.
    pub fn bytes(&self, id: &str) -> Result<Vec<u8>, Error> {
        check_id(id)?;
        // Looked up and read under one lock: a `mark_read` in between would move the file away from the path found.
        let _lock = self.lock()?;
        let (path, _) = self.find_path(id)?.ok_or(Error::NotFound)?;
        fs::read(&path).map_err(io("reading", &path))
    }

    /// Move message `id` from `new` to `cur`. A message already in `cur` stays there.
    pub fn mark_read(&self, id: &str) -> Result<(), Error> {
        check_id(id)?;
        let _lock = self.lock()?;
        let (path, read) = self.find_path(id)?.ok_or(Error::NotFound)?;
        if read {
            return Ok(());
        }
        let name = path
            .file_name()
            .expect("a stored message has a file name")
            .to_owned();
        let to = self.dir.join("cur").join(name);
        fs::rename(&path, &to).map_err(io("renaming to", &to))
    }

    fn find_path(&self, id: &str) -> Result<Option<(PathBuf, bool)>, Error> {
        for (sub, read) in [("new", false), ("cur", true)] {
            let dir = self.dir.join(sub);
            for entry in fs::read_dir(&dir).map_err(io("listing", &dir))? {
                let entry = entry.map_err(io("listing", &dir))?;
                if let Some((_, found)) = entry.file_name().to_str().and_then(parse_name) {
                    if found == id {
                        return Ok(Some((entry.path(), read)));
                    }
                }
            }
        }
        Ok(None)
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

fn file_name(created: i64, id: &str) -> String {
    format!("{created}-{id}.json")
}

/// `<created>-<id>.json` back into its parts; `None` for any other name (a stray file is not a message).
fn parse_name(name: &str) -> Option<(i64, String)> {
    let stem = name.strip_suffix(".json")?;
    let (created, id) = stem.split_once('-')?;
    let created: i64 = created.parse().ok()?;
    check_id(id).ok()?;
    Some((created, id.to_string()))
}

/// Make the rename durable. Best effort: a directory that cannot be opened for sync is not a failed delivery.
fn sync_dir(dir: &Path) {
    if let Ok(file) = File::open(dir) {
        let _ = file.sync_all();
    }
}

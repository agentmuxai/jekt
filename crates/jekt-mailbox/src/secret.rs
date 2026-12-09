use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use crate::error::{io, Error};
use crate::home::check_mode;

/// Write a secret (a key seed, the notice key) to `path` so that only its owner can read it, and never half written:
/// the bytes go to a new file made 0600, are synced, and are renamed over `path`.
pub fn write_secret(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    let bad = || Error::BadPath {
        path: path.to_path_buf(),
    };
    let dir = path.parent().ok_or_else(bad)?;
    let name = path.file_name().and_then(|n| n.to_str()).ok_or_else(bad)?;
    let tmp = dir.join(format!(".{name}.{}.tmp", unique()));
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(io("creating", &tmp))?;
        file.write_all(bytes).map_err(io("writing", &tmp))?;
        file.sync_all().map_err(io("syncing", &tmp))?;
        fs::rename(&tmp, path).map_err(io("renaming to", path))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Read a secret, after checking that it is a regular file nobody but its owner can reach.
pub fn read_secret(path: &Path) -> Result<Vec<u8>, Error> {
    let meta = fs::symlink_metadata(path).map_err(io("reading", path))?;
    if !meta.is_file() {
        return Err(Error::Io {
            what: "not a regular file:",
            path: path.to_path_buf(),
            source: std::io::Error::from(std::io::ErrorKind::InvalidInput),
        });
    }
    check_mode(path, meta.mode(), 0o077)?;
    if meta.len() > MAX_SECRET_BYTES {
        return Err(Error::TooLarge);
    }
    fs::read(path).map_err(io("reading", path))
}

/// The most a secret or small profile file (a key, a certificate, a peer, a target) can hold.
const MAX_SECRET_BYTES: u64 = 1024 * 1024;

/// Make a secret file that is not there yet: like [`write_secret`], but an existing file is [`Error::Exists`] and is
/// left as it is (the new file is linked into place, which fails rather than replaces).
pub fn create_secret(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    let bad = || Error::BadPath {
        path: path.to_path_buf(),
    };
    let dir = path.parent().ok_or_else(bad)?;
    let name = path.file_name().and_then(|n| n.to_str()).ok_or_else(bad)?;
    let tmp = dir.join(format!(".{name}.{}.new", unique()));
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(io("creating", &tmp))?;
        file.write_all(bytes).map_err(io("writing", &tmp))?;
        file.sync_all().map_err(io("syncing", &tmp))?;
        match fs::hard_link(&tmp, path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(Error::Exists {
                path: path.to_path_buf(),
            }),
            Err(e) => Err(io("linking", path)(e)),
        }
    })();
    let _ = fs::remove_file(&tmp);
    result
}

/// An exclusive lock on `dir/.lock`, held until the returned file is dropped: the steps that make an identity look
/// before they write, so two `keygen` runs at one moment cannot both make it.
pub(crate) fn lock_dir(dir: &Path) -> Result<std::fs::File, Error> {
    let path = dir.join(".lock");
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

/// A string no other call in this process, and no other process alive now, has made: the process id and a counter. A
/// temporary file named with only the process id is shared by the threads of one process.
pub(crate) fn unique() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    format!(
        "{}-{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    )
}

use std::fs::File;
use std::io::Read;

use crate::error::{io, Error};

/// `N` bytes from the operating system's random source (`/dev/urandom`).
pub fn random_bytes<const N: usize>() -> Result<[u8; N], Error> {
    let path = std::path::Path::new("/dev/urandom");
    let mut bytes = [0u8; N];
    File::open(path)
        .and_then(|mut f| f.read_exact(&mut bytes))
        .map_err(io("reading", path))?;
    Ok(bytes)
}

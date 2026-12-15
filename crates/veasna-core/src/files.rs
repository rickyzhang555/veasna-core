//! Files of any size, a part at a time (PROTOCOL §5, §5.3).
//!
//! An app reads a picked file with [`seal_file`] and opens a received one with [`open_file`]: each
//! holds at most one 32 MiB part in memory, and neither needs the engine lock for the encryption,
//! so a big file never holds up messages. The engine only stores each sealed part
//! ([`crate::Core::store_own_blob`]) and then sends the message ([`crate::Core::send_sealed_file`]).

use crate::{Error, Result};
use std::io::{Read, Write};
use veasna_proto::blob;
use zeroize::Zeroizing;

/// Largest file: 4096 parts of 32 MiB (128 GiB).
pub const MAX_FILE: u64 = blob::PART_PLAIN as u64 * blob::MAX_PARTS as u64;

/// A file encrypted and stored part by part, ready to send.
pub struct SealedFile {
    pub(crate) key: Zeroizing<[u8; 32]>,
    /// Part 0 first; one entry for a file up to 32 MiB.
    pub(crate) shas: Vec<String>,
    pub(crate) size: u64,
}

impl SealedFile {
    /// The file's size in bytes.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// The hashes of its blobs, part 0 first.
    pub fn blobs(&self) -> &[String] {
        &self.shas
    }
}

/// Reads exactly `size` bytes from `read` and encrypts them: one blob under a fresh file key up to
/// 32 MiB, else 32 MiB parts, part `i` under `part_key(file_key, i)` (§5.3). Hands each sealed
/// blob to `put` (its hash, its bytes) as soon as it is made, so only one part is in memory.
/// `progress(done, size)` is told after each part.
pub fn seal_file(
    read: &mut dyn Read,
    size: u64,
    mut put: impl FnMut(&str, &[u8]) -> Result<()>,
    mut progress: impl FnMut(u64, u64),
) -> Result<SealedFile> {
    if size > MAX_FILE {
        return Err(Error::Invalid("file is too big (at most 128 GiB)"));
    }
    let key = blob::new_file_key();
    let mut shas = Vec::new();
    let one = size <= blob::PART_PLAIN as u64;
    let mut done = 0u64;
    let mut i = 0u32;
    loop {
        let n = (size - done).min(blob::PART_PLAIN as u64) as usize;
        let mut plain = Zeroizing::new(vec![0u8; n]);
        read.read_exact(&mut plain).map_err(|_| Error::Invalid("the file could not be read to the end"))?;
        let data =
            if one { blob::encrypt(&plain, &key)? } else { blob::encrypt(&plain, &blob::part_key(&key, i))? };
        drop(plain);
        let sha = hex::encode(blob::address(&data));
        put(&sha, &data)?;
        shas.push(sha);
        done += n as u64;
        i += 1;
        progress(done, size);
        if done >= size {
            break;
        }
    }
    Ok(SealedFile { key, shas, size })
}

/// What opening a message's file needs: its key, its blobs in order and its size.
pub struct FilePlan {
    pub(crate) key: Zeroizing<[u8; 32]>,
    pub(crate) parts: Vec<String>,
    pub(crate) size: u64,
}

impl FilePlan {
    /// The file's size in bytes.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// The hashes of its blobs, part 0 first.
    pub fn blobs(&self) -> &[String] {
        &self.parts
    }
}

/// Decrypts a file part by part into `out`, fetching each blob with `get` (None: not here yet).
/// Checks each part's size and the total, so a short, long or reordered file is refused. Returns
/// the bytes written.
pub fn open_file(
    plan: &FilePlan,
    mut get: impl FnMut(&str) -> Result<Option<Vec<u8>>>,
    out: &mut dyn Write,
) -> Result<u64> {
    let last = plan.parts.len().saturating_sub(1);
    let mut written = 0u64;
    for (i, sha) in plan.parts.iter().enumerate() {
        let data = get(sha)?.ok_or(Error::Invalid("the file has not arrived yet"))?;
        let plain = if plan.parts.len() == 1 {
            blob::decrypt(&data, &plan.key)?
        } else {
            let p = blob::decrypt(&data, &blob::part_key(&plan.key, i as u32))?;
            if (i < last && p.len() != blob::PART_PLAIN) || (i == last && p.is_empty()) {
                return Err(Error::Invalid("a part of the file has the wrong size"));
            }
            p
        };
        out.write_all(&plain).map_err(|_| Error::Invalid("the file could not be written"))?;
        written += plain.len() as u64;
    }
    if plan.parts.len() > 1 && written != plan.size {
        return Err(Error::Invalid("the file has the wrong size"));
    }
    out.flush().map_err(|_| Error::Invalid("the file could not be written"))?;
    Ok(written)
}

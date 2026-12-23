//! Attachments: chunked, deterministic file encryption. PROTOCOL §5.

use crate::util::u64_at;
use crate::{Error, Result, sha256};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

/// Magic of a blob.
pub const BLOB_MAGIC: &[u8; 4] = b"ICBL";
/// Plaintext bytes per chunk.
pub const CHUNK: usize = 65_536;
/// Largest blob, in bytes (PROTOCOL §11).
pub const MAX_BLOB: usize = 64 * 1024 * 1024;
/// Plaintext bytes per part of a big file; a file up to this size is one blob (PROTOCOL §5.3).
pub const PART_PLAIN: usize = 32 * 1024 * 1024;
/// Most parts in one file (PROTOCOL §5.3).
pub const MAX_PARTS: usize = 4096;
const TAG: usize = 16;
const HEADER: usize = 12;

/// The key of part `i` of a big file (PROTOCOL §5.3):
/// `HKDF-SHA256(ikm = file_key, salt = none, info = "imcloud-blob-part-v1" ‖ u32(i))`.
pub fn part_key(file_key: &[u8; 32], i: u32) -> Zeroizing<[u8; 32]> {
    let mut info = Vec::with_capacity(24);
    info.extend_from_slice(b"imcloud-blob-part-v1");
    info.extend_from_slice(&i.to_be_bytes());
    let mut k = Zeroizing::new([0u8; 32]);
    // 32 bytes is always a valid HKDF-SHA256 output length.
    let _ = hkdf::Hkdf::<sha2::Sha256>::new(None, file_key).expand(&info, k.as_mut());
    k
}

/// How many parts a file of `size` bytes has: 1 up to [`PART_PLAIN`] (one blob under the file key,
/// no `parts`), else one per started 32 MiB.
pub fn part_count(size: u64) -> u64 {
    if size <= PART_PLAIN as u64 { 1 } else { size.div_ceil(PART_PLAIN as u64) }
}

/// A fresh random file key.
pub fn new_file_key() -> Zeroizing<[u8; 32]> {
    let mut k = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(k.as_mut());
    k
}

fn chunk_count(total: u64) -> u64 {
    total.div_ceil(CHUNK as u64).max(1)
}

/// The size of the blob for a plaintext of `total` bytes.
pub fn blob_len(total: u64) -> u64 {
    HEADER as u64 + total + TAG as u64 * chunk_count(total)
}

fn nonce(i: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&i.to_be_bytes());
    n
}

fn aad(total: u64, i: u64, last: bool) -> Vec<u8> {
    let mut a = Vec::with_capacity(33);
    a.extend_from_slice(b"imcloud-blob-v1\0");
    a.extend_from_slice(&total.to_be_bytes());
    a.extend_from_slice(&i.to_be_bytes());
    a.push(u8::from(last));
    a
}

/// Encrypts a file into a blob. The same file and key always give the same blob.
pub fn encrypt(plain: &[u8], file_key: &[u8; 32]) -> Result<Vec<u8>> {
    let total = plain.len() as u64;
    if blob_len(total) > MAX_BLOB as u64 {
        return Err(Error::TooLarge);
    }
    let cipher = ChaCha20Poly1305::new(Key::from_slice(file_key));
    let n = chunk_count(total);
    let mut out = Vec::with_capacity(blob_len(total) as usize);
    out.extend_from_slice(BLOB_MAGIC);
    out.extend_from_slice(&total.to_be_bytes());
    for i in 0..n {
        let start = (i as usize) * CHUNK;
        let end = (start + CHUNK).min(plain.len());
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce(i)),
                Payload { msg: &plain[start..end], aad: &aad(total, i, i == n - 1) },
            )
            .map_err(|_| Error::DecryptFailed)?;
        out.extend_from_slice(&ct);
    }
    Ok(out)
}

/// Decrypts a blob. Fails on any change to the bytes, including truncation.
pub fn decrypt(blob: &[u8], file_key: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>> {
    if blob.len() < HEADER + TAG || blob.len() > MAX_BLOB {
        return Err(Error::WrongLength);
    }
    if &blob[..4] != BLOB_MAGIC {
        return Err(Error::WrongMagic);
    }
    let total = u64_at(blob, 4);
    if total > MAX_BLOB as u64 || blob_len(total) != blob.len() as u64 {
        return Err(Error::WrongLength);
    }
    let cipher = ChaCha20Poly1305::new(Key::from_slice(file_key));
    let n = chunk_count(total);
    let mut out = Zeroizing::new(Vec::with_capacity(total as usize));
    let mut at = HEADER;
    for i in 0..n {
        let plain_len = if i == n - 1 { total as usize - (i as usize) * CHUNK } else { CHUNK };
        let ct = &blob[at..at + plain_len + TAG];
        let pt = cipher
            .decrypt(Nonce::from_slice(&nonce(i)), Payload { msg: ct, aad: &aad(total, i, i == n - 1) })
            .map_err(|_| Error::DecryptFailed)?;
        out.extend_from_slice(&pt);
        at += plain_len + TAG;
    }
    Ok(out)
}

/// The plaintext length of a blob, read from its 12-byte header. None when the header is not a
/// blob's.
pub fn total_of(header: &[u8]) -> Option<u64> {
    if header.len() < HEADER || &header[..4] != BLOB_MAGIC {
        return None;
    }
    let total = u64_at(header, 4);
    (blob_len(total) <= MAX_BLOB as u64).then_some(total)
}

/// Where chunk `i` of a blob of `total` plaintext bytes is: its sealed bytes' offset in the blob,
/// and their length (plaintext + 16). None past the last chunk. PROTOCOL §5.5.
pub fn chunk_span(total: u64, i: u64) -> Option<(u64, usize)> {
    let n = chunk_count(total);
    if i >= n {
        return None;
    }
    let plain = if i == n - 1 { (total - i * CHUNK as u64) as usize } else { CHUNK };
    Some((HEADER as u64 + i * (CHUNK + TAG) as u64, plain + TAG))
}

/// Opens chunk `i` of a blob on its own, before the rest has arrived (PROTOCOL §5.5). `sealed` is
/// exactly the bytes [`chunk_span`] names. The blob is kept only once its whole hash is checked.
pub fn decrypt_chunk(sealed: &[u8], file_key: &[u8; 32], total: u64, i: u64) -> Result<Zeroizing<Vec<u8>>> {
    let (_, len) = chunk_span(total, i).ok_or(Error::WrongLength)?;
    if sealed.len() != len {
        return Err(Error::WrongLength);
    }
    let last = i == chunk_count(total) - 1;
    ChaCha20Poly1305::new(Key::from_slice(file_key))
        .decrypt(Nonce::from_slice(&nonce(i)), Payload { msg: sealed, aad: &aad(total, i, last) })
        .map(Zeroizing::new)
        .map_err(|_| Error::DecryptFailed)
}

/// The address of a blob: `H(blob)`.
pub fn address(blob: &[u8]) -> [u8; 32] {
    sha256(&[blob])
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn each_chunk_opens_on_its_own() {
        let plain: Vec<u8> = (0..(CHUNK * 2 + 300)).map(|i| (i % 251) as u8).collect();
        let key = [9u8; 32];
        let blob = encrypt(&plain, &key).unwrap();
        let total = total_of(&blob[..12]).unwrap();
        assert_eq!(total, plain.len() as u64);
        let mut back = Vec::new();
        let mut i = 0;
        while let Some((at, len)) = chunk_span(total, i) {
            let sealed = &blob[at as usize..at as usize + len];
            back.extend_from_slice(&decrypt_chunk(sealed, &key, total, i).unwrap());
            i += 1;
        }
        assert_eq!((i, back), (3, plain));
        // A chunk read at the wrong index, or with a changed byte, does not open.
        let (at, len) = chunk_span(total, 0).unwrap();
        let first = &blob[at as usize..at as usize + len];
        assert!(decrypt_chunk(first, &key, total, 1).is_err());
        let mut bent = first.to_vec();
        bent[3] ^= 1;
        assert!(decrypt_chunk(&bent, &key, total, 0).is_err());
        // The last chunk carries `final`: the first chunk can't pass for the last of a shorter blob.
        assert!(decrypt_chunk(first, &key, CHUNK as u64, 0).is_err());
        assert_eq!(total_of(b"ICBL"), None);
        assert_eq!(chunk_span(0, 0), Some((12, 16)));
    }
}

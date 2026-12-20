//! Blobs on their way in, readable before they are whole (PROTOCOL §5.5). While a blob frame
//! arrives its bytes collect here instead of in a private buffer, so a player can open the chunks
//! that are already in; when the frame ends the bytes move out, their hash is checked and the blob
//! is stored as before. Nothing here is kept on disk or checked against its hash: a reader only
//! ever gets chunks that open under the file's key.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// The blob bytes received so far, after the frame's 64-character hash.
#[derive(Default)]
pub struct Partial {
    bytes: Mutex<Vec<u8>>,
}

impl Partial {
    /// Bytes `start..start + len`, when they have all arrived.
    pub fn read(&self, start: usize, len: usize) -> Option<Vec<u8>> {
        let b = self.bytes.lock().unwrap_or_else(|p| p.into_inner());
        b.get(start..start.checked_add(len)?).map(<[u8]>::to_vec)
    }

    fn push(&self, more: &[u8]) {
        self.bytes.lock().unwrap_or_else(|p| p.into_inner()).extend_from_slice(more);
    }
}

/// Every blob arriving now, by its hash (lowercase hex). Parts asked for first come before the
/// others in the next `need` (§5.5).
#[derive(Default)]
pub struct Partials {
    open: Mutex<HashMap<String, Arc<Partial>>>,
    first: Mutex<Vec<String>>,
}

impl Partials {
    /// The blob with this hash, if it is arriving now.
    pub fn get(&self, sha: &str) -> Option<Arc<Partial>> {
        self.open.lock().unwrap_or_else(|p| p.into_inner()).get(sha).cloned()
    }

    /// Starts collecting a blob of `len` bytes. The bytes leave with [`Incoming::finish`], or
    /// are dropped when the frame is cut off.
    pub fn start(self: &Arc<Self>, sha: &str, len: usize) -> Incoming {
        let p = Arc::new(Partial { bytes: Mutex::new(Vec::with_capacity(len)) });
        self.open.lock().unwrap_or_else(|p| p.into_inner()).insert(sha.to_string(), p.clone());
        self.first.lock().unwrap_or_else(|p| p.into_inner()).retain(|s| s != sha);
        Incoming { all: self.clone(), sha: sha.to_string(), p }
    }

    /// Asks for this blob before the others the next time a `need` is written (a seek, §5.5).
    pub fn want_first(&self, sha: &str) {
        let mut f = self.first.lock().unwrap_or_else(|p| p.into_inner());
        if !f.iter().any(|s| s == sha) {
            // A handful is plenty: only the newest seeks matter.
            if f.len() >= 8 {
                f.remove(0);
            }
            f.push(sha.to_string());
        }
    }

    /// Puts the blobs asked for first at the front of `wanted`, newest seek first, keeping the
    /// order of the rest.
    pub fn order(&self, wanted: &mut [String]) {
        let f = self.first.lock().unwrap_or_else(|p| p.into_inner());
        let rank = |s: &String| f.iter().rposition(|x| x == s).map_or(usize::MAX, |i| f.len() - 1 - i);
        wanted.sort_by_key(rank);
    }
}

/// One blob arriving: its bytes are readable through [`Partials::get`] until it ends.
pub struct Incoming {
    all: Arc<Partials>,
    sha: String,
    p: Arc<Partial>,
}

impl Incoming {
    /// Adds the bytes that just came in.
    pub fn push(&self, more: &[u8]) {
        self.p.push(more);
    }

    /// The whole blob, once its last byte came in.
    pub fn finish(self) -> Vec<u8> {
        std::mem::take(&mut *self.p.bytes.lock().unwrap_or_else(|p| p.into_inner()))
    }
}

impl Drop for Incoming {
    fn drop(&mut self) {
        self.all.open.lock().unwrap_or_else(|p| p.into_inner()).remove(&self.sha);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn bytes_are_readable_while_they_arrive_and_gone_after() {
        let all = Arc::new(Partials::default());
        let inc = all.start("ab", 10);
        inc.push(b"hello");
        let p = all.get("ab").unwrap();
        assert_eq!(p.read(1, 3), Some(b"ell".to_vec()));
        assert_eq!(p.read(3, 5), None, "not all here yet");
        inc.push(b" there");
        assert_eq!(p.read(3, 5), Some(b"lo th".to_vec()));
        assert_eq!(inc.finish(), b"hello there");
        assert!(all.get("ab").is_none());
    }

    #[test]
    fn a_seek_puts_its_part_first() {
        let all = Partials::default();
        let mut wanted: Vec<String> = ["p0", "p1", "p2", "p3"].map(String::from).to_vec();
        all.want_first("p2");
        all.want_first("p3");
        all.order(&mut wanted);
        assert_eq!(wanted, ["p3", "p2", "p0", "p1"]);
    }
}

//! Albums: two or more photos or videos one person sent one after another show as one grid. There is
//! no album id on the wire; every app works the albums out from the messages it has, the same way
//! (PROTOCOL §5.2), so they work on every route and for pictures sent by older apps.

use crate::Message;

/// Pictures sent further apart than this start a new album.
pub const ALBUM_GAP_MS: i64 = 60_000;
/// The most items in one album; the next one starts another.
pub const ALBUM_MAX: usize = 10;

fn is_media(m: &Message) -> bool {
    !m.deleted
        && m.voice.is_none()
        && m.file
            .as_ref()
            .is_some_and(|f| f.mime_type.starts_with("image/") || f.mime_type.starts_with("video/"))
}

/// Sets `album_id` (the `id` of the album's first item) on every item of an album, 0 elsewhere.
/// `msgs` is in chat order, oldest first.
pub fn mark_albums(msgs: &mut [Message]) {
    for m in msgs.iter_mut() {
        m.album_id = 0;
    }
    let mut i = 0;
    while i < msgs.len() {
        if !is_media(&msgs[i]) {
            i += 1;
            continue;
        }
        let mut end = i + 1;
        while end < msgs.len() && end - i < ALBUM_MAX {
            let (prev, next) = (&msgs[end - 1], &msgs[end]);
            let joins = is_media(next)
                && next.sender_hex == prev.sender_hex
                && next.hlc_ms - prev.hlc_ms <= ALBUM_GAP_MS
                && next.text.trim().is_empty()
                && next.reply_to_id.is_none();
            if !joins {
                break;
            }
            end += 1;
        }
        if end - i >= 2 {
            let first = msgs[i].id;
            for m in &mut msgs[i..end] {
                m.album_id = first;
            }
        }
        i = end;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FileInfo;

    fn msg(id: i64, at_s: i64, mime: &str, text: &str, from: &str) -> Message {
        Message {
            id,
            env_id: String::new(),
            random_id: id,
            outgoing: false,
            hlc_ms: at_s * 1000,
            text: text.into(),
            reply_to_id: None,
            edited: false,
            deleted: false,
            delivered: false,
            read: false,
            reactions: Vec::new(),
            file: (!mime.is_empty()).then(|| FileInfo {
                file_name: "f".into(),
                mime_type: mime.into(),
                size: 1,
                sha256_hex: String::new(),
                available: true,
                multi_part: false,
                parts_here: 1,
                parts_total: 1,
                preview: None,
            }),
            voice: None,
            listened: false,
            sender_hex: from.into(),
            sender_name: String::new(),
            album_id: 0,
            sticker: None,
        }
    }

    fn ids(m: &[Message]) -> Vec<i64> {
        m.iter().map(|m| m.album_id).collect()
    }

    #[test]
    fn photos_sent_together_make_an_album() {
        let mut m = vec![
            msg(1, 0, "image/jpeg", "Siem Reap", "a"),
            msg(2, 5, "image/png", "", "a"),
            msg(3, 9, "video/mp4", "", "a"),
            msg(4, 10, "", "nice!", "b"),
            msg(5, 11, "image/jpeg", "", "b"),
        ];
        mark_albums(&mut m);
        assert_eq!(ids(&m), vec![1, 1, 1, 0, 0], "a single photo is no album");
    }

    #[test]
    fn a_caption_a_gap_another_sender_or_eleven_items_start_anew() {
        let mut m = vec![
            msg(1, 0, "image/jpeg", "", "a"),
            msg(2, 1, "image/jpeg", "second caption", "a"),
            msg(3, 2, "image/jpeg", "", "a"),
            msg(4, 100, "image/jpeg", "", "a"),
            msg(5, 101, "image/jpeg", "", "b"),
            msg(6, 102, "application/pdf", "", "b"),
        ];
        mark_albums(&mut m);
        assert_eq!(ids(&m), vec![0, 2, 2, 0, 0, 0]);

        let mut many: Vec<Message> = (1..=12).map(|i| msg(i, i, "image/jpeg", "", "a")).collect();
        mark_albums(&mut many);
        assert!(many[..10].iter().all(|m| m.album_id == 1));
        assert!(many[10..].iter().all(|m| m.album_id == 11));
    }
}

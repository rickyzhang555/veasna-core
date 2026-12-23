//! Making a sticker file from a picture (PROTOCOL §5.6.3): the in-app sticker maker for P2P packs.
//!
//! Any PNG, JPEG, GIF (first frame) or WebP picture becomes a static WebP whose long side is 512
//! pixels, transparency kept, at most 256 KiB: the quality steps down until it fits.

use image::{DynamicImage, GenericImageView as _, ImageReader, imageops::FilterType};
use std::io::Cursor;

use crate::stickers::MAX_FILE;
use veasna_proto::sticker::SIDE;

/// Largest picture accepted (before it is made smaller).
pub const MAX_SOURCE_BYTES: usize = 20 * 1024 * 1024;
/// Largest side of a picture accepted.
const MAX_SOURCE_SIDE: u32 = 8192;

/// A finished sticker file and its size in pixels.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MadeSticker {
    pub webp: Vec<u8>,
    pub w: u32,
    pub h: u32,
}

/// Turns a picture into a sticker file. Errors are plain sentences for the person.
pub fn make_sticker(data: &[u8]) -> Result<MadeSticker, String> {
    if data.is_empty() || data.len() > MAX_SOURCE_BYTES {
        return Err("That picture is too big. Pick one under 20 MB.".into());
    }
    let reader = ImageReader::new(Cursor::new(data))
        .with_guessed_format()
        .map_err(|_| "That file isn't a picture the app can read.".to_string())?;
    let (sw, sh) =
        reader.into_dimensions().map_err(|_| "That file isn't a picture the app can read.".to_string())?;
    if sw == 0 || sh == 0 || sw > MAX_SOURCE_SIDE || sh > MAX_SOURCE_SIDE {
        return Err("That picture is too large to use.".into());
    }
    let img = ImageReader::new(Cursor::new(data))
        .with_guessed_format()
        .ok()
        .and_then(|r| r.decode().ok())
        .ok_or_else(|| "That file isn't a picture the app can read.".to_string())?;
    let (w, h) = fit(img.dimensions());
    let small = if (w, h) == img.dimensions() { img } else { img.resize_exact(w, h, FilterType::Lanczos3) };
    encode(&small, w, h)
}

/// The picture's size with its long side at 512.
fn fit((w, h): (u32, u32)) -> (u32, u32) {
    if w >= h {
        (SIDE, ((u64::from(h) * u64::from(SIDE) + u64::from(w) / 2) / u64::from(w)).max(1) as u32)
    } else {
        (((u64::from(w) * u64::from(SIDE) + u64::from(h) / 2) / u64::from(h)).max(1) as u32, SIDE)
    }
}

fn encode(img: &DynamicImage, w: u32, h: u32) -> Result<MadeSticker, String> {
    let rgba = img.to_rgba8();
    for q in [85.0f32, 75.0, 65.0, 50.0, 35.0, 20.0] {
        let out = webp::Encoder::from_rgba(rgba.as_raw(), w, h).encode(q);
        if out.len() as u64 <= MAX_FILE {
            return Ok(MadeSticker { webp: out.to_vec(), w, h });
        }
    }
    Err("That picture has too much detail to make a sticker. Try a simpler one.".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use veasna_proto::sticker::webp_info;

    fn png(w: u32, h: u32) -> Vec<u8> {
        let img =
            image::RgbaImage::from_fn(w, h, |x, y| image::Rgba([(x % 256) as u8, (y % 256) as u8, 90, 200]));
        let mut out = Cursor::new(Vec::new());
        DynamicImage::ImageRgba8(img).write_to(&mut out, image::ImageFormat::Png).expect("png");
        out.into_inner()
    }

    #[test]
    fn a_picture_becomes_a_512_static_webp_under_the_limit() {
        let m = make_sticker(&png(1000, 600)).expect("made");
        assert_eq!((m.w, m.h), (512, 307));
        assert!(m.webp.len() as u64 <= MAX_FILE);
        let info = webp_info(&m.webp).expect("webp");
        assert_eq!((info.w, info.h, info.animated), (512, 307, false));

        let tall = make_sticker(&png(100, 400)).expect("made");
        assert_eq!((tall.w, tall.h), (128, 512));
        assert!(make_sticker(b"not a picture").is_err());
    }
}

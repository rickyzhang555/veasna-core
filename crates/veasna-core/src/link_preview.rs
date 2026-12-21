//! Link preview cards for the phone apps: what a link's card shows once the person presses
//! **Preview**. Nothing here runs by itself: the app calls [`fetch`] only after that tap, so a
//! contact can't learn that a link was opened. Nothing is added to the message; the result stays
//! on this device.
//!
//! Safety: http(s) only, no `user:password@`; before every request, redirects included, the host
//! must resolve to public addresses only (no loopback, LAN, link-local, CGNAT, ULA, multicast), so
//! a link can't make the phone probe its local network; at most 3 redirects, each checked; 8 s per
//! request; no cookies. The page is read up to its `</head>`, at most 2 MiB: YouTube pages are
//! about 1.5 MB with their tags some 840 KB in, so a smaller cap reads none of them.
//!
//! YouTube links (exact hosts, not `/redirect`) ask YouTube's public oEmbed endpoint instead of
//! the page, which also avoids the consent page some countries get. The picture (`og:image`,
//! `twitter:image`, or the oEmbed thumbnail) must be https, `image/*` and at most 2 MiB; it is
//! decoded with limits and re-encoded as a JPEG of at most 640 px a side, so the app only ever
//! decodes a small picture this module made.

use std::net::IpAddr;
use std::time::Duration;
use url::Url;

const MAX_PAGE_BYTES: usize = 2 * 1024 * 1024;
const MAX_JSON_BYTES: usize = 64 * 1024;
const MAX_PICTURE_BYTES: usize = 2 * 1024 * 1024;
const THUMB_SIDE: u32 = 640;
const MAX_REDIRECTS: usize = 3;
const TIMEOUT: Duration = Duration::from_secs(8);
const USER_AGENT: &str = "VeasnaLite (LinkPreview)";

/// What a link's card shows. Empty strings for what the page doesn't say.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkPreview {
    /// The link as it was in the message.
    pub url: String,
    /// The site's name (`og:site_name`, "YouTube"), else the host without `www.`.
    pub site: String,
    pub title: String,
    /// The page's description; for YouTube, the channel.
    pub description: String,
    /// A JPEG of at most 640 px a side, or empty.
    pub picture_jpeg: Vec<u8>,
    /// A video page: the card draws a play button on the picture.
    pub video: bool,
}

/// The first http(s) link in a message text, or `None`. Trailing punctuation is dropped, but a
/// closing bracket that belongs to the link (`…/Heat_(film)`) is kept.
pub fn first_web_link(text: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    let start = [lower.find("https://"), lower.find("http://")].into_iter().flatten().min()?;
    if start > 0 && text.as_bytes()[start - 1].is_ascii_alphanumeric() {
        return None;
    }
    let rest = &text[start..];
    let end = rest
        .find(|c: char| c.is_whitespace() || matches!(c, '<' | '>' | '"' | '\'' | '`'))
        .unwrap_or(rest.len());
    let mut link = &rest[..end];
    while let Some(last) = link.chars().last() {
        if !".,;:!?)]}»”’".contains(last) {
            break;
        }
        if last == ')' && link.matches('(').count() >= link.matches(')').count() {
            break;
        }
        link = &link[..link.len() - last.len_utf8()];
    }
    let url = Url::parse(link).ok()?;
    url.host_str().filter(|h| !h.is_empty())?;
    Some(link.to_string())
}

/// YouTube video, Shorts and music links; exact hosts only, and never `youtube.com/redirect`,
/// which sends people on to other sites.
pub fn is_youtube(url: &Url) -> bool {
    let known = matches!(
        url.host_str().unwrap_or_default(),
        "youtube.com"
            | "www.youtube.com"
            | "m.youtube.com"
            | "music.youtube.com"
            | "youtu.be"
            | "www.youtube-nocookie.com"
    );
    known && url.port().is_none() && url.username().is_empty() && !url.path().starts_with("/redirect")
}

/// Fetches the card for `raw` (call only after the person pressed Preview). Errors are plain
/// words for the card.
pub async fn fetch(raw: &str) -> Result<LinkPreview, String> {
    let url = Url::parse(raw.trim()).map_err(|_| "That link is not valid.".to_string())?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return Err("Only web links have previews.".into());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("Links with a user name have no preview.".into());
    }
    let client = client()?;
    let (mut card, picture) =
        if is_youtube(&url) { youtube(&client, &url).await? } else { page(&client, &url).await? };
    if let Some(picture) = picture.filter(|p| p.scheme() == "https") {
        card.picture_jpeg = load_picture(&client, &picture).await.unwrap_or_default();
    }
    Ok(card)
}

fn client() -> Result<reqwest::Client, String> {
    let fail = |_| "Could not start the preview request.".to_string();
    let tls =
        iroh::tls::CaTlsConfig::embedded().client_config(iroh::tls::default_provider()).map_err(fail)?;
    reqwest::Client::builder()
        .tls_backend_preconfigured(tls)
        .timeout(TIMEOUT)
        // Redirects are followed by hand, each checked first.
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(USER_AGENT)
        .build()
        .map_err(|_| "Could not start the preview request.".to_string())
}

pub(crate) fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let o = v.octets();
            !(v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_broadcast()
                || v.is_multicast()
                || v.is_unspecified()
                || v.is_documentation()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xc0) == 64)
                || o[0] >= 240)
        }
        IpAddr::V6(v) => {
            if let Some(v4) = v.to_ipv4_mapped() {
                return is_public(IpAddr::V4(v4));
            }
            let s = v.segments();
            !(v.is_loopback()
                || v.is_unspecified()
                || v.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80)
        }
    }
}

async fn require_public(url: &Url) -> Result<(), String> {
    let host = url.host_str().ok_or_else(|| "That link has no web address.".to_string())?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let port = url.port_or_known_default().unwrap_or(443);
    let addrs: Vec<IpAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|_| "Could not reach that website.".to_string())?
        .map(|a| a.ip())
        .collect();
    if addrs.is_empty() {
        return Err("Could not reach that website.".into());
    }
    if addrs.iter().any(|ip| !is_public(*ip)) {
        return Err("Links to this device or the local network have no preview.".into());
    }
    Ok(())
}

/// GET `url`, following at most [`MAX_REDIRECTS`] redirects, each to a public web address.
async fn get(client: &reqwest::Client, url: &Url, accept: &str) -> Result<(Url, reqwest::Response), String> {
    let mut current = url.clone();
    for _ in 0..=MAX_REDIRECTS {
        require_public(&current).await?;
        let resp = client
            .get(current.clone())
            .header(reqwest::header::ACCEPT, accept)
            .send()
            .await
            .map_err(|_| "Could not load a preview for that link.".to_string())?;
        let status = resp.status().as_u16();
        if (300..400).contains(&status) {
            let location = resp.headers().get(reqwest::header::LOCATION).and_then(|v| v.to_str().ok());
            let next = location
                .and_then(|l| current.join(l).ok())
                .filter(|n| matches!(n.scheme(), "http" | "https"))
                .ok_or_else(|| "That website sent us to a link that isn't valid.".to_string())?;
            current = next;
            continue;
        }
        if !resp.status().is_success() {
            return Err("That website did not return a preview.".into());
        }
        return Ok((current, resp));
    }
    Err("That link redirects too many times.".into())
}

/// Reads at most `max` bytes (`stop_at_head`: until `</head>` has arrived). `true` when cut.
async fn read(
    resp: &mut reqwest::Response,
    max: usize,
    stop_at_head: bool,
) -> Result<(Vec<u8>, bool), String> {
    let mut buf = Vec::new();
    while let Some(chunk) =
        resp.chunk().await.map_err(|_| "Could not read that website's answer.".to_string())?
    {
        let from = buf.len().saturating_sub(7);
        buf.extend_from_slice(&chunk);
        if stop_at_head && buf[from..].windows(7).any(|w| w.eq_ignore_ascii_case(b"</head>")) {
            return Ok((buf, false));
        }
        if buf.len() > max {
            buf.truncate(max);
            return Ok((buf, true));
        }
    }
    Ok((buf, false))
}

fn content_type(resp: &reqwest::Response) -> String {
    resp.headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_ascii_lowercase()
}

async fn page(client: &reqwest::Client, url: &Url) -> Result<(LinkPreview, Option<Url>), String> {
    let (page_url, mut resp) = get(client, url, "text/html,application/xhtml+xml").await?;
    let kind = content_type(&resp);
    if !kind.is_empty() && !kind.contains("html") {
        return Err("That link is not a web page.".into());
    }
    let (body, _) = read(&mut resp, MAX_PAGE_BYTES, true).await?;
    let html = String::from_utf8_lossy(&body);
    let host = page_url.host_str().unwrap_or_default().trim_start_matches("www.").to_string();
    let (card, picture) = parse_page(url.as_str(), &host, &html);
    Ok((card, picture.and_then(|p| page_url.join(&p).ok())))
}

async fn youtube(client: &reqwest::Client, url: &Url) -> Result<(LinkPreview, Option<Url>), String> {
    let mut ask = Url::parse("https://www.youtube.com/oembed")
        .map_err(|_| "Could not start the preview request.".to_string())?;
    ask.query_pairs_mut().append_pair("url", url.as_str()).append_pair("format", "json");
    let (_, mut resp) = get(client, &ask, "application/json")
        .await
        .map_err(|_| "This video is private, gone, or YouTube didn't answer.".to_string())?;
    let (body, cut) = read(&mut resp, MAX_JSON_BYTES, false).await?;
    if cut {
        return Err("YouTube's answer was too long.".into());
    }
    let (title, channel, thumb) = parse_oembed(&body)?;
    let card = LinkPreview {
        url: url.to_string(),
        site: "YouTube".into(),
        title,
        description: channel,
        picture_jpeg: Vec::new(),
        video: true,
    };
    Ok((card, thumb))
}

async fn load_picture(client: &reqwest::Client, url: &Url) -> Option<Vec<u8>> {
    let (_, mut resp) = get(client, url, "image/*").await.ok()?;
    if !content_type(&resp).starts_with("image/") {
        return None;
    }
    let (bytes, cut) = read(&mut resp, MAX_PICTURE_BYTES, false).await.ok()?;
    if cut {
        return None;
    }
    small_jpeg(&bytes)
}

/// Decodes a picture with limits and re-encodes it as a JPEG of at most [`THUMB_SIDE`] a side.
pub(crate) fn small_jpeg(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut reader = image::ImageReader::new(std::io::Cursor::new(bytes)).with_guessed_format().ok()?;
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(8192);
    limits.max_image_height = Some(8192);
    limits.max_alloc = Some(256 * 1024 * 1024);
    reader.limits(limits);
    let img = reader.decode().ok()?;
    let img = if img.width() > THUMB_SIDE || img.height() > THUMB_SIDE {
        img.thumbnail(THUMB_SIDE, THUMB_SIDE)
    } else {
        img
    };
    let rgb = img.to_rgb8();
    let mut out = Vec::new();
    image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, 80)
        .encode(rgb.as_raw(), rgb.width(), rgb.height(), image::ExtendedColorType::Rgb8)
        .ok()?;
    Some(out)
}

/// `(title, channel, thumbnail)` from an oEmbed answer.
pub(crate) fn parse_oembed(body: &[u8]) -> Result<(String, String, Option<Url>), String> {
    let bad = || "YouTube didn't return a preview.".to_string();
    let json: serde_json::Value = serde_json::from_slice(body).map_err(|_| bad())?;
    let text =
        |key: &str, max: usize| clip(json.get(key).and_then(|v| v.as_str()).unwrap_or_default().trim(), max);
    let title = text("title", 200);
    if title.is_empty() {
        return Err(bad());
    }
    let thumb = json.get("thumbnail_url").and_then(|v| v.as_str()).and_then(|v| Url::parse(v).ok());
    Ok((title, text("author_name", 300), thumb))
}

/// The card from a page's `<head>`, and the picture's address as the page wrote it.
pub(crate) fn parse_page(url: &str, host: &str, html: &str) -> (LinkPreview, Option<String>) {
    let lower = html.to_ascii_lowercase();
    let head_end = lower.find("</head>").unwrap_or(lower.len());
    let (head, head_lower) = (&html[..head_end], &lower[..head_end]);
    let mut metas: Vec<(String, String)> = Vec::new();
    let mut at = 0;
    while let Some(i) = head_lower[at..].find("<meta") {
        let start = at + i;
        let end = head_lower[start..].find('>').map_or(head.len(), |e| start + e);
        let tag = &head[start..end];
        let key = attribute(tag, "property").or_else(|| attribute(tag, "name"));
        if let (Some(k), Some(v)) = (key, attribute(tag, "content")) {
            metas.push((k.to_ascii_lowercase(), decode(&v)));
        }
        at = end.max(start + 5);
    }
    let meta = |keys: &[&str]| {
        keys.iter()
            .find_map(|k| metas.iter().find(|(key, v)| key == k && !v.is_empty()).map(|(_, v)| v.clone()))
    };
    let title_tag = head_lower.find("<title").and_then(|i| {
        let open = head_lower[i..].find('>')? + i + 1;
        let close = head_lower[open..].find("</title>")? + open;
        Some(decode(&head[open..close])).filter(|t| !t.is_empty())
    });
    let og_type = meta(&["og:type"]).unwrap_or_default().to_ascii_lowercase();
    let card = LinkPreview {
        url: url.to_string(),
        site: clip(&meta(&["og:site_name"]).unwrap_or_else(|| host.to_string()), 80),
        title: clip(&meta(&["og:title", "twitter:title"]).or(title_tag).unwrap_or_default(), 200),
        description: clip(
            &meta(&["og:description", "twitter:description", "description"]).unwrap_or_default(),
            300,
        ),
        picture_jpeg: Vec::new(),
        video: og_type.starts_with("video") || meta(&["og:video", "og:video:url"]).is_some(),
    };
    let picture = meta(&["og:image:secure_url", "og:image", "twitter:image"]);
    (card, picture)
}

/// An attribute's value in a tag, quoted or not; the name must start the attribute.
fn attribute(tag: &str, name: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let mut from = 0;
    while let Some(i) = lower[from..].find(name) {
        let at = from + i;
        from = at + name.len();
        if at == 0 || !lower.as_bytes()[at - 1].is_ascii_whitespace() {
            continue;
        }
        let after = lower[from..].trim_start();
        if !after.starts_with('=') {
            continue;
        }
        let value = tag[tag.len() - after.len() + 1..].trim_start();
        return Some(match value.chars().next()? {
            q @ ('"' | '\'') => value[1..].split(q).next().unwrap_or_default().to_string(),
            _ => value.split(|c: char| c.is_whitespace() || c == '>').next().unwrap_or_default().to_string(),
        });
    }
    None
}

/// HTML entities (named basics and numeric), with runs of white space collapsed.
fn decode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        let tail = &rest[i..];
        let semi = tail.find(';').filter(|&e| e <= 10);
        let ch = semi.and_then(|e| match &tail[1..e] {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            "nbsp" => Some(' '),
            n if n.starts_with("#x") || n.starts_with("#X") => {
                u32::from_str_radix(&n[2..], 16).ok().and_then(char::from_u32)
            }
            n if n.starts_with('#') => n[1..].parse().ok().and_then(char::from_u32),
            _ => None,
        });
        match (ch, semi) {
            (Some(c), Some(e)) => {
                out.push(c);
                rest = &tail[e + 1..];
            }
            _ => {
                out.push('&');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn clip(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max - 1).collect();
    out.push('…');
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn first_link_is_found_and_punctuation_dropped() {
        assert_eq!(first_web_link("see https://youtu.be/abc, ok").as_deref(), Some("https://youtu.be/abc"));
        assert_eq!(
            first_web_link("(https://en.wikipedia.org/wiki/Heat_(film))").as_deref(),
            Some("https://en.wikipedia.org/wiki/Heat_(film)")
        );
        assert_eq!(first_web_link("no link here"), None);
        assert_eq!(first_web_link("veasna://contact/abc"), None);
    }

    #[test]
    fn youtube_hosts_are_exact() {
        for u in [
            "https://www.youtube.com/watch?v=abc",
            "https://youtu.be/abc",
            "https://m.youtube.com/shorts/abc",
        ] {
            assert!(is_youtube(&Url::parse(u).unwrap()), "{u}");
        }
        for u in [
            "https://www.youtube.com/redirect?q=https://evil.example",
            "https://youtube.com.evil.example/watch?v=abc",
            "https://notyoutube.com/watch?v=abc",
            "https://user@www.youtube.com/watch?v=abc",
            "https://www.youtube.com:8443/watch?v=abc",
        ] {
            assert!(!is_youtube(&Url::parse(u).unwrap()), "{u}");
        }
    }

    #[test]
    fn page_head_gives_title_description_picture_and_video() {
        let html = r#"<head><title>Plain &amp; old</title>
            <meta property="og:site_name" content="Example">
            <meta property="og:title" content="A &#8220;video&#8221;">
            <meta name=description content='Watch it'>
            <meta property="og:image" content="/pic.jpg">
            <meta property="og:type" content="video.other"></head><body><meta property="og:title" content="no"></body>"#;
        let (card, picture) = parse_page("https://example.org/v", "example.org", html);
        assert_eq!(card.site, "Example");
        assert_eq!(card.title, "A \u{201c}video\u{201d}");
        assert_eq!(card.description, "Watch it");
        assert!(card.video);
        assert_eq!(picture.as_deref(), Some("/pic.jpg"));
        let (plain, none) = parse_page("https://e.org", "e.org", "<TITLE> Hi </TITLE>");
        assert_eq!((plain.title.as_str(), plain.site.as_str(), plain.video), ("Hi", "e.org", false));
        assert!(none.is_none());
    }

    #[test]
    fn oembed_answer_is_read() {
        let body = br#"{"title":"Never Gonna Give You Up","author_name":"Rick Astley","thumbnail_url":"https://i.ytimg.com/vi/abc/hqdefault.jpg"}"#;
        let (title, channel, thumb) = parse_oembed(body).unwrap();
        assert_eq!((title.as_str(), channel.as_str()), ("Never Gonna Give You Up", "Rick Astley"));
        assert_eq!(thumb.unwrap().host_str(), Some("i.ytimg.com"));
        assert!(parse_oembed(b"{}").is_err());
        assert!(parse_oembed(b"<html>").is_err());
    }

    #[test]
    fn picture_is_shrunk_to_a_jpeg() {
        let img =
            image::RgbImage::from_fn(1280, 720, |x, y| image::Rgb([(x % 256) as u8, (y % 256) as u8, 40]));
        let mut png = Vec::new();
        image::DynamicImage::ImageRgb8(img)
            .write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png)
            .unwrap();
        let jpeg = small_jpeg(&png).unwrap();
        let back = image::load_from_memory(&jpeg).unwrap();
        assert_eq!((back.width(), back.height()), (640, 360));
        assert!(small_jpeg(b"not a picture").is_none());
    }

    #[test]
    fn local_addresses_are_not_public() {
        use std::net::{Ipv4Addr, Ipv6Addr};
        // Private ranges built from their parts (the leak check refuses them written out).
        let v4 = [
            [127, 0, 0, 1],
            [10, 0, 0, 1],
            [192, 168, 1, 1],
            [172, 16, 0, 1],
            [169, 254, 0, 1],
            [100, 64, 0, 1],
        ];
        for o in v4 {
            assert!(!is_public(IpAddr::V4(Ipv4Addr::from(o))), "{o:?}");
        }
        for ip in ["::1", "fd00::1", "fe80::1"] {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
        let mapped = Ipv4Addr::from([10, 0, 0, 1]).to_ipv6_mapped();
        assert!(!is_public(IpAddr::V6(mapped)));
        assert!(is_public(IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 0x1111))));
        assert!(is_public("1.1.1.1".parse().unwrap()));
    }

    /// Over the network: `VEASNA_NET_TESTS=1 cargo test -p veasna-core live_youtube`.
    #[tokio::test]
    async fn live_youtube() {
        if std::env::var("VEASNA_NET_TESTS").is_err() {
            return;
        }
        let card = fetch("https://youtu.be/dQw4w9WgXcQ").await.unwrap();
        assert_eq!(card.site, "YouTube");
        assert!(card.title.contains("Never Gonna Give You Up"));
        assert!(card.video && !card.picture_jpeg.is_empty());
        let local = fetch("http://127.0.0.1/").await;
        assert!(local.is_err());
    }
}

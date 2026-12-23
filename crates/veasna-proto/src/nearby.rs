//! Nearby chat on the LAN (PROTOCOL §6.6): the beacon, the Noise channel and the JSON messages.
//! Chatting with people on the same network who have Nearby open, with no relay and no account:
//! each run has a fresh X25519 session key, and only a chosen name and emoji are shown.

use crate::{Error, Result};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Same group as Quick Drop, its own port.
pub const MULTICAST: [u8; 4] = [239, 255, 73, 77];
pub const BEACON_PORT: u16 = 49739;
pub const BEACON_EVERY_S: u64 = 5;
/// Someone unheard this long has left.
pub const GONE_AFTER_S: u64 = 20;
const MAGIC: &[u8; 4] = b"INB1";
const SHAKE_MAGIC: &[u8; 4] = b"INBS";
/// Asks everyone for a beacon now (answered by unicast).
pub const PROBE: &[u8; 4] = b"INBP";
pub const BEACON_LEN: usize = 4 + 32 + 2;
pub const SHAKE_BEACON_LEN: usize = 4 + 32 + 8 + 2;
/// Two shakes within ±this many seconds count as simultaneous.
pub const SHAKE_WINDOW_S: u64 = 10;
/// Relay shake entries live in memory for this long (PROTOCOL §9.9).
pub const SHAKE_TTL_MS: u64 = 15_000;
/// Relay shake bucket width in milliseconds (PROTOCOL §9.9).
pub const SHAKE_BUCKET_MS: i64 = 5_000;
/// Maximum allowed clock skew between client and relay for `shake` requests.
pub const SHAKE_MAX_SKEW_MS: i64 = 5_000;
/// Maximum peers returned in a `shake_matches` response.
pub const SHAKE_MAX_PEERS: usize = 20;
/// Maximum length of an optional coarse `area` token (e.g., 5-char geohash).
pub const MAX_AREA: usize = 8;
pub const PROLOGUE: &[u8] = b"Nokor Nearby v1";
const PATTERN: &str = "Noise_XX_25519_ChaChaPoly_SHA256";
const MAX_NOISE: usize = 65_535;
const MAX_PLAIN: usize = MAX_NOISE - 16;
/// No Nearby message is longer: names, a wave, a message or a contact card.
pub const MAX_JSON: usize = 16 * 1024;

pub const MAX_NAME: usize = 40;
pub const MAX_EMOJI: usize = 16;
pub const MAX_WAVE: usize = 300;
pub const MAX_TEXT: usize = 1000;
/// Waves shown at once; the rest wait.
pub const WAVES_SHOWN: usize = 3;
/// Waves taken a minute, from everyone together; more get `busy`.
pub const WAVES_A_MINUTE: usize = 10;
/// A wave nobody answers lapses.
pub const WAVE_LAPSES_S: u64 = 600;
/// Waves from someone ignored are dropped this long.
pub const IGNORE_S: u64 = 600;
/// A block refuses the session key and its address this long.
pub const BLOCK_S: u64 = 24 * 3600;
/// Per person: a bucket of 5 messages, refilled one a second.
pub const BUCKET: f64 = 5.0;
pub const REFILL_PER_S: f64 = 1.0;
/// Messages kept per chat (in memory only).
pub const MAX_MESSAGES: usize = 500;
/// Longest "stay visible" after leaving the screen.
pub const MAX_STAY_MIN: u32 = 30;

/// `"INB1" ‖ session_pub(32) ‖ tcp_port(u16 BE)`.
pub fn beacon(session_pub: &[u8; 32], tcp_port: u16) -> [u8; BEACON_LEN] {
    let mut b = [0u8; BEACON_LEN];
    b[..4].copy_from_slice(MAGIC);
    b[4..36].copy_from_slice(session_pub);
    b[36..].copy_from_slice(&tcp_port.to_be_bytes());
    b
}

/// The session key and port of a beacon, or `None` for anything else.
pub fn parse_beacon(d: &[u8]) -> Option<([u8; 32], u16)> {
    if d.len() != BEACON_LEN || &d[..4] != MAGIC {
        return None;
    }
    let key: [u8; 32] = d[4..36].try_into().ok()?;
    let port = u16::from_be_bytes([d[36], d[37]]);
    (port != 0).then_some((key, port))
}

/// `"INBS" ‖ session_pub(32) ‖ shake_at_ms(i64 BE) ‖ tcp_port(u16 BE)`.
pub fn shake_beacon(session_pub: &[u8; 32], shake_at_ms: i64, tcp_port: u16) -> [u8; SHAKE_BEACON_LEN] {
    let mut b = [0u8; SHAKE_BEACON_LEN];
    b[..4].copy_from_slice(SHAKE_MAGIC);
    b[4..36].copy_from_slice(session_pub);
    b[36..44].copy_from_slice(&shake_at_ms.to_be_bytes());
    b[44..46].copy_from_slice(&tcp_port.to_be_bytes());
    b
}

/// The session key, shake timestamp (ms), and TCP port of a shake beacon, or `None`.
pub fn parse_shake_beacon(d: &[u8]) -> Option<([u8; 32], i64, u16)> {
    if d.len() != SHAKE_BEACON_LEN || &d[..4] != SHAKE_MAGIC {
        return None;
    }
    let key: [u8; 32] = d[4..36].try_into().ok()?;
    let shake_at_ms = i64::from_be_bytes(d[36..44].try_into().ok()?);
    let port = u16::from_be_bytes([d[44], d[45]]);
    (port != 0 && shake_at_ms > 0).then_some((key, shake_at_ms, port))
}

/// True when two shake timestamps fall within ±`SHAKE_WINDOW_S` seconds of each other.
pub fn shake_matches(a_ms: i64, b_ms: i64) -> bool {
    a_ms.abs_diff(b_ms) <= SHAKE_WINDOW_S * 1000
}

/// Time bucket index for a shake timestamp (PROTOCOL §9.9).
pub fn shake_bucket(at_ms: i64) -> i64 {
    at_ms.div_euclid(SHAKE_BUCKET_MS)
}

/// True when `area` is a valid coarse location token (1..=8 ASCII alphanumeric chars).
pub fn valid_area(area: &str) -> bool {
    !area.is_empty() && area.len() <= MAX_AREA && area.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Ephemeral cross-network shake request sent to a relay with the `shake` feature (PROTOCOL §9.9).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShakeRequest {
    pub v: u8,
    pub at_ms: i64,
    pub session_pub: String,
    pub endpoint: String,
    pub name: String,
    pub emoji: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub area: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
}

impl ShakeRequest {
    /// Checks field bounds before sending or accepting on a relay.
    pub fn validate(&self, server_ms: i64) -> Result<()> {
        if self.v != 1 {
            return Err(Error::Malformed("unsupported shake version"));
        }
        if self.at_ms <= 0 || self.at_ms.abs_diff(server_ms) > SHAKE_MAX_SKEW_MS as u64 {
            return Err(Error::Malformed("shake timestamp out of range"));
        }
        let pk_ok = self.session_pub.len() == 64 && self.session_pub.bytes().all(|b| b.is_ascii_hexdigit());
        if !pk_ok {
            return Err(Error::Malformed("invalid session_pub"));
        }
        if self.endpoint.trim().is_empty() {
            return Err(Error::Malformed("missing endpoint"));
        }
        if self.name.chars().count() > MAX_NAME || self.emoji.chars().count() > MAX_EMOJI {
            return Err(Error::Malformed("profile field too long"));
        }
        if let Some(area) = &self.area
            && !valid_area(area)
        {
            return Err(Error::Malformed("invalid area token"));
        }
        Ok(())
    }
}

/// One matched ephemeral peer returned by a relay (PROTOCOL §9.9).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShakePeer {
    pub session_pub: String,
    pub endpoint: String,
    pub name: String,
    pub emoji: String,
    pub delta_ms: i64,
    #[serde(default)]
    pub same_area: bool,
}

/// Response to a `ShakeRequest` (PROTOCOL §9.9).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShakeMatches {
    pub at_ms: i64,
    pub ttl_ms: u64,
    pub peers: Vec<ShakePeer>,
}

fn noise_err(_: snow::Error) -> Error {
    Error::Malformed("Nearby handshake")
}

/// A fresh session key pair for one run: (secret, public).
pub fn session_keys() -> Result<(Zeroizing<[u8; 32]>, [u8; 32])> {
    let b = snow::Builder::new(PATTERN.parse().map_err(noise_err)?);
    let kp = b.generate_keypair().map_err(noise_err)?;
    let mut sk = Zeroizing::new([0u8; 32]);
    sk.copy_from_slice(kp.private.get(..32).ok_or(Error::Malformed("key"))?);
    let pk: [u8; 32] = kp.public.as_slice().try_into().map_err(|_| Error::Malformed("key"))?;
    Ok((sk, pk))
}

fn builder(static_sk: &[u8; 32]) -> Result<snow::Builder<'_>> {
    snow::Builder::new(PATTERN.parse().map_err(noise_err)?)
        .local_private_key(static_sk)
        .map_err(noise_err)?
        .prologue(PROLOGUE)
        .map_err(noise_err)
}

/// Prepends the 2-byte length of a Noise message.
pub fn frame(noise: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(noise.len() + 2);
    out.extend_from_slice(&(noise.len() as u16).to_be_bytes());
    out.extend_from_slice(noise);
    out
}

/// A Noise XX handshake, either side. Payloads are empty.
pub struct Handshake {
    hs: snow::HandshakeState,
}

impl Handshake {
    /// The dialler: returns message 1.
    pub fn dial(static_sk: &[u8; 32]) -> Result<(Self, Vec<u8>)> {
        let mut hs = builder(static_sk)?.build_initiator().map_err(noise_err)?;
        let mut buf = vec![0u8; MAX_NOISE];
        let n = hs.write_message(&[], &mut buf).map_err(noise_err)?;
        buf.truncate(n);
        Ok((Self { hs }, buf))
    }

    /// The listener.
    pub fn answer(static_sk: &[u8; 32]) -> Result<Self> {
        Ok(Self { hs: builder(static_sk)?.build_responder().map_err(noise_err)? })
    }

    /// Reads a handshake message (its payload is ignored).
    pub fn read(&mut self, msg: &[u8]) -> Result<()> {
        let mut buf = vec![0u8; MAX_NOISE];
        self.hs.read_message(msg, &mut buf).map_err(noise_err)?;
        Ok(())
    }

    /// Writes the next handshake message, with an empty payload.
    pub fn write(&mut self) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; MAX_NOISE];
        let n = self.hs.write_message(&[], &mut buf).map_err(noise_err)?;
        buf.truncate(n);
        Ok(buf)
    }

    /// The other side's session key, once it was sent.
    pub fn remote_static(&self) -> Option<[u8; 32]> {
        self.hs.get_remote_static()?.try_into().ok()
    }

    pub fn finish(self) -> Result<Channel> {
        let remote_static = self.remote_static().ok_or(Error::Malformed("Nearby static key"))?;
        Ok(Channel { t: self.hs.into_transport_mode().map_err(noise_err)?, remote_static })
    }
}

/// An open channel.
pub struct Channel {
    t: snow::TransportState,
    pub remote_static: [u8; 32],
}

impl Channel {
    fn seal(&mut self, plain: &[u8]) -> Result<Vec<u8>> {
        if plain.len() > MAX_PLAIN {
            return Err(Error::Malformed("Nearby message too long"));
        }
        let mut buf = vec![0u8; plain.len() + 16];
        let n = self.t.write_message(plain, &mut buf).map_err(noise_err)?;
        buf.truncate(n);
        Ok(frame(&buf))
    }

    /// Opens one transport message (without its length prefix).
    pub fn open(&mut self, noise: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let mut buf = Zeroizing::new(vec![0u8; noise.len()]);
        let n = self.t.read_message(noise, &mut buf).map_err(|_| Error::DecryptFailed)?;
        buf.truncate(n);
        Ok(buf)
    }

    /// A message: its u32 length in one transport message, then the JSON in one more. Framed,
    /// ready to write.
    pub fn seal_msg(&mut self, m: &Msg) -> Result<Vec<u8>> {
        let json = serde_json::to_vec(m).map_err(|_| Error::Malformed("Nearby message"))?;
        if json.len() > MAX_JSON {
            return Err(Error::Malformed("Nearby message too long"));
        }
        let mut out = self.seal(&(json.len() as u32).to_be_bytes())?;
        out.extend_from_slice(&self.seal(&json)?);
        Ok(out)
    }
}

/// The length a message announced, from its first transport message.
pub fn msg_len(first: &[u8]) -> Result<usize> {
    let b: [u8; 4] = first.try_into().map_err(|_| Error::Malformed("Nearby length"))?;
    let n = u32::from_be_bytes(b) as usize;
    if n > MAX_JSON {
        return Err(Error::Malformed("Nearby message too long"));
    }
    Ok(n)
}

/// The JSON messages (§6.6.3). Unknown fields are ignored.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "lowercase")]
pub enum Msg {
    /// Who this side is: sent by each side first.
    Card {
        #[serde(default = "one")]
        v: u32,
        #[serde(default)]
        name: String,
        #[serde(default)]
        emoji: String,
    },
    /// Just the cards.
    Hi,
    /// The first message to someone.
    Wave {
        id: String,
        text: String,
    },
    /// Takes the other side's wave.
    Accept,
    Msg {
        id: String,
        text: String,
    },
    /// The sender's contact card (§3.1 link), for Add as contact.
    Contact {
        card: serde_json::Value,
    },
    /// Leaving Nearby: forget the chat.
    Bye,
    Ok,
    /// Too many waves right now.
    Busy,
    Refused,
}

fn one() -> u32 {
    1
}

impl Msg {
    pub fn parse(json: &[u8]) -> Result<Self> {
        serde_json::from_slice(json).map_err(|_| Error::Malformed("Nearby message"))
    }
}

/// Trims and cuts text to `max` characters.
pub fn clean(text: &str, max: usize) -> String {
    text.trim().chars().filter(|c| !c.is_control() || *c == '\n').take(max).collect()
}

/// A contact card sent in `contact`: a link string (§3.1), as Lite sends it.
pub fn card_link(card: &serde_json::Value) -> Option<String> {
    match card {
        serde_json::Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_owned()),
        serde_json::Value::Object(o) => {
            ["link", "url", "card"].iter().find_map(|k| o.get(*k)?.as_str().map(str::to_owned))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn beacon_round_trip() {
        let k = [7u8; 32];
        let b = beacon(&k, 4242);
        assert_eq!(&b[..4], b"INB1");
        assert_eq!(parse_beacon(&b), Some((k, 4242)));
        assert_eq!(parse_beacon(PROBE), None);
        assert_eq!(parse_beacon(&b[..37]), None);
    }

    #[test]
    fn shake_beacon_round_trip_and_window_match() {
        let k = [9u8; 32];
        let t = 1_700_000_000_000i64;
        let b = shake_beacon(&k, t, 5151);
        assert_eq!(&b[..4], b"INBS");
        assert_eq!(parse_shake_beacon(&b), Some((k, t, 5151)));
        assert_eq!(parse_beacon(&b), None);
        assert_eq!(parse_shake_beacon(&beacon(&k, 5151)), None);
        assert_eq!(parse_shake_beacon(&shake_beacon(&k, 0, 5151)), None);
        assert_eq!(parse_shake_beacon(&shake_beacon(&k, t, 0)), None);
        assert!(shake_matches(t, t + 10_000));
        assert!(shake_matches(t + 10_000, t));
        assert!(!shake_matches(t, t + 10_001));
    }

    #[test]
    fn relay_shake_request_and_matches_round_trip() {
        let now = 1_700_000_000_000i64;
        assert_eq!(shake_bucket(now), shake_bucket(now + 4_999));
        assert_eq!(shake_bucket(now) + 1, shake_bucket(now + 5_000));
        assert!(valid_area("w281z"));
        assert!(!valid_area(""));
        assert!(!valid_area("w281z-bad"));
        assert!(!valid_area("123456789"));

        let req = ShakeRequest {
            v: 1,
            at_ms: now,
            session_pub: "a".repeat(64),
            endpoint: "ep1".into(),
            name: "Dara".into(),
            emoji: "🌴".into(),
            area: Some("w281z".into()),
            nonce: None,
        };
        assert!(req.validate(now + 1_000).is_ok());
        assert!(req.validate(now + 6_000).is_err());

        let json = serde_json::to_vec(&req).expect("serialize");
        let parsed: ShakeRequest = serde_json::from_slice(&json).expect("deserialize");
        assert_eq!(parsed, req);

        let resp = ShakeMatches {
            at_ms: now,
            ttl_ms: SHAKE_TTL_MS,
            peers: vec![ShakePeer {
                session_pub: "b".repeat(64),
                endpoint: "ep2".into(),
                name: "Sokha".into(),
                emoji: "🌸".into(),
                delta_ms: -420,
                same_area: true,
            }],
        };
        let rjson = serde_json::to_vec(&resp).expect("serialize resp");
        let rparsed: ShakeMatches = serde_json::from_slice(&rjson).expect("deserialize resp");
        assert_eq!(rparsed, resp);
    }

    #[test]
    fn handshake_and_messages() {
        let (a_sk, a_pk) = session_keys().expect("a");
        let (b_sk, b_pk) = session_keys().expect("b");
        let (mut d, m1) = Handshake::dial(&a_sk).expect("dial");
        let mut r = Handshake::answer(&b_sk).expect("answer");
        r.read(&m1).expect("m1");
        let m2 = r.write().expect("m2");
        d.read(&m2).expect("m2");
        assert_eq!(d.remote_static(), Some(b_pk));
        let m3 = d.write().expect("m3");
        r.read(&m3).expect("m3");
        let (mut dc, mut rc) = (d.finish().expect("d"), r.finish().expect("r"));
        assert_eq!(rc.remote_static, a_pk);
        let wire = dc.seal_msg(&Msg::Wave { id: "1".into(), text: "hi".into() }).expect("seal");
        let l1 = u16::from_be_bytes([wire[0], wire[1]]) as usize;
        let len = msg_len(&rc.open(&wire[2..2 + l1]).expect("len")).expect("n");
        let json = rc.open(&wire[4 + l1..]).expect("json");
        assert_eq!(json.len(), len);
        assert_eq!(&json[..], br#"{"t":"wave","id":"1","text":"hi"}"#);
        assert_eq!(Msg::parse(&json).expect("parse"), Msg::Wave { id: "1".into(), text: "hi".into() });
    }

    #[test]
    fn messages_read_as_the_spec_writes_them() {
        assert_eq!(
            Msg::parse(r#"{"t":"card","v":1,"name":"Dara","emoji":"🌴","x":1}"#.as_bytes()).expect("card"),
            Msg::Card { v: 1, name: "Dara".into(), emoji: "🌴".into() }
        );
        assert_eq!(Msg::parse(br#"{"t":"busy"}"#).expect("busy"), Msg::Busy);
        assert_eq!(serde_json::to_string(&Msg::Accept).expect("json"), r#"{"t":"accept"}"#);
        assert!(Msg::parse(br#"{"t":"nope"}"#).is_err());
        let c = Msg::parse(br#"{"t":"contact","card":"veasna:abc"}"#).expect("contact");
        let Msg::Contact { card } = c else { panic!() };
        assert_eq!(card_link(&card).as_deref(), Some("veasna:abc"));
        assert_eq!(clean("  a\u{7}b  ", 300), "ab");
        assert_eq!(clean(&"x".repeat(400), MAX_WAVE).len(), 300);
    }
}

//! Invite (`KWI2-`) and device (`KWD1-`) codes (design §4.5, §4.6).
//!
//! A code carries the server address, two ids and a 32-byte secret (invite codes also a
//! 16-byte *anchor*: the start of the vault's genesis entry hash), followed by a 4-byte
//! checksum, in Crockford Base32 grouped by six characters. Codes are bearer secrets:
//! whoever holds one can use it, once, until it expires.
//!
//! The anchor binds an invite to the real vault: a server cannot hand the joiner a log
//! of its own making, because that log would start with a different genesis entry.

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{Id, ProtocolError, random};

const CHECKSUM_DOMAIN: &[u8] = b"keyway/v1/code-checksum";
const CHECKSUM_LEN: usize = 4;
const GROUP: usize = 6;
const MAX_SERVER_LEN: usize = 200;
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/// Length of the genesis anchor in invite codes.
pub const ANCHOR_LEN: usize = 16;

/// What a code is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeKind {
    /// Join a shared vault: ids are (vault, invite); carries the genesis anchor.
    Invite,
    /// Add a device: ids are (transfer, user).
    Device,
}

impl CodeKind {
    fn prefix(self) -> &'static str {
        match self {
            Self::Invite => "KWI2",
            Self::Device => "KWD1",
        }
    }

    fn version(self) -> u8 {
        match self {
            Self::Invite => 2,
            Self::Device => 1,
        }
    }

    fn anchored(self) -> bool {
        self == Self::Invite
    }
}

/// A decoded code. The secret is zeroized on drop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Code {
    /// Purpose.
    pub kind: CodeKind,
    /// Server base URL (`https://…`, or `http://localhost…` for tests).
    pub server: String,
    /// First id (vault or transfer).
    pub first: Id,
    /// Second id (invite or user).
    pub second: Id,
    /// The secret.
    pub secret: Zeroizing<[u8; 32]>,
    /// Invite codes: the first 16 bytes of the vault's genesis entry hash (zeros for
    /// device codes, which do not carry it).
    pub anchor: [u8; ANCHOR_LEN],
}

/// The anchor of a vault: the first bytes of its genesis entry hash.
pub fn anchor_of(genesis_hash: &[u8; 32]) -> [u8; ANCHOR_LEN] {
    let mut out = [0u8; ANCHOR_LEN];
    out.copy_from_slice(&genesis_hash[..ANCHOR_LEN]);
    out
}

fn valid_port(port: &str) -> bool {
    !port.is_empty()
        && port.len() <= 5
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u32>().is_ok_and(|p| (1..=65_535).contains(&p))
}

/// Check a server address: `https://host[:port][/path]`, or plain `http://` only to
/// exactly `localhost`, `127.0.0.1` or `[::1]`. No user info, query or fragment;
/// printable ASCII; bounded length.
pub fn check_server(server: &str) -> Result<(), ProtocolError> {
    let bad = ProtocolError::Malformed("server address");
    if server.len() > MAX_SERVER_LEN
        || !server.bytes().all(|b| b.is_ascii_graphic())
        || server.contains(['@', '?', '#', '\\'])
    {
        return Err(bad);
    }
    let (https, rest) = if let Some(rest) = server.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = server.strip_prefix("http://") {
        (false, rest)
    } else {
        return Err(bad);
    };
    let authority = rest.split('/').next().unwrap_or_default();
    let (host, port) = if let Some(v6) = authority.strip_prefix('[') {
        let (inner, after) = v6.split_once(']').ok_or(bad.clone())?;
        if inner.is_empty() || !inner.bytes().all(|b| b.is_ascii_hexdigit() || b == b':') {
            return Err(bad);
        }
        let port = match after {
            "" => None,
            p => Some(p.strip_prefix(':').ok_or(bad.clone())?),
        };
        (&authority[..inner.len() + 2], port)
    } else {
        match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        }
    };
    if port.is_some_and(|p| !valid_port(p)) {
        return Err(bad);
    }
    if host.is_empty() {
        return Err(bad);
    }
    if !host.starts_with('[') {
        let labels_ok = host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
        if !labels_ok {
            return Err(bad);
        }
    }
    if !https && !matches!(host, "localhost" | "127.0.0.1" | "[::1]") {
        return Err(bad);
    }
    Ok(())
}

/// The canonical form of a server address: scheme and host in lower case, the default
/// port (443 for https, 80 for http) and trailing slashes dropped, the path kept as is.
/// Clients sign logins for this form and the server compares it with its own public
/// address in the same form, so `https://KW.example.com:443/` and
/// `https://kw.example.com` are the same server (security audit R1-11).
pub fn canonical_server(server: &str) -> Result<String, ProtocolError> {
    let bad = ProtocolError::Malformed("server address");
    let trimmed = server.trim().trim_end_matches('/');
    let (scheme, rest) = trimmed.split_once("://").ok_or(bad.clone())?;
    let scheme = scheme.to_ascii_lowercase();
    let (authority, path) = match rest.find('/') {
        Some(i) => rest.split_at(i),
        None => (rest, ""),
    };
    let mut authority = authority.to_ascii_lowercase();
    let default = if scheme == "https" { ":443" } else { ":80" };
    if let Some(stripped) = authority.strip_suffix(default) {
        authority = stripped.to_owned();
    }
    let out = format!("{scheme}://{authority}{path}");
    check_server(&out)?;
    Ok(out)
}

impl Code {
    /// A new code with a fresh secret (anchor zero; see [`Code::with_anchor`]).
    pub fn generate(
        kind: CodeKind,
        server: &str,
        first: Id,
        second: Id,
    ) -> Result<Self, ProtocolError> {
        check_server(server)?;
        Ok(Self {
            kind,
            server: server.to_owned(),
            first,
            second,
            secret: Zeroizing::new(random()?),
            anchor: [0; ANCHOR_LEN],
        })
    }

    /// Set the genesis anchor (invite codes).
    #[must_use]
    pub fn with_anchor(mut self, anchor: [u8; ANCHOR_LEN]) -> Self {
        self.anchor = anchor;
        self
    }

    fn data(&self) -> Zeroizing<Vec<u8>> {
        let mut data = Zeroizing::new(Vec::with_capacity(
            1 + 1 + self.server.len() + 64 + ANCHOR_LEN,
        ));
        data.push(self.kind.version());
        // check_server bounds the length below 256.
        data.push(u8::try_from(self.server.len()).unwrap_or(u8::MAX));
        data.extend_from_slice(self.server.as_bytes());
        data.extend_from_slice(self.first.as_bytes());
        data.extend_from_slice(self.second.as_bytes());
        data.extend_from_slice(self.secret.as_ref());
        if self.kind.anchored() {
            data.extend_from_slice(&self.anchor);
        }
        data
    }

    /// The text form, e.g. `KWI2-ABCDEF-…`. Treat it as a secret.
    pub fn to_text(&self) -> Zeroizing<String> {
        let mut data = self.data();
        let sum = checksum(self.kind, &data);
        data.extend_from_slice(&sum);
        let chars = Zeroizing::new(base32_encode(&data));
        let mut out = String::from(self.kind.prefix());
        for (i, c) in chars.iter().enumerate() {
            if i % GROUP == 0 {
                out.push('-');
            }
            out.push(char::from(*c));
        }
        Zeroizing::new(out)
    }

    /// Parse a code of the expected kind. Case-insensitive; ignores spaces and hyphens;
    /// maps `O`, `I`, `L` to digits; verifies the checksum.
    pub fn parse(text: &str, kind: CodeKind) -> Result<Self, ProtocolError> {
        let compact: Zeroizing<String> = Zeroizing::new(
            text.chars()
                .filter(|c| !(c.is_whitespace() || *c == '-'))
                .map(|c| c.to_ascii_uppercase())
                .collect(),
        );
        let body = compact
            .strip_prefix(kind.prefix())
            .ok_or(ProtocolError::Malformed("code prefix"))?;
        let bytes = Zeroizing::new(base32_decode(body).ok_or(ProtocolError::Malformed("code"))?);
        if bytes.len() < CHECKSUM_LEN + 2 {
            return Err(ProtocolError::Malformed("code"));
        }
        let (data, sum) = bytes.split_at(bytes.len() - CHECKSUM_LEN);
        if checksum(kind, data) != sum {
            return Err(ProtocolError::Checksum);
        }
        if data[0] != kind.version() {
            return Err(ProtocolError::Malformed("code version"));
        }
        let server_len = usize::from(data[1]);
        let anchor_len = if kind.anchored() { ANCHOR_LEN } else { 0 };
        if data.len() != 2 + server_len + 64 + anchor_len {
            return Err(ProtocolError::Malformed("code"));
        }
        let server = std::str::from_utf8(&data[2..2 + server_len])
            .map_err(|_| ProtocolError::Malformed("server address"))?
            .to_owned();
        check_server(&server)?;
        let rest = &data[2 + server_len..];
        let id = |slice: &[u8]| -> Id {
            let mut b = [0u8; 16];
            b.copy_from_slice(slice);
            Id::from_bytes(b)
        };
        let mut secret = Zeroizing::new([0u8; 32]);
        secret.copy_from_slice(&rest[32..64]);
        let mut anchor = [0u8; ANCHOR_LEN];
        if kind.anchored() {
            anchor.copy_from_slice(&rest[64..64 + ANCHOR_LEN]);
        }
        Ok(Self {
            kind,
            server,
            first: id(&rest[..16]),
            second: id(&rest[16..32]),
            secret,
            anchor,
        })
    }
}

fn checksum(kind: CodeKind, data: &[u8]) -> [u8; CHECKSUM_LEN] {
    let mut h = Sha256::new();
    h.update(CHECKSUM_DOMAIN);
    h.update(kind.prefix().as_bytes());
    h.update(data);
    let digest = h.finalize();
    let mut out = [0u8; CHECKSUM_LEN];
    out.copy_from_slice(&digest[..CHECKSUM_LEN]);
    out
}

fn base32_encode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() * 8 / 5 + 1);
    let (mut buffer, mut bits) = (0u32, 0u32);
    for &byte in data {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buffer >> bits) & 31) as usize]);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buffer << (5 - bits)) & 31) as usize]);
    }
    out
}

fn decode_char(c: char) -> Option<u32> {
    let c = match c {
        'O' => '0',
        'I' | 'L' => '1',
        other => other,
    };
    ALPHABET
        .iter()
        .position(|&a| char::from(a) == c)
        .and_then(|p| u32::try_from(p).ok())
}

fn base32_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 5 / 8);
    let (mut buffer, mut bits) = (0u32, 0u32);
    for c in text.chars() {
        buffer = (buffer << 5) | decode_char(c)?;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((buffer >> bits) & 0xFF).ok()?);
        }
    }
    // Leftover bits must be zero padding.
    if bits >= 5 || buffer & ((1 << bits) - 1) != 0 {
        return None;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn roundtrip_and_typos() {
        let code = Code::generate(
            CodeKind::Invite,
            "https://kw.example.com",
            Id::from_bytes([1; 16]),
            Id::from_bytes([2; 16]),
        )
        .unwrap()
        .with_anchor([7; 16]);
        let text = code.to_text();
        assert!(text.starts_with("KWI2-"));
        let back = Code::parse(&text.to_lowercase(), CodeKind::Invite).unwrap();
        assert_eq!(back, code);
        // Wrong kind.
        assert!(Code::parse(&text, CodeKind::Device).is_err());
        // One changed character is caught.
        let mut chars: Vec<char> = text.chars().collect();
        let last = chars.len() - 1;
        chars[last] = if chars[last] == '0' { '1' } else { '0' };
        let typo: String = chars.into_iter().collect();
        assert!(Code::parse(&typo, CodeKind::Invite).is_err());
    }

    #[test]
    fn server_addresses_are_checked() {
        assert!(check_server("https://kw.example.com").is_ok());
        assert!(check_server("http://localhost:8080").is_ok());
        assert!(check_server("http://kw.example.com").is_err());
        assert!(check_server("ftp://x").is_err());
        assert!(check_server("https://a b").is_err());
        assert!(check_server("http://127.0.0.1:1").is_ok());
        assert!(check_server("http://[::1]:8080").is_ok());
        assert!(check_server("https://kw.example.com/keyway").is_ok());
        assert!(check_server("https://kw.example.com:").is_err());
        assert!(check_server("https://u@kw.example.com").is_err());
    }
}

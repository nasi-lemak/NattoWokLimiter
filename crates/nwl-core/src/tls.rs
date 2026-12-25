//! The server name in a TLS handshake.
//!
//! A program that looks names up its own way (encrypted DNS in a browser)
//! still says, in the first message of most encrypted connections, which
//! site it wants: the `server_name` extension of the ClientHello. That names
//! the address when no DNS answer did.
//!
//! It is only what the program *claims*: see [`Answer::claimed`]. It is
//! missing for QUIC. When the program encrypts it (ECH) there is only the
//! name of the provider that decrypts it, which is ignored if well known.
//!
//! [`Answer::claimed`]: crate::dns::Answer::claimed

/// What stands in place of an encrypted name. (Browsers also send a dummy
/// encrypted name next to the real one, so its presence says nothing.)
const ECH_PUBLIC_NAMES: [&str; 2] = ["cloudflare-ech.com", "cloudflare-esni.com"];

/// The host name in a ClientHello at the start of `payload`, a TCP segment.
/// A message that continues in later segments is read as far as it goes.
pub fn server_name(payload: &[u8]) -> Option<String> {
    // Record: type 22 (handshake), version, length; then type 1
    // (ClientHello), length; version, random.
    if payload.len() < 43 || payload[0] != 22 || payload[1] != 3 || payload[5] != 1 {
        return None;
    }
    let mut at = 43;
    let byte = |at: usize| payload.get(at).map(|&b| usize::from(b));
    let word = |at: usize| Some(byte(at)? << 8 | byte(at + 1)?);
    at += 1 + byte(at)?; // session id
    at += 2 + word(at)?; // cipher suites
    at += 1 + byte(at)?; // compression methods
    let end = at + 2 + word(at)?;
    at += 2;
    while at + 4 <= end {
        let (kind, len) = (word(at)?, word(at + 2)?);
        at += 4;
        if kind == 0 {
            // A list with one entry: length, type 0 (host name), length.
            let (which, len) = (byte(at + 2)?, word(at + 3)?);
            let name = payload.get(at + 5..at + 5 + len)?;
            let ok = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.');
            // Browsers always send host names, never addresses.
            let host = which == 0 && name.contains(&b'.') && len <= 253 && name.iter().all(ok);
            let host = host && !name.iter().all(|b| b.is_ascii_digit() || *b == b'.');
            let name = String::from_utf8_lossy(name).trim_end_matches('.').to_ascii_lowercase();
            return (host && !ECH_PUBLIC_NAMES.contains(&name.as_str())).then_some(name);
        }
        at += len;
    }
    None
}

/// A minimal ClientHello for `name`, for tests.
#[doc(hidden)]
pub fn client_hello(name: &str) -> Vec<u8> {
    let word = |n: usize| (n as u16).to_be_bytes();
    let mut ext = vec![0x00, 0x2b, 0, 3, 2, 3, 4]; // supported versions first
    ext.extend([0, 0]);
    ext.extend(word(name.len() + 5));
    ext.extend(word(name.len() + 3));
    ext.push(0);
    ext.extend(word(name.len()));
    ext.extend(name.as_bytes());
    let mut body = vec![3, 3];
    body.extend([7u8; 32]);
    body.extend([4, 1, 2, 3, 4]); // session id
    body.extend([0, 2, 0x13, 0x01]);
    body.extend([1, 0]);
    body.extend(word(ext.len()));
    body.extend(ext);
    let mut out = vec![22, 3, 1];
    out.extend(word(body.len() + 4));
    out.extend([1, 0]);
    out.extend(word(body.len()));
    out.extend(body);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_site_is_found() {
        let hello = client_hello("WWW.Example.com");
        assert_eq!(server_name(&hello).as_deref(), Some("www.example.com"));
        // Cut off after the name (the rest is in the next segment).
        assert_eq!(server_name(&hello[..hello.len() - 1]), None);
        let mut long = hello.clone();
        long[4] = 0xff; // the record claims more than is here
        assert_eq!(server_name(&long).as_deref(), Some("www.example.com"));
        for other in ["Cloudflare-ECH.com", "192.0.2.1", "localhost", "a b.example", "x\u{1b}.example"] {
            assert_eq!(server_name(&client_hello(other)), None, "{other}");
        }
        assert_eq!(server_name(b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n padding padding"), None);
    }

    #[test]
    fn hostile_handshakes_are_survived() {
        for d in crate::garble::inputs(&[client_hello("www.example.com")], 300, 30_000, 0x715) {
            if let Some(name) = server_name(&d) {
                assert!(name.bytes().all(|b| b.is_ascii_graphic()));
            }
        }
    }
}

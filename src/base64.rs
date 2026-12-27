//! Pure-Rust RFC 4648 Base64 encoder and decoder for Basic auth and PEM parsing.

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encodes arbitrary bytes into standard Base64 with `=` padding.
#[must_use]
pub fn encode(input: &[u8]) -> String {
    let out_len = input.len().div_ceil(3) * 4;
    let mut out = String::with_capacity(out_len);

    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(ALPHABET[((triple >> 18) & 0x3f) as usize] as char);
        out.push(ALPHABET[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }

    out
}

/// Decodes standard Base64, ignoring ASCII whitespace (`\r`, `\n`, spaces, tabs).
///
/// # Errors
/// Returns an error message on invalid characters or malformed padding.
pub fn decode(input: &[u8]) -> Result<Vec<u8>, String> {
    let mut clean = Vec::with_capacity(input.len());
    for &b in input {
        if !b.is_ascii_whitespace() {
            clean.push(b);
        }
    }
    if clean.is_empty() {
        return Ok(Vec::new());
    }
    if clean.len() % 4 != 0 {
        return Err("invalid base64 length".into());
    }

    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for (ci, chunk) in clean.as_chunks::<4>().0.iter().enumerate() {
        let is_last = (ci + 1) * 4 == clean.len();
        let v0 = decode_val(chunk[0])?;
        let v1 = decode_val(chunk[1])?;
        let pad2 = chunk[2] == b'=';
        let pad3 = chunk[3] == b'=';

        if (pad2 || pad3) && !is_last {
            return Err("unexpected base64 padding before end".into());
        }
        if pad2 && !pad3 {
            return Err("malformed base64 padding".into());
        }

        let v2 = if pad2 { 0 } else { decode_val(chunk[2])? };
        let v3 = if pad3 { 0 } else { decode_val(chunk[3])? };
        let triple =
            (u32::from(v0) << 18) | (u32::from(v1) << 12) | (u32::from(v2) << 6) | u32::from(v3);

        out.push((triple >> 16) as u8);
        if !pad2 {
            out.push((triple >> 8) as u8);
        }
        if !pad3 {
            out.push(triple as u8);
        }
    }
    Ok(out)
}

fn decode_val(b: u8) -> Result<u8, String> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(format!("invalid base64 byte: 0x{b:02x}")),
    }
}

#[cfg(test)]
mod tests {
    use super::{decode, encode};

    #[test]
    fn rfc4648_vectors() {
        let cases = [
            (b"".as_slice(), ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
            (b"fooba", "Zm9vYmE="),
            (b"foobar", "Zm9vYmFy"),
        ];
        for (raw, enc) in cases {
            assert_eq!(encode(raw), enc);
            assert_eq!(decode(enc.as_bytes()).unwrap(), raw);
        }
    }

    #[test]
    fn decode_skips_whitespace_and_rejects_bad_input() {
        assert_eq!(decode(b"Zm9v\r\nYmFy").unwrap(), b"foobar");
        assert!(decode(b"abc").is_err());
        assert!(decode(b"ab=d").is_err());
        assert!(decode(b"a*cd").is_err());
    }

    #[test]
    fn basic_auth_credentials() {
        assert_eq!(encode(b"alice:secret"), "YWxpY2U6c2VjcmV0");
    }
}

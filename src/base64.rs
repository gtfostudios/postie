//! RFC 4648 Base64 encoder and decoder accelerated via quarantined `postie-hw` SIMD kernels.

/// 256-entry decode lookup table (`0xFF` = invalid / padding / whitespace).
const DEC_LUT: [u8; 256] = {
    let mut lut = [0xFFu8; 256];
    let mut i = 0usize;
    while i < 26 {
        lut[(b'A' as usize) + i] = i as u8;
        lut[(b'a' as usize) + i] = (i + 26) as u8;
        i += 1;
    }
    let mut d = 0usize;
    while d < 10 {
        lut[(b'0' as usize) + d] = (d + 52) as u8;
        d += 1;
    }
    lut[b'+' as usize] = 62;
    lut[b'/' as usize] = 63;
    lut
};

/// Encodes arbitrary bytes into standard Base64 with `=` padding using SIMD (`AVX2`/`SSSE3`/`NEON`).
#[must_use]
pub fn encode(input: &[u8]) -> String {
    let out_len = input.len().div_ceil(3) * 4;
    let mut buf = vec![0u8; out_len];
    let written = postie_hw::base64_encode_bytes(input, &mut buf);
    buf.truncate(written);
    String::from_utf8(buf).unwrap_or_default()
}

/// Decodes standard Base64, ignoring ASCII whitespace (`\r`, `\n`, spaces, tabs) without
/// copying the entire input buffer into a temporary allocation.
///
/// # Errors
/// Returns an error message on invalid characters or malformed padding.
pub fn decode(input: &[u8]) -> Result<Vec<u8>, String> {
    if input.is_empty() {
        return Ok(Vec::new());
    }
    let max_out = (input.len() / 4 + 1) * 3 + 16;
    let mut out = vec![0u8; max_out];
    let mut out_len = 0usize;

    let mut pos = 0usize;
    let mut rem = [0u8; 4];
    let mut rem_len = 0usize;
    let mut saw_padding = false;

    while pos < input.len() {
        // 1. Skip ASCII whitespace directly in-place.
        while pos < input.len() && input[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= input.len() {
            break;
        }
        if saw_padding {
            return Err("unexpected base64 padding before end".into());
        }

        // 2. Fast SIMD path when aligned to a 4-byte quantum (hits every 64B PEM line directly).
        if rem_len == 0 && input.len() - pos >= 4 {
            let (consumed, written) =
                postie_hw::base64_decode_clean_prefix(&input[pos..], &mut out[out_len..]);
            if consumed > 0 {
                pos += consumed;
                out_len += written;
                continue;
            }
        }

        // 3. Collect a 4-char quantum across whitespace or trailing `=` padding.
        while pos < input.len() && rem_len < 4 {
            let b = input[pos];
            pos += 1;
            if b.is_ascii_whitespace() {
                continue;
            }
            rem[rem_len] = b;
            rem_len += 1;
        }
        if rem_len < 4 {
            break;
        }

        let v0 = decode_val(rem[0])?;
        let v1 = decode_val(rem[1])?;
        let pad2 = rem[2] == b'=';
        let pad3 = rem[3] == b'=';
        if pad2 && !pad3 {
            return Err("malformed base64 padding".into());
        }
        let v2 = if pad2 { 0 } else { decode_val(rem[2])? };
        let v3 = if pad3 { 0 } else { decode_val(rem[3])? };
        let triple =
            (u32::from(v0) << 18) | (u32::from(v1) << 12) | (u32::from(v2) << 6) | u32::from(v3);

        out[out_len] = (triple >> 16) as u8;
        out_len += 1;
        if !pad2 {
            out[out_len] = (triple >> 8) as u8;
            out_len += 1;
        }
        if !pad3 {
            out[out_len] = triple as u8;
            out_len += 1;
        }
        rem_len = 0;
        if pad2 || pad3 {
            saw_padding = true;
        }
    }

    if rem_len != 0 {
        return Err("invalid base64 length".into());
    }
    out.truncate(out_len);
    Ok(out)
}

#[inline]
fn decode_val(b: u8) -> Result<u8, String> {
    let v = DEC_LUT[b as usize];
    if v & 0x80 != 0 {
        Err(format!("invalid base64 byte: 0x{b:02x}"))
    } else {
        Ok(v)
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
        assert!(decode(b"Zg==Zg==").is_err());
    }

    #[test]
    fn decode_multiline_pem_roundtrip() {
        let raw: Vec<u8> = (0..10_003).map(|i| ((i * 29 + 3) & 0xff) as u8).collect();
        let enc = encode(&raw);
        let mut pem = Vec::new();
        for line in enc.as_bytes().chunks(64) {
            pem.extend_from_slice(line);
            pem.extend_from_slice(b"\r\n");
        }
        assert_eq!(decode(&pem).unwrap(), raw);
    }

    #[test]
    fn basic_auth_credentials() {
        assert_eq!(encode(b"alice:secret"), "YWxpY2U6c2VjcmV0");
    }
}

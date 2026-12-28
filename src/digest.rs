//! Pure-Rust RFC 7616 HTTP Digest authentication (SHA-256, MD5, and `-sess` variants).

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static CNONCE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Digest algorithm negotiated from `WWW-Authenticate`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DigestAlgorithm {
    Md5,
    Md5Sess,
    Sha256,
    Sha256Sess,
}

impl DigestAlgorithm {
    fn parse(raw: Option<&str>) -> Option<Self> {
        let s = raw.unwrap_or("MD5").trim();
        if s.eq_ignore_ascii_case("MD5") {
            Some(Self::Md5)
        } else if s.eq_ignore_ascii_case("MD5-sess") {
            Some(Self::Md5Sess)
        } else if s.eq_ignore_ascii_case("SHA-256") {
            Some(Self::Sha256)
        } else if s.eq_ignore_ascii_case("SHA-256-sess") {
            Some(Self::Sha256Sess)
        } else {
            None
        }
    }

    const fn as_header_str(self) -> &'static str {
        match self {
            Self::Md5 => "MD5",
            Self::Md5Sess => "MD5-sess",
            Self::Sha256 => "SHA-256",
            Self::Sha256Sess => "SHA-256-sess",
        }
    }

    const fn priority(self) -> u8 {
        match self {
            Self::Sha256 => 4,
            Self::Sha256Sess => 3,
            Self::Md5 => 2,
            Self::Md5Sess => 1,
        }
    }

    fn hash_hex(self, data: &[u8]) -> String {
        match self {
            Self::Md5 | Self::Md5Sess => to_hex(&md5(data)),
            Self::Sha256 | Self::Sha256Sess => to_hex(&sha256(data)),
        }
    }

    const fn is_sess(self) -> bool {
        matches!(self, Self::Md5Sess | Self::Sha256Sess)
    }
}

/// Parsed `WWW-Authenticate: Digest ...` challenge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DigestChallenge {
    pub realm: String,
    pub nonce: String,
    pub opaque: Option<String>,
    pub algorithm: DigestAlgorithm,
    pub qop_auth: bool,
    pub stale: bool,
}

impl DigestChallenge {
    /// Selects the strongest supported Digest challenge from one or more `WWW-Authenticate` headers.
    #[must_use]
    pub fn select_from_headers<'a>(headers: impl IntoIterator<Item = &'a str>) -> Option<Self> {
        let mut best: Option<Self> = None;
        for hdr in headers {
            for chal in parse_digest_challenges(hdr) {
                let replace = best
                    .as_ref()
                    .is_none_or(|b| chal.algorithm.priority() > b.algorithm.priority());
                if replace {
                    best = Some(chal);
                }
            }
        }
        best
    }

    /// Formats an `Authorization: Digest ...` header value for a request.
    #[must_use]
    pub fn authorization_header(
        &self,
        username: &str,
        password: &str,
        method: &str,
        uri: &str,
        nc: u32,
        cnonce: &str,
    ) -> String {
        let alg = self.algorithm;
        let ha1_base = alg.hash_hex(format!("{username}:{}:{password}", self.realm).as_bytes());
        let ha1 = if alg.is_sess() {
            alg.hash_hex(format!("{ha1_base}:{}:{cnonce}", self.nonce).as_bytes())
        } else {
            ha1_base
        };
        let ha2 = alg.hash_hex(format!("{method}:{uri}").as_bytes());
        let nc_hex = format!("{nc:08x}");

        let response = if self.qop_auth {
            alg.hash_hex(format!("{ha1}:{}:{nc_hex}:{cnonce}:auth:{ha2}", self.nonce).as_bytes())
        } else {
            alg.hash_hex(format!("{ha1}:{}:{ha2}", self.nonce).as_bytes())
        };

        let mut out = format!(
            "Digest username=\"{}\", realm=\"{}\", nonce=\"{}\", uri=\"{}\", algorithm={}, response=\"{response}\"",
            escape_quoted(username),
            escape_quoted(&self.realm),
            escape_quoted(&self.nonce),
            escape_quoted(uri),
            alg.as_header_str(),
        );
        if self.qop_auth {
            out.push_str(&format!(
                ", qop=auth, nc={nc_hex}, cnonce=\"{}\"",
                escape_quoted(cnonce)
            ));
        }
        if let Some(op) = &self.opaque {
            out.push_str(&format!(", opaque=\"{}\"", escape_quoted(op)));
        }
        out
    }
}

/// Generates a per-request 16-hex client nonce without pulling extra RNG crates.
#[must_use]
pub fn generate_cnonce() -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};

    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u64(CNONCE_SEQ.fetch_add(1, Ordering::Relaxed));
    hasher.write_u32(std::process::id());
    hasher.write_u128(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos(),
    );
    let digest = sha256(&hasher.finish().to_be_bytes());
    to_hex(&digest[..8])
}

fn parse_digest_challenges(header: &str) -> Vec<DigestChallenge> {
    let mut out = Vec::new();
    let mut rest = header.trim();
    while !rest.is_empty() {
        let Some(pos) = find_digest_prefix(rest) else {
            break;
        };
        rest = rest[pos + 6..].trim_start();
        let (params, next) = parse_auth_params(rest);
        rest = next;

        let mut realm = None;
        let mut nonce = None;
        let mut opaque = None;
        let mut algorithm_raw = None;
        let mut qop_auth = false;
        let mut stale = false;

        for (k, v) in params {
            if k.eq_ignore_ascii_case("realm") {
                realm = Some(v);
            } else if k.eq_ignore_ascii_case("nonce") {
                nonce = Some(v);
            } else if k.eq_ignore_ascii_case("opaque") {
                opaque = Some(v);
            } else if k.eq_ignore_ascii_case("algorithm") {
                algorithm_raw = Some(v);
            } else if k.eq_ignore_ascii_case("qop") {
                if v.split(',')
                    .any(|tok| tok.trim().eq_ignore_ascii_case("auth"))
                {
                    qop_auth = true;
                }
            } else if k.eq_ignore_ascii_case("stale") {
                stale = v.eq_ignore_ascii_case("true");
            }
        }

        if let (Some(realm), Some(nonce), Some(algorithm)) = (
            realm,
            nonce,
            DigestAlgorithm::parse(algorithm_raw.as_deref()),
        ) {
            out.push(DigestChallenge {
                realm,
                nonce,
                opaque,
                algorithm,
                qop_auth,
                stale,
            });
        }
    }
    out
}

fn find_digest_prefix(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    if bytes.len() < 7 {
        return None;
    }
    let mut i = 0;
    while i + 6 < bytes.len() {
        let boundary_ok = i == 0 || bytes[i - 1] == b',' || bytes[i - 1].is_ascii_whitespace();
        if boundary_ok
            && bytes[i..i + 6].eq_ignore_ascii_case(b"digest")
            && bytes[i + 6].is_ascii_whitespace()
        {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn parse_auth_params(input: &str) -> (Vec<(String, String)>, &str) {
    let mut params = Vec::new();
    let mut s = input;
    loop {
        s = s.trim_start_matches(|c: char| c.is_ascii_whitespace() || c == ',');
        if s.is_empty() {
            break;
        }
        // Stop if a new auth scheme starts (token followed by whitespace rather than '=').
        let eq_pos = s.find('=');
        let ws_pos = s.find(|c: char| c.is_ascii_whitespace());
        if let Some(ws) = ws_pos {
            if eq_pos.is_none_or(|eq| ws < eq) {
                break;
            }
        }
        let Some(eq) = eq_pos else {
            break;
        };
        let key = s[..eq].trim().to_string();
        s = s[eq + 1..].trim_start();
        let val = if let Some(after_quote) = s.strip_prefix('"') {
            let mut v = String::new();
            let mut chars = after_quote.char_indices();
            let mut end_idx = after_quote.len();
            while let Some((i, ch)) = chars.next() {
                if ch == '\\' {
                    if let Some((_, esc)) = chars.next() {
                        v.push(esc);
                    }
                } else if ch == '"' {
                    end_idx = i + 1;
                    break;
                } else {
                    v.push(ch);
                }
            }
            s = &after_quote[end_idx..];
            v
        } else {
            let end = s
                .find(|c: char| c == ',' || c.is_ascii_whitespace())
                .unwrap_or(s.len());
            let v = s[..end].to_string();
            s = &s[end..];
            v
        };
        if !key.is_empty() {
            params.push((key, val));
        }
    }
    (params, s)
}

fn escape_quoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c == '\\' || c == '"' {
            out.push('\\');
        }
        if c != '\r' && c != '\n' && c != '\0' {
            out.push(c);
        }
    }
    out
}

fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Pure-Rust RFC 1321 MD5 digest (only for RFC 7616 HTTP Digest compatibility).
fn md5(input: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76a_a478,
        0xe8c7_b756,
        0x2420_70db,
        0xc1bd_ceee,
        0xf57c_0faf,
        0x4787_c62a,
        0xa830_4613,
        0xfd46_9501,
        0x6980_98d8,
        0x8b44_f7af,
        0xffff_5bb1,
        0x895c_d7be,
        0x6b90_1122,
        0xfd98_7193,
        0xa679_438e,
        0x49b4_0821,
        0xf61e_2562,
        0xc040_b340,
        0x265e_5a51,
        0xe9b6_c7aa,
        0xd62f_105d,
        0x0244_1453,
        0xd8a1_e681,
        0xe7d3_fbc8,
        0x21e1_cde6,
        0xc337_07d6,
        0xf4d5_0d87,
        0x455a_14ed,
        0xa9e3_e905,
        0xfcef_a3f8,
        0x676f_02d9,
        0x8d2a_4c8a,
        0xfffa_3942,
        0x8771_f681,
        0x6d9d_6122,
        0xfde5_380c,
        0xa4be_ea44,
        0x4bde_cfa9,
        0xf6bb_4b60,
        0xbebf_bc70,
        0x289b_7ec6,
        0xeaa1_27fa,
        0xd4ef_3085,
        0x0488_1d05,
        0xd9d4_d039,
        0xe6db_99e5,
        0x1fa2_7cf8,
        0xc4ac_5665,
        0xf429_2244,
        0x432a_ff97,
        0xab94_23a7,
        0xfc93_a039,
        0x655b_59c3,
        0x8f0c_cc92,
        0xffef_f47d,
        0x8584_5dd1,
        0x6fa8_7e4f,
        0xfe2c_e6e0,
        0xa301_4314,
        0x4e08_11a1,
        0xf753_7e82,
        0xbd3a_f235,
        0x2ad7_d2bb,
        0xeb86_d391,
    ];

    let mut msg = input.to_vec();
    let bit_len = (input.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let mut a0 = 0x6745_2301u32;
    let mut b0 = 0xefcd_ab89u32;
    let mut c0 = 0x98ba_dcfeu32;
    let mut d0 = 0x1032_5476u32;

    for chunk in msg.as_chunks::<64>().0 {
        let mut m = [0u32; 16];
        for (i, w) in m.iter_mut().enumerate() {
            let b = &chunk[i * 4..i * 4 + 4];
            *w = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | (!b & d), i),
                16..=31 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let tmp = f.wrapping_add(a).wrapping_add(K[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(tmp.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

/// Pure-Rust FIPS 180-4 SHA-256 digest.
fn sha256(input: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];

    let mut msg = input.to_vec();
    let bit_len = (input.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut h: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];

    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            let b = &chunk[i * 4..i * 4 + 4];
            w[i] = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn md5_and_sha256_known_vectors() {
        assert_eq!(to_hex(&md5(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            to_hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn prefers_sha256_over_md5_and_computes_rfc7616_vector() {
        let headers = [
            "Digest realm=\"http-auth@example.org\", qop=\"auth, auth-int\", algorithm=MD5, nonce=\"7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v\", opaque=\"FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS\"",
            "Digest realm=\"http-auth@example.org\", qop=\"auth\", algorithm=SHA-256, nonce=\"7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v\", opaque=\"FQhe/qaU925kfnzjCev0ciny7QMkPqMAFRtzCUYo5tdS\"",
        ];
        let chal = DigestChallenge::select_from_headers(headers).unwrap();
        assert_eq!(chal.algorithm, DigestAlgorithm::Sha256);
        assert!(chal.qop_auth);

        // RFC 7616 §3.9.1 SHA-256 test vector
        let hdr = chal.authorization_header(
            "Mufasa",
            "Circle of Life",
            "GET",
            "/dir/index.html",
            1,
            "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ",
        );
        assert!(hdr.contains(
            "response=\"753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1\""
        ));
    }

    #[test]
    fn md5_digest_vector() {
        let headers = ["Digest realm=\"testrealm@host.com\", qop=\"auth\", nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\", opaque=\"5ccc069c403ebaf9f0171e9517f40e41\""];
        let chal = DigestChallenge::select_from_headers(headers).unwrap();
        assert_eq!(chal.algorithm, DigestAlgorithm::Md5);
        let hdr = chal.authorization_header(
            "Mufasa",
            "Circle Of Life",
            "GET",
            "/dir/index.html",
            1,
            "0a4f113b",
        );
        assert!(hdr.contains("response=\"6629fae49393a05397450978507c4ef1\""));
    }
}

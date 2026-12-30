//! Clean-room RFC 7541 HPACK encoder and decoder with Huffman coding and dynamic table.

use std::collections::VecDeque;

use crate::error::PostieError;

/// Decoded HPACK header name/value byte pairs.
pub type HeaderList = Vec<(Vec<u8>, Vec<u8>)>;

/// Default RFC 7541 §6.5.2 dynamic table size limit (4096 bytes).
pub const DEFAULT_TABLE_SIZE: usize = 4096;

/// Complete 61-entry RFC 7541 Appendix A static table (1-indexed: entry 1 is index 0).
const STATIC_TABLE: &[(&[u8], &[u8]); 61] = &[
    (b":authority", b""),
    (b":method", b"GET"),
    (b":method", b"POST"),
    (b":path", b"/"),
    (b":path", b"/index.html"),
    (b":scheme", b"http"),
    (b":scheme", b"https"),
    (b":status", b"200"),
    (b":status", b"204"),
    (b":status", b"206"),
    (b":status", b"304"),
    (b":status", b"400"),
    (b":status", b"404"),
    (b":status", b"500"),
    (b"accept-charset", b""),
    (b"accept-encoding", b"gzip, deflate"),
    (b"accept-language", b""),
    (b"accept-ranges", b""),
    (b"accept", b""),
    (b"access-control-allow-origin", b""),
    (b"age", b""),
    (b"allow", b""),
    (b"authorization", b""),
    (b"cache-control", b""),
    (b"content-disposition", b""),
    (b"content-encoding", b""),
    (b"content-language", b""),
    (b"content-length", b""),
    (b"content-location", b""),
    (b"content-range", b""),
    (b"content-type", b""),
    (b"cookie", b""),
    (b"date", b""),
    (b"etag", b""),
    (b"expect", b""),
    (b"expires", b""),
    (b"from", b""),
    (b"host", b""),
    (b"if-match", b""),
    (b"if-modified-since", b""),
    (b"if-none-match", b""),
    (b"if-range", b""),
    (b"if-unmodified-since", b""),
    (b"last-modified", b""),
    (b"link", b""),
    (b"location", b""),
    (b"max-forwards", b""),
    (b"proxy-authenticate", b""),
    (b"proxy-authorization", b""),
    (b"range", b""),
    (b"referer", b""),
    (b"refresh", b""),
    (b"retry-after", b""),
    (b"server", b""),
    (b"set-cookie", b""),
    (b"strict-transport-security", b""),
    (b"transfer-encoding", b""),
    (b"user-agent", b""),
    (b"vary", b""),
    (b"via", b""),
    (b"www-authenticate", b""),
];

/// RFC 7541 Appendix B canonical Huffman code bit lengths for symbols `0..=255` + EOS (`256`).
const HUFFMAN_LENGTHS: [u8; 257] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28,
    28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5,
    5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6,
    6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22,
    23, 23, 23, 23, 23, 24, 23, 24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22,
    21, 20, 22, 22, 23, 23, 21, 23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20,
    22, 22, 22, 23, 22, 22, 23, 26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19,
    21, 26, 27, 27, 26, 27, 24, 21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22,
    22, 25, 25, 24, 24, 26, 23, 26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26, 30,
];

/// Binary trie node used strictly during one-time 4-bit nibble DFA construction.
/// Children `< 256` are internal states; children `>= 256` encode leaf symbols (`child - 256`).
struct HuffNode {
    children: [u16; 2],
}

/// 4-bit nibble DFA transition entry (packed 3 bytes -> 16 KiB total L1d-resident table).
#[derive(Clone, Copy, Default)]
struct NibbleEntry {
    next: u8,
    sym: u8,
    flags: u8,
}

const FLAG_SYM: u8 = 1;
const FLAG_FAIL: u8 = 2;

struct HuffDfa {
    trans: [[NibbleEntry; 16]; 256],
    /// True strictly for the 8 valid trailing-padding states (0..=7 consecutive `1`-bits from root).
    accept: [bool; 256],
}

/// Derives the canonical RFC 7541 Huffman codes `(code, bit_len)` from bit lengths.
fn build_canonical_codes() -> [(u32, u8); 257] {
    let mut codes = [(0u32, 0u8); 257];
    let mut code = 0u32;
    for len in 1u8..=30u8 {
        for sym in 0..257 {
            if HUFFMAN_LENGTHS[sym] == len {
                codes[sym] = (code, len);
                code = code.wrapping_add(1);
            }
        }
        code <<= 1;
    }
    codes
}

fn build_huffman_dfa() -> Box<HuffDfa> {
    let codes = build_canonical_codes();
    let mut nodes = Vec::with_capacity(256);
    nodes.push(HuffNode { children: [0, 0] });

    // 1. Build complete 257-leaf binary trie (strictly 256 internal states: 0..=255).
    for (sym, &(code, len)) in codes.iter().enumerate() {
        let mut cur = 0usize;
        for bit_idx in (1..len).rev() {
            let bit = ((code >> bit_idx) & 1) as usize;
            let next = nodes[cur].children[bit];
            if next == 0 {
                let id = nodes.len() as u16;
                nodes.push(HuffNode { children: [0, 0] });
                nodes[cur].children[bit] = id;
                cur = id as usize;
            } else {
                cur = next as usize;
            }
        }
        let last_bit = (code & 1) as usize;
        nodes[cur].children[last_bit] = 256 + sym as u16;
    }
    debug_assert_eq!(nodes.len(), 256);

    // 2. Compile 256 x 16 nibble transition table (min code len is 5 bits => <= 1 sym per nibble).
    let mut dfa = Box::new(HuffDfa {
        trans: [[NibbleEntry::default(); 16]; 256],
        accept: [false; 256],
    });
    for (state, row) in dfa.trans.iter_mut().enumerate() {
        for (nibble, slot) in row.iter_mut().enumerate() {
            let mut cur = state;
            let mut sym = 0u8;
            let mut flags = 0u8;
            for shift in (0..4).rev() {
                let bit = (nibble >> shift) & 1;
                let child = nodes[cur].children[bit];
                if child >= 256 {
                    let s = child - 256;
                    if s == 256 {
                        flags = FLAG_FAIL;
                        break;
                    }
                    sym = s as u8;
                    flags |= FLAG_SYM;
                    cur = 0;
                } else {
                    cur = child as usize;
                }
            }
            *slot = NibbleEntry {
                next: cur as u8,
                sym,
                flags,
            };
        }
    }

    // 3. Mark valid end-of-string padding states (0..=7 consecutive `1`-bits from root).
    let mut cur = 0usize;
    for _ in 0..=7 {
        dfa.accept[cur] = true;
        cur = nodes[cur].children[1] as usize;
    }
    dfa
}

static HUFF_DFA: std::sync::OnceLock<Box<HuffDfa>> = std::sync::OnceLock::new();

/// Encodes an integer with an `n`-bit prefix (`1..=8`) per RFC 7541 §5.1.
pub fn encode_int(out: &mut Vec<u8>, mut value: u64, prefix_bits: u8, prefix_mask: u8) {
    let max_prefix = (1u64 << prefix_bits) - 1;
    if value < max_prefix {
        out.push(prefix_mask | (value as u8));
        return;
    }
    out.push(prefix_mask | (max_prefix as u8));
    value -= max_prefix;
    while value >= 128 {
        out.push(((value & 0x7f) as u8) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

/// Decodes an integer with an `n`-bit prefix (`1..=8`) per RFC 7541 §5.1.
/// Returns `(value, bytes_consumed)`.
///
/// # Errors
/// Returns [`PostieError::Http2Protocol`] on truncated input or integer overflow.
pub fn decode_int(data: &[u8], prefix_bits: u8) -> Result<(u64, usize), PostieError> {
    if data.is_empty() {
        return Err(PostieError::Http2Protocol("HPACK truncated integer".into()));
    }
    let max_prefix = (1u64 << prefix_bits) - 1;
    let mut val = u64::from(data[0]) & max_prefix;
    if val < max_prefix {
        return Ok((val, 1));
    }
    let mut m = 0u32;
    let mut pos = 1usize;
    loop {
        if pos >= data.len() {
            return Err(PostieError::Http2Protocol("HPACK truncated varint".into()));
        }
        let b = data[pos];
        pos += 1;
        if m >= 63 {
            return Err(PostieError::Http2Protocol("HPACK integer overflow".into()));
        }
        let shifted = u64::from(b & 0x7f)
            .checked_shl(m)
            .ok_or_else(|| PostieError::Http2Protocol("HPACK integer shift overflow".into()))?;
        val = val
            .checked_add(shifted)
            .ok_or_else(|| PostieError::Http2Protocol("HPACK integer add overflow".into()))?;
        m += 7;
        if b & 0x80 == 0 {
            return Ok((val, pos));
        }
    }
}

/// Decodes an RFC 7541 Appendix B Huffman-encoded byte slice via a 4-bit nibble DFA.
///
/// # Errors
/// Returns [`PostieError::Http2Protocol`] on EOS symbol inside data or invalid padding (>7 bits or non-1s).
pub fn huffman_decode(data: &[u8]) -> Result<Vec<u8>, PostieError> {
    let dfa = HUFF_DFA.get_or_init(build_huffman_dfa);
    let mut out = Vec::with_capacity(data.len().saturating_mul(2));
    let mut state = 0usize;

    for &byte in data {
        let hi = dfa.trans[state][(byte >> 4) as usize];
        if hi.flags & FLAG_FAIL != 0 {
            return Err(PostieError::Http2Protocol(
                "HPACK EOS symbol in string".into(),
            ));
        }
        if hi.flags & FLAG_SYM != 0 {
            out.push(hi.sym);
        }
        state = hi.next as usize;

        let lo = dfa.trans[state][(byte & 0x0f) as usize];
        if lo.flags & FLAG_FAIL != 0 {
            return Err(PostieError::Http2Protocol(
                "HPACK EOS symbol in string".into(),
            ));
        }
        if lo.flags & FLAG_SYM != 0 {
            out.push(lo.sym);
        }
        state = lo.next as usize;
    }

    if !dfa.accept[state] {
        return Err(PostieError::Http2Protocol(
            "HPACK invalid Huffman padding".into(),
        ));
    }
    Ok(out)
}

/// Encodes a literal byte string without Huffman compression (simple, fast, zero-branch).
pub fn encode_string_raw(out: &mut Vec<u8>, s: &[u8]) {
    encode_int(out, s.len() as u64, 7, 0x00);
    out.extend_from_slice(s);
}

fn decode_string(data: &[u8]) -> Result<(Vec<u8>, usize), PostieError> {
    if data.is_empty() {
        return Err(PostieError::Http2Protocol("HPACK truncated string".into()));
    }
    let huffman = (data[0] & 0x80) != 0;
    let (len, hdr_len) = decode_int(data, 7)?;
    let len_usize = usize::try_from(len)
        .map_err(|_| PostieError::Http2Protocol("HPACK string too large".into()))?;
    let end = hdr_len
        .checked_add(len_usize)
        .ok_or_else(|| PostieError::Http2Protocol("HPACK string length overflow".into()))?;
    if end > data.len() {
        return Err(PostieError::Http2Protocol(
            "HPACK string past buffer end".into(),
        ));
    }
    let slice = &data[hdr_len..end];
    let val = if huffman {
        huffman_decode(slice)?
    } else {
        slice.to_vec()
    };
    Ok((val, end))
}

/// Stateful HPACK decoder maintaining the RFC 7541 dynamic table.
#[derive(Debug, Clone)]
pub struct Decoder {
    dynamic: VecDeque<(Vec<u8>, Vec<u8>)>,
    dynamic_size: usize,
    max_size: usize,
    protocol_max_size: usize,
}

impl Default for Decoder {
    fn default() -> Self {
        Self::new(DEFAULT_TABLE_SIZE)
    }
}

impl Decoder {
    #[must_use]
    pub fn new(max_size: usize) -> Self {
        Self {
            dynamic: VecDeque::new(),
            dynamic_size: 0,
            max_size,
            protocol_max_size: max_size,
        }
    }

    /// Updates the maximum table size allowed by our peer SETTINGS.
    pub fn set_max_allowed_table_size(&mut self, max_size: usize) {
        self.protocol_max_size = max_size;
        if self.max_size > max_size {
            self.max_size = max_size;
            self.evict();
        }
    }

    fn lookup(&self, index: usize) -> Result<(Vec<u8>, Vec<u8>), PostieError> {
        if index == 0 {
            return Err(PostieError::Http2Protocol(
                "HPACK index 0 is invalid".into(),
            ));
        }
        if index <= STATIC_TABLE.len() {
            let (k, v) = STATIC_TABLE[index - 1];
            return Ok((k.to_vec(), v.to_vec()));
        }
        let dyn_idx = index - STATIC_TABLE.len() - 1;
        self.dynamic.get(dyn_idx).cloned().ok_or_else(|| {
            PostieError::Http2Protocol(format!("HPACK dynamic index {index} out of range"))
        })
    }

    /// Looks up strictly the header name without cloning the value (avoids wasted alloc on literals).
    fn lookup_name(&self, index: usize) -> Result<Vec<u8>, PostieError> {
        if index == 0 {
            return Err(PostieError::Http2Protocol(
                "HPACK index 0 is invalid".into(),
            ));
        }
        if index <= STATIC_TABLE.len() {
            return Ok(STATIC_TABLE[index - 1].0.to_vec());
        }
        let dyn_idx = index - STATIC_TABLE.len() - 1;
        self.dynamic
            .get(dyn_idx)
            .map(|(k, _)| k.clone())
            .ok_or_else(|| {
                PostieError::Http2Protocol(format!("HPACK dynamic index {index} out of range"))
            })
    }

    fn insert(&mut self, name: Vec<u8>, value: Vec<u8>) {
        let entry_size = name.len() + value.len() + 32;
        if entry_size > self.max_size {
            self.dynamic.clear();
            self.dynamic_size = 0;
            return;
        }
        self.dynamic.push_front((name, value));
        self.dynamic_size += entry_size;
        self.evict();
    }

    fn evict(&mut self) {
        while self.dynamic_size > self.max_size {
            if let Some((n, v)) = self.dynamic.pop_back() {
                self.dynamic_size -= n.len() + v.len() + 32;
            } else {
                self.dynamic_size = 0;
                break;
            }
        }
    }

    /// Decodes a complete HPACK header block into `(name, value)` byte pairs.
    ///
    /// # Errors
    /// Returns [`PostieError::Http2Protocol`] on malformed representations or invalid table updates.
    pub fn decode_block(&mut self, block: &[u8]) -> Result<HeaderList, PostieError> {
        const MAX_DECODED_HEADER_BYTES: usize = 64 * 1024;
        let mut pos = 0usize;
        let mut decoded_bytes = 0usize;
        let mut headers = Vec::with_capacity(16);
        let mut saw_non_size_update = false;

        while pos < block.len() {
            let b = block[pos];
            let pair = if b & 0x80 != 0 {
                // Indexed Header Field (§6.1)
                saw_non_size_update = true;
                let (idx, n) = decode_int(&block[pos..], 7)?;
                pos += n;
                let idx = usize::try_from(idx)
                    .map_err(|_| PostieError::Http2Protocol("HPACK index overflow".into()))?;
                Some(self.lookup(idx)?)
            } else if b & 0x40 != 0 {
                // Literal Header Field with Incremental Indexing (§6.2.1)
                saw_non_size_update = true;
                let (idx, n) = decode_int(&block[pos..], 6)?;
                pos += n;
                let name = if idx == 0 {
                    let (s, sn) = decode_string(&block[pos..])?;
                    pos += sn;
                    s
                } else {
                    let idx = usize::try_from(idx)
                        .map_err(|_| PostieError::Http2Protocol("HPACK index overflow".into()))?;
                    self.lookup_name(idx)?
                };
                let (val, vn) = decode_string(&block[pos..])?;
                pos += vn;
                self.insert(name.clone(), val.clone());
                Some((name, val))
            } else if b & 0x20 != 0 {
                // Dynamic Table Size Update (§6.3)
                if saw_non_size_update {
                    return Err(PostieError::Http2Protocol(
                        "HPACK dynamic table size update after header".into(),
                    ));
                }
                let (new_size, n) = decode_int(&block[pos..], 5)?;
                pos += n;
                let sz = usize::try_from(new_size)
                    .map_err(|_| PostieError::Http2Protocol("HPACK table size overflow".into()))?;
                if sz > self.protocol_max_size {
                    return Err(PostieError::Http2Protocol(
                        "HPACK table size exceeds SETTINGS limit".into(),
                    ));
                }
                self.max_size = sz;
                self.evict();
                None
            } else {
                // Literal Header Field without Indexing (§6.2.2) or Never Indexed (§6.2.3)
                saw_non_size_update = true;
                let (idx, n) = decode_int(&block[pos..], 4)?;
                pos += n;
                let name = if idx == 0 {
                    let (s, sn) = decode_string(&block[pos..])?;
                    pos += sn;
                    s
                } else {
                    let idx = usize::try_from(idx)
                        .map_err(|_| PostieError::Http2Protocol("HPACK index overflow".into()))?;
                    self.lookup_name(idx)?
                };
                let (val, vn) = decode_string(&block[pos..])?;
                pos += vn;
                Some((name, val))
            };
            if let Some((k, v)) = pair {
                decoded_bytes = decoded_bytes
                    .saturating_add(k.len())
                    .saturating_add(v.len())
                    .saturating_add(32);
                if decoded_bytes > MAX_DECODED_HEADER_BYTES {
                    return Err(PostieError::Http2Protocol(
                        "decoded HPACK header list exceeds 64 KiB cap".into(),
                    ));
                }
                headers.push((k, v));
            }
        }

        Ok(headers)
    }
}

/// O(1) length-bucketed static table lookup returning `(exact_index, name_index)` (1-indexed).
#[inline]
fn lookup_static_table(nb: &[u8], vb: &[u8]) -> (Option<u64>, Option<u64>) {
    match nb.len() {
        3 => match nb {
            b"age" => (None, Some(21)),
            b"via" => (None, Some(60)),
            _ => (None, None),
        },
        4 => match nb {
            b"date" => (None, Some(33)),
            b"etag" => (None, Some(34)),
            b"from" => (None, Some(37)),
            b"host" => (None, Some(38)),
            b"link" => (None, Some(45)),
            b"vary" => (None, Some(59)),
            _ => (None, None),
        },
        5 => match nb {
            b":path" => match vb {
                b"/" => (Some(4), Some(4)),
                b"/index.html" => (Some(5), Some(4)),
                _ => (None, Some(4)),
            },
            b"allow" => (None, Some(22)),
            b"range" => (None, Some(50)),
            _ => (None, None),
        },
        6 => match nb {
            b"accept" => (None, Some(19)),
            b"cookie" => (None, Some(32)),
            b"expect" => (None, Some(35)),
            b"server" => (None, Some(54)),
            _ => (None, None),
        },
        7 => match nb {
            b":method" => match vb {
                b"GET" => (Some(2), Some(2)),
                b"POST" => (Some(3), Some(2)),
                _ => (None, Some(2)),
            },
            b":scheme" => match vb {
                b"http" => (Some(6), Some(6)),
                b"https" => (Some(7), Some(6)),
                _ => (None, Some(6)),
            },
            b":status" => match vb {
                b"200" => (Some(8), Some(8)),
                b"204" => (Some(9), Some(8)),
                b"206" => (Some(10), Some(8)),
                b"304" => (Some(11), Some(8)),
                b"400" => (Some(12), Some(8)),
                b"404" => (Some(13), Some(8)),
                b"500" => (Some(14), Some(8)),
                _ => (None, Some(8)),
            },
            b"expires" => (None, Some(36)),
            b"referer" => (None, Some(51)),
            b"refresh" => (None, Some(52)),
            _ => (None, None),
        },
        8 => match nb {
            b"if-match" => (None, Some(39)),
            b"if-range" => (None, Some(42)),
            b"location" => (None, Some(46)),
            _ => (None, None),
        },
        10 => match nb {
            b":authority" => (None, Some(1)),
            b"set-cookie" => (None, Some(55)),
            b"user-agent" => (None, Some(58)),
            _ => (None, None),
        },
        11 => match nb {
            b"retry-after" => (None, Some(53)),
            _ => (None, None),
        },
        12 => match nb {
            b"content-type" => (None, Some(31)),
            b"max-forwards" => (None, Some(47)),
            _ => (None, None),
        },
        13 => match nb {
            b"accept-ranges" => (None, Some(18)),
            b"authorization" => (None, Some(23)),
            b"cache-control" => (None, Some(24)),
            b"content-range" => (None, Some(30)),
            b"if-none-match" => (None, Some(41)),
            b"last-modified" => (None, Some(44)),
            _ => (None, None),
        },
        14 => match nb {
            b"accept-charset" => (None, Some(15)),
            b"content-length" => (None, Some(28)),
            _ => (None, None),
        },
        15 => match nb {
            b"accept-encoding" => {
                if vb == b"gzip, deflate" {
                    (Some(16), Some(16))
                } else {
                    (None, Some(16))
                }
            }
            b"accept-language" => (None, Some(17)),
            _ => (None, None),
        },
        16 => match nb {
            b"content-encoding" => (None, Some(26)),
            b"content-language" => (None, Some(27)),
            b"content-location" => (None, Some(29)),
            b"www-authenticate" => (None, Some(61)),
            _ => (None, None),
        },
        17 => match nb {
            b"if-modified-since" => (None, Some(40)),
            b"transfer-encoding" => (None, Some(57)),
            _ => (None, None),
        },
        18 => match nb {
            b"proxy-authenticate" => (None, Some(48)),
            _ => (None, None),
        },
        19 => match nb {
            b"content-disposition" => (None, Some(25)),
            b"if-unmodified-since" => (None, Some(43)),
            b"proxy-authorization" => (None, Some(49)),
            _ => (None, None),
        },
        25 => match nb {
            b"strict-transport-security" => (None, Some(56)),
            _ => (None, None),
        },
        27 => match nb {
            b"access-control-allow-origin" => (None, Some(20)),
            _ => (None, None),
        },
        _ => (None, None),
    }
}

/// Encodes request headers into an HPACK block using O(1) static table hits, zero-alloc stack
/// lowercasing, and never-indexed (`0x10`) literals for `authorization` and `cookie`.
pub fn encode_request_headers(out: &mut Vec<u8>, headers: &[(&str, &str)]) {
    out.clear();
    let mut stack_buf = [0u8; 64];
    let mut heap_buf = Vec::new();

    for &(name, value) in headers {
        let raw_nb = name.as_bytes();
        // Fast path: already lowercase (typical in `build_h2_headers`) -> 0 copies, 0 allocs.
        let nb: &[u8] = if !raw_nb.iter().any(u8::is_ascii_uppercase) {
            raw_nb
        } else if raw_nb.len() <= stack_buf.len() {
            stack_buf[..raw_nb.len()].copy_from_slice(raw_nb);
            postie_hw::ascii_to_lowercase_in_place(&mut stack_buf[..raw_nb.len()]);
            &stack_buf[..raw_nb.len()]
        } else {
            heap_buf.clear();
            heap_buf.extend_from_slice(raw_nb);
            postie_hw::ascii_to_lowercase_in_place(&mut heap_buf);
            &heap_buf
        };
        let vb = value.as_bytes();

        // Skip HTTP/1.1 connection-specific headers prohibited by RFC 9113 §8.2.2.
        if matches!(
            nb,
            b"connection" | b"keep-alive" | b"proxy-connection" | b"transfer-encoding" | b"upgrade"
        ) {
            continue;
        }

        let sensitive = matches!(nb, b"authorization" | b"cookie");
        let (exact_idx, name_idx) = lookup_static_table(nb, vb);

        if !sensitive {
            if let Some(idx) = exact_idx {
                encode_int(out, idx, 7, 0x80);
                continue;
            }
        }

        let prefix_mask = if sensitive { 0x10 } else { 0x00 };
        if let Some(idx) = name_idx {
            encode_int(out, idx, 4, prefix_mask);
        } else {
            out.push(prefix_mask);
            encode_string_raw(out, nb);
        }
        encode_string_raw(out, vb);
    }
}

#[cfg(test)]
mod tests {
    use super::{decode_int, encode_int, encode_request_headers, Decoder, HUFFMAN_LENGTHS};

    fn from_hex(s: &str) -> Vec<u8> {
        let clean: String = s.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        (0..clean.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn huffman_lengths_satisfy_kraft_equality() {
        let sum: u64 = HUFFMAN_LENGTHS.iter().map(|&l| 1u64 << (30 - l)).sum();
        assert_eq!(sum, 1u64 << 30, "RFC 7541 Huffman tree must be complete");
    }

    #[test]
    fn rfc7541_c1_integer_vectors() {
        let mut buf = Vec::new();
        encode_int(&mut buf, 10, 5, 0);
        assert_eq!(buf, [0x0a]);
        assert_eq!(decode_int(&buf, 5).unwrap(), (10, 1));

        buf.clear();
        encode_int(&mut buf, 1337, 5, 0);
        assert_eq!(buf, [0x1f, 0x9a, 0x0a]);
        assert_eq!(decode_int(&buf, 5).unwrap(), (1337, 3));

        buf.clear();
        encode_int(&mut buf, 42, 8, 0);
        assert_eq!(buf, [0x2a]);
        assert_eq!(decode_int(&buf, 8).unwrap(), (42, 1));
    }

    #[test]
    fn rfc7541_c3_and_c4_requests_and_dynamic_table() {
        // Appendix C.4.1 (Huffman-coded first request)
        let mut dec = Decoder::default();
        let h1 = dec
            .decode_block(&from_hex("8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff"))
            .unwrap();
        assert_eq!(
            h1,
            vec![
                (b":method".to_vec(), b"GET".to_vec()),
                (b":scheme".to_vec(), b"http".to_vec()),
                (b":path".to_vec(), b"/".to_vec()),
                (b":authority".to_vec(), b"www.example.com".to_vec()),
            ]
        );

        // Appendix C.4.2 (reuses :authority from dynamic table + Huffman cache-control)
        let h2 = dec
            .decode_block(&from_hex("8286 84be 5886 a8eb 1064 9cbf"))
            .unwrap();
        assert_eq!(
            h2,
            vec![
                (b":method".to_vec(), b"GET".to_vec()),
                (b":scheme".to_vec(), b"http".to_vec()),
                (b":path".to_vec(), b"/".to_vec()),
                (b":authority".to_vec(), b"www.example.com".to_vec()),
                (b"cache-control".to_vec(), b"no-cache".to_vec()),
            ]
        );
    }

    #[test]
    fn rfc7541_c6_eviction_and_sensitive_headers() {
        // Appendix C.6.1 / C.6.2 / C.6.3 with 256-byte dynamic table cap
        let mut dec = Decoder::new(256);
        let _ = dec
            .decode_block(&from_hex(
                "4882 6402 5885 aec3 771a 4b61 96d0 7abe 9410 54d4 44a8 2005 9504 0b81 66e0 82a6 2d1b ff6e 919d 29ad 1718 63c7 8f0b 97c8 e9ae 82ae 43d3",
            ))
            .unwrap();
        let r2 = dec.decode_block(&from_hex("4883 640e ffc1 c0bf")).unwrap();
        assert_eq!(r2[0], (b":status".to_vec(), b"307".to_vec()));
        assert_eq!(
            r2[3],
            (b"location".to_vec(), b"https://www.example.com".to_vec())
        );

        // Encoder marks authorization/cookie as never-indexed (0x10..0x1f) and strips Connection
        let mut encoded = Vec::new();
        encode_request_headers(
            &mut encoded,
            &[
                (":method", "GET"),
                ("authorization", "Basic YWJj"),
                ("connection", "close"),
            ],
        );
        assert_eq!(encoded[0], 0x82); // static index 2 (:method GET)
        assert_eq!(encoded[1] & 0xf0, 0x10); // never-indexed nibble
        let mut dec2 = Decoder::default();
        let out = dec2.decode_block(&encoded).unwrap();
        assert_eq!(out.len(), 2);
        assert_eq!(out[1].0, b"authorization");
    }
}

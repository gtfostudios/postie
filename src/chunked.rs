//! Zero-copy streaming RFC 9112 chunked transfer-encoding decoder.

use std::io::Write;

use crate::error::PostieError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    ReadSize {
        size: u64,
        digits: usize,
        in_ext: bool,
        saw_cr: bool,
    },
    ReadData {
        remaining: u64,
    },
    ReadDataCr,
    ReadDataLf,
    ReadTrailers {
        at_line_start: bool,
        saw_cr: bool,
    },
    Done,
}

const MAX_TRAILER_BYTES: usize = 64 * 1024;

/// Incremental chunked transfer decoder using O(1) body state and bounded trailer capture.
pub struct ChunkDecoder {
    state: State,
    decoded_bytes: u64,
    trailer_line: Vec<u8>,
    trailer_bytes: usize,
    trailers: Vec<(String, String)>,
}

impl Default for ChunkDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl ChunkDecoder {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: State::ReadSize {
                size: 0,
                digits: 0,
                in_ext: false,
                saw_cr: false,
            },
            decoded_bytes: 0,
            trailer_line: Vec::new(),
            trailer_bytes: 0,
            trailers: Vec::new(),
        }
    }

    #[must_use]
    pub const fn is_done(&self) -> bool {
        matches!(self.state, State::Done)
    }

    #[must_use]
    pub const fn decoded_bytes(&self) -> u64 {
        self.decoded_bytes
    }

    /// Returns captured trailing headers once decoding finishes.
    #[must_use]
    pub fn trailers(&self) -> &[(String, String)] {
        &self.trailers
    }

    /// Takes ownership of captured trailing headers.
    pub fn take_trailers(&mut self) -> Vec<(String, String)> {
        std::mem::take(&mut self.trailers)
    }

    /// Decodes chunked bytes from `input`, writing payload slices directly to `out`.
    /// Returns the number of input bytes consumed.
    ///
    /// # Errors
    /// Returns [`PostieError::TransportIo`] on invalid chunk framing or overflow, and
    /// [`PostieError::OutputWrite`] if `out` fails to write.
    pub fn decode<W: Write>(&mut self, input: &[u8], out: &mut W) -> Result<usize, PostieError> {
        let mut idx = 0;

        while idx < input.len() && !matches!(self.state, State::Done) {
            match self.state {
                // 1. Parse hexadecimal chunk size and optional ';ext' until CRLF.
                State::ReadSize {
                    mut size,
                    mut digits,
                    mut in_ext,
                    mut saw_cr,
                } => {
                    while idx < input.len() {
                        if in_ext && !saw_cr {
                            // Bulk-skip chunk extension parameters until CR via SIMD scan.
                            let cr = postie_hw::scan_byte(input, b'\r', idx);
                            if cr >= input.len() {
                                idx = input.len();
                                break;
                            }
                            idx = cr + 1;
                            saw_cr = true;
                            continue;
                        }
                        let b = input[idx];
                        idx += 1;

                        if saw_cr {
                            if b != b'\n' {
                                return Err(PostieError::TransportIo(
                                    "malformed chunk size CRLF".into(),
                                ));
                            }
                            if digits == 0 {
                                return Err(PostieError::TransportIo(
                                    "missing chunk size digits".into(),
                                ));
                            }
                            self.state = if size == 0 {
                                State::ReadTrailers {
                                    at_line_start: true,
                                    saw_cr: false,
                                }
                            } else {
                                State::ReadData { remaining: size }
                            };
                            break;
                        } else if b == b'\r' {
                            saw_cr = true;
                        } else if b == b';' {
                            if digits == 0 {
                                return Err(PostieError::TransportIo(
                                    "missing chunk size before extension".into(),
                                ));
                            }
                            in_ext = true;
                        } else if let Some(val) = hex_value(b) {
                            size = size
                                .checked_mul(16)
                                .and_then(|s| s.checked_add(u64::from(val)))
                                .ok_or_else(|| {
                                    PostieError::TransportIo("chunk size overflow".into())
                                })?;
                            digits += 1;
                        } else {
                            return Err(PostieError::TransportIo(
                                "invalid hex digit in chunk size".into(),
                            ));
                        }
                    }
                    if matches!(self.state, State::ReadSize { .. }) {
                        self.state = State::ReadSize {
                            size,
                            digits,
                            in_ext,
                            saw_cr,
                        };
                    }
                }
                // 2. Stream chunk payload directly from the borrowed input slice.
                State::ReadData { remaining } => {
                    let avail = (input.len() - idx) as u64;
                    let take = remaining.min(avail) as usize;
                    out.write_all(&input[idx..idx + take])
                        .map_err(|e| PostieError::OutputWrite(e.to_string()))?;
                    idx += take;
                    self.decoded_bytes += take as u64;
                    let left = remaining - take as u64;
                    if left == 0 {
                        // Fast-path trailing CRLF in one check when both bytes are present.
                        if idx + 2 <= input.len() && input[idx] == b'\r' && input[idx + 1] == b'\n'
                        {
                            idx += 2;
                            self.state = State::ReadSize {
                                size: 0,
                                digits: 0,
                                in_ext: false,
                                saw_cr: false,
                            };
                        } else {
                            self.state = State::ReadDataCr;
                        }
                    } else {
                        self.state = State::ReadData { remaining: left };
                    }
                }
                State::ReadDataCr => {
                    let b = input[idx];
                    idx += 1;
                    if b != b'\r' {
                        return Err(PostieError::TransportIo(
                            "expected CR after chunk data".into(),
                        ));
                    }
                    self.state = State::ReadDataLf;
                }
                State::ReadDataLf => {
                    let b = input[idx];
                    idx += 1;
                    if b != b'\n' {
                        return Err(PostieError::TransportIo(
                            "expected LF after chunk data".into(),
                        ));
                    }
                    self.state = State::ReadSize {
                        size: 0,
                        digits: 0,
                        in_ext: false,
                        saw_cr: false,
                    };
                }
                // 3. Parse and capture optional trailer headers until the terminating empty CRLF line.
                State::ReadTrailers {
                    at_line_start,
                    saw_cr,
                } => {
                    if !saw_cr {
                        let cr = postie_hw::scan_byte(input, b'\r', idx);
                        let span_len = cr - idx;
                        if span_len > 0 {
                            self.trailer_bytes = self.trailer_bytes.saturating_add(span_len);
                            if self.trailer_bytes > MAX_TRAILER_BYTES {
                                return Err(PostieError::TransportIo(
                                    "chunked trailers exceed 64 KiB cap".into(),
                                ));
                            }
                            self.trailer_line.extend_from_slice(&input[idx..cr]);
                            idx = cr;
                            if cr < input.len() {
                                idx += 1;
                                self.state = State::ReadTrailers {
                                    at_line_start: false,
                                    saw_cr: true,
                                };
                            } else {
                                self.state = State::ReadTrailers {
                                    at_line_start: false,
                                    saw_cr: false,
                                };
                            }
                            continue;
                        }
                        // input[idx] == b'\r'
                        idx += 1;
                        self.state = State::ReadTrailers {
                            at_line_start,
                            saw_cr: true,
                        };
                        continue;
                    }
                    let b = input[idx];
                    idx += 1;
                    if b != b'\n' {
                        return Err(PostieError::TransportIo("malformed chunk trailer".into()));
                    }
                    if at_line_start {
                        self.state = State::Done;
                    } else {
                        if let Ok(line) = std::str::from_utf8(&self.trailer_line) {
                            if let Some((k, v)) = line.split_once(':') {
                                let name = k.trim();
                                if !name.is_empty()
                                    && !name.bytes().any(|c| c == b' ' || c == b'\t')
                                {
                                    self.trailers.push((
                                        name.to_string(),
                                        v.trim_matches(|c| c == ' ' || c == '\t').to_string(),
                                    ));
                                }
                            }
                        }
                        self.trailer_line.clear();
                        self.state = State::ReadTrailers {
                            at_line_start: true,
                            saw_cr: false,
                        };
                    }
                }
                State::Done => break,
            }
        }

        Ok(idx)
    }
}

const fn hex_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::ChunkDecoder;
    use crate::error::PostieError;

    #[test]
    fn decode_multi_chunk_with_extensions_and_trailers() {
        let raw = b"5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: yes\r\n\r\n";
        let mut dec = ChunkDecoder::new();
        let mut out = Vec::new();
        let consumed = dec.decode(raw, &mut out).unwrap();
        assert_eq!(consumed, raw.len());
        assert!(dec.is_done());
        assert_eq!(dec.decoded_bytes(), 11);
        assert_eq!(out, b"hello world");
        assert_eq!(
            dec.trailers(),
            &[("X-Trailer".to_string(), "yes".to_string())]
        );
    }

    #[test]
    fn decode_byte_by_byte() {
        let raw = b"4\r\nWiki\r\n5\r\npedia\r\nE\r\n in\r\n\r\nchunks.\r\n0\r\n\r\n";
        let mut dec = ChunkDecoder::new();
        let mut out = Vec::new();
        for b in raw {
            dec.decode(std::slice::from_ref(b), &mut out).unwrap();
        }
        assert!(dec.is_done());
        assert_eq!(out, b"Wikipedia in\r\n\r\nchunks.");
    }

    #[test]
    fn reject_invalid_chunk_size() {
        let mut dec = ChunkDecoder::new();
        let mut out = Vec::new();
        assert!(matches!(
            dec.decode(b"zz\r\n", &mut out),
            Err(PostieError::TransportIo(_))
        ));
    }
}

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

/// Incremental chunked transfer decoder using O(1) state and zero heap copies.
pub struct ChunkDecoder {
    state: State,
    decoded_bytes: u64,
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

    /// Decodes chunked bytes from `input`, writing payload slices directly to `out`.
    /// Returns the number of input bytes consumed.
    ///
    /// # Errors
    /// Returns [`PostieError::RecvError`] on invalid chunk framing or overflow, and
    /// [`PostieError::WriteError`] if `out` fails to write.
    pub fn decode<W: Write>(&mut self, input: &[u8], out: &mut W) -> Result<usize, PostieError> {
        let mut idx = 0;

        while idx < input.len() && !matches!(self.state, State::Done) {
            match self.state {
                // 1. Parse hexadecimal chunk size and optional ';ext' until CRLF.
                State::ReadSize {
                    size,
                    digits,
                    in_ext,
                    saw_cr,
                } => {
                    let b = input[idx];
                    idx += 1;

                    if saw_cr {
                        if b != b'\n' {
                            return Err(PostieError::RecvError("malformed chunk size CRLF".into()));
                        }
                        if digits == 0 {
                            return Err(PostieError::RecvError("missing chunk size digits".into()));
                        }
                        self.state = if size == 0 {
                            State::ReadTrailers {
                                at_line_start: true,
                                saw_cr: false,
                            }
                        } else {
                            State::ReadData { remaining: size }
                        };
                    } else if b == b'\r' {
                        self.state = State::ReadSize {
                            size,
                            digits,
                            in_ext,
                            saw_cr: true,
                        };
                    } else if in_ext {
                        // Ignore chunk extension parameters until CR.
                    } else if b == b';' {
                        if digits == 0 {
                            return Err(PostieError::RecvError(
                                "missing chunk size before extension".into(),
                            ));
                        }
                        self.state = State::ReadSize {
                            size,
                            digits,
                            in_ext: true,
                            saw_cr: false,
                        };
                    } else if let Some(val) = hex_value(b) {
                        let next_size = size
                            .checked_mul(16)
                            .and_then(|s| s.checked_add(u64::from(val)))
                            .ok_or_else(|| PostieError::RecvError("chunk size overflow".into()))?;
                        self.state = State::ReadSize {
                            size: next_size,
                            digits: digits + 1,
                            in_ext: false,
                            saw_cr: false,
                        };
                    } else {
                        return Err(PostieError::RecvError(
                            "invalid hex digit in chunk size".into(),
                        ));
                    }
                }
                // 2. Stream chunk payload directly from the borrowed input slice.
                State::ReadData { remaining } => {
                    let avail = (input.len() - idx) as u64;
                    let take = remaining.min(avail) as usize;
                    out.write_all(&input[idx..idx + take])
                        .map_err(|e| PostieError::WriteError(e.to_string()))?;
                    idx += take;
                    self.decoded_bytes += take as u64;
                    let left = remaining - take as u64;
                    self.state = if left == 0 {
                        State::ReadDataCr
                    } else {
                        State::ReadData { remaining: left }
                    };
                }
                State::ReadDataCr => {
                    let b = input[idx];
                    idx += 1;
                    if b != b'\r' {
                        return Err(PostieError::RecvError(
                            "expected CR after chunk data".into(),
                        ));
                    }
                    self.state = State::ReadDataLf;
                }
                State::ReadDataLf => {
                    let b = input[idx];
                    idx += 1;
                    if b != b'\n' {
                        return Err(PostieError::RecvError(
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
                // 3. Consume optional trailer headers until the terminating empty CRLF line.
                State::ReadTrailers {
                    at_line_start,
                    saw_cr,
                } => {
                    let b = input[idx];
                    idx += 1;
                    if saw_cr {
                        if b != b'\n' {
                            return Err(PostieError::RecvError("malformed chunk trailer".into()));
                        }
                        self.state = if at_line_start {
                            State::Done
                        } else {
                            State::ReadTrailers {
                                at_line_start: true,
                                saw_cr: false,
                            }
                        };
                    } else if b == b'\r' {
                        self.state = State::ReadTrailers {
                            at_line_start,
                            saw_cr: true,
                        };
                    } else {
                        self.state = State::ReadTrailers {
                            at_line_start: false,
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
            Err(PostieError::RecvError(_))
        ));
    }
}

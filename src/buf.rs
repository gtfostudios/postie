//! Reusable zero-copy I/O buffer shared across header parsing, body streaming, and redirects.

use std::io::{self, Read};

pub const DEFAULT_IO_BUF_CAPACITY: usize = 32 * 1024;
pub const MAX_HEADER_BYTES: usize = 64 * 1024;

/// Reusable byte buffer exposing borrowed `&[u8]` slices to parsers and writers.
pub struct IoBuf {
    buf: Vec<u8>,
    pos: usize,
    len: usize,
}

impl IoBuf {
    /// Allocates a buffer with the given initial capacity.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buf: vec![0u8; capacity],
            pos: 0,
            len: 0,
        }
    }

    /// Ensures the backing buffer has at least `min_capacity` bytes allocated.
    pub fn ensure_capacity(&mut self, min_capacity: usize) {
        if self.buf.len() < min_capacity {
            self.buf.resize(min_capacity, 0);
        }
    }

    /// Returns the total backing buffer capacity in bytes.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.buf.len()
    }

    /// Ensures at least `needed` total bytes can be held contiguously starting at `self.pos`,
    /// compacting unread bytes to offset 0 when tail space is insufficient.
    pub fn ensure_contiguous_space(&mut self, needed: usize) {
        if self.buf.len() < needed {
            self.compact();
            self.buf.resize(needed, 0);
        } else if self.buf.len() - self.pos < needed {
            self.compact();
        }
    }

    /// Resets read/write cursors without releasing the backing allocation.
    pub fn clear(&mut self) {
        self.pos = 0;
        self.len = 0;
    }

    /// Returns the unread bytes currently buffered.
    #[must_use]
    pub fn filled(&self) -> &[u8] {
        &self.buf[self.pos..self.len]
    }

    /// Advances the read cursor by `n` bytes, clamping to the available length.
    pub fn consume(&mut self, n: usize) {
        self.pos = (self.pos + n).min(self.len);
        if self.pos == self.len {
            self.pos = 0;
            self.len = 0;
        }
    }

    /// Shifts unread bytes to the start of the backing allocation.
    pub fn compact(&mut self) {
        if self.pos == 0 {
            return;
        }
        if self.pos == self.len {
            self.pos = 0;
            self.len = 0;
            return;
        }
        self.buf.copy_within(self.pos..self.len, 0);
        self.len -= self.pos;
        self.pos = 0;
    }

    /// Reads more bytes into the buffer, compacting first when tail space is exhausted.
    ///
    /// When `allow_grow` is true (used while accumulating response headers), the buffer
    /// may grow up to [`MAX_HEADER_BYTES`] so large header blocks fit contiguously.
    ///
    /// # Errors
    /// Propagates underlying `std::io::Error` from `reader`.
    pub fn read_more<R: Read>(&mut self, reader: &mut R, allow_grow: bool) -> io::Result<usize> {
        if self.len == self.buf.len() {
            if self.pos > 0 {
                self.compact();
            } else if allow_grow && self.buf.len() < MAX_HEADER_BYTES {
                let new_len = (self.buf.len() * 2).min(MAX_HEADER_BYTES);
                self.buf.resize(new_len, 0);
            } else {
                return Ok(0);
            }
        }
        let n = reader.read(&mut self.buf[self.len..])?;
        self.len += n;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::IoBuf;
    use std::io::Cursor;

    #[test]
    fn reuse_and_compact_preserves_unread_bytes() {
        let mut buf = IoBuf::with_capacity(8);
        let mut src = Cursor::new(b"0123456789abcdef");

        let n = buf.read_more(&mut src, false).unwrap();
        assert_eq!(n, 8);
        assert_eq!(buf.filled(), b"01234567");

        buf.consume(5);
        assert_eq!(buf.filled(), b"567");

        let n = buf.read_more(&mut src, false).unwrap();
        assert_eq!(n, 5);
        assert_eq!(buf.filled(), b"56789abc");

        buf.clear();
        assert_eq!(buf.filled(), b"");
    }
}

//! Streaming HTTP `Content-Encoding` decoder chain backed by `sqwsh::http`.
//!
//! Supports `gzip`/`x-gzip`, `deflate` (zlib with raw RFC 1951 fallback), `br`, `zstd` (RFC 8878),
//! stacked encoding chains (decoded in reverse order), and RFC 9842 shared-dictionary `dcz`/`dcb`
//! with decompression-bomb limits.

use std::io::{self, Write};
use std::sync::Arc;

use bytes::BytesMut;
use flate2::write::DeflateDecoder;
use sqwsh::http::{
    available_dictionary_header, decode_dcb, decode_dcz, HttpDecodeLimits, HttpDecoder,
    HttpEncoding, MAX_OFFLINE_SHARED_DICT_BYTES,
};

use crate::error::PostieError;

/// Maximum stacked `Content-Encoding` layers allowed per response.
pub const MAX_ENCODING_DEPTH: usize = 8;

/// Default decompression bomb limits for HTTP response decoding.
#[must_use]
pub const fn default_decode_limits() -> HttpDecodeLimits {
    HttpDecodeLimits {
        max_output_bytes: 256 * 1024 * 1024, // 256 MiB
        max_ratio: 100.0,
        ratio_grace_bytes: 1024 * 1024, // 1 MiB grace
    }
}

/// Returns the `Accept-Encoding` header value to advertise when `--compressed` is enabled.
#[must_use]
pub fn accept_encoding_header(has_dictionary: bool) -> &'static str {
    if has_dictionary {
        "gzip, deflate, br, zstd, dcb, dcz"
    } else {
        "gzip, deflate, br, zstd"
    }
}

/// Formats the RFC 9842 `Available-Dictionary` request header value (`:<base64-sha256>:`).
#[must_use]
pub fn format_available_dictionary(dict_bytes: &[u8]) -> String {
    available_dictionary_header(dict_bytes)
}

/// Validates and loads an RFC 9842 dictionary file within `MAX_OFFLINE_SHARED_DICT_BYTES`.
///
/// # Errors
/// Returns [`PostieError::ReadFileError`] if the file is unreadable, empty, or exceeds the limit.
pub fn load_dictionary(path: &str) -> Result<Arc<[u8]>, PostieError> {
    let data = std::fs::read(path)
        .map_err(|e| PostieError::ReadFileError(format!("cannot read dictionary {path}: {e}")))?;
    if data.is_empty() {
        return Err(PostieError::ReadFileError(format!(
            "dictionary file {path} is empty"
        )));
    }
    if data.len() > MAX_OFFLINE_SHARED_DICT_BYTES {
        return Err(PostieError::ReadFileError(format!(
            "dictionary file {path} exceeds {} byte limit",
            MAX_OFFLINE_SHARED_DICT_BYTES
        )));
    }
    Ok(Arc::from(data))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LayerKind {
    Gzip,
    Deflate,
    Brotli,
    Zstd,
    Dcz,
    Dcb,
}

impl LayerKind {
    fn parse(token: &str) -> Result<Option<Self>, PostieError> {
        let t = token.trim();
        if t.is_empty() || t.eq_ignore_ascii_case("identity") {
            return Ok(None);
        }
        if t.eq_ignore_ascii_case("gzip") || t.eq_ignore_ascii_case("x-gzip") {
            Ok(Some(Self::Gzip))
        } else if t.eq_ignore_ascii_case("deflate") {
            Ok(Some(Self::Deflate))
        } else if t.eq_ignore_ascii_case("br") {
            Ok(Some(Self::Brotli))
        } else if t.eq_ignore_ascii_case("zstd") {
            Ok(Some(Self::Zstd))
        } else if t.eq_ignore_ascii_case("dcz") {
            Ok(Some(Self::Dcz))
        } else if t.eq_ignore_ascii_case("dcb") {
            Ok(Some(Self::Dcb))
        } else {
            Err(PostieError::ContentEncodingError(format!(
                "unsupported Content-Encoding: {t}"
            )))
        }
    }
}

/// Bounded `Write` sink used for raw RFC 1951 DEFLATE fallback.
struct RawBoundedSink {
    buf: Vec<u8>,
    total_in: u64,
    total_out: u64,
    limits: HttpDecodeLimits,
}

impl RawBoundedSink {
    fn new(limits: HttpDecodeLimits) -> Self {
        Self {
            buf: Vec::with_capacity(8 * 1024),
            total_in: 0,
            total_out: 0,
            limits,
        }
    }

    fn record_input(&mut self, len: usize) {
        self.total_in = self.total_in.saturating_add(len as u64);
    }

    fn drain_into(&mut self, out: &mut BytesMut) {
        if !self.buf.is_empty() {
            out.extend_from_slice(&self.buf);
            self.buf.clear();
        }
    }
}

impl Write for RawBoundedSink {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let next_out = self.total_out.saturating_add(data.len() as u64);
        if next_out > self.limits.max_output_bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "HTTP decompression aborted: output {next_out} exceeds limit {} bytes",
                    self.limits.max_output_bytes
                ),
            ));
        }
        if next_out >= self.limits.ratio_grace_bytes {
            let denom = self.total_in.max(1) as f64;
            let ratio = (next_out as f64) / denom;
            if ratio > self.limits.max_ratio {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "HTTP decompression bomb aborted: ratio {ratio:.1}x exceeds limit {:.1}x",
                        self.limits.max_ratio
                    ),
                ));
            }
        }
        self.total_out = next_out;
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

enum DeflateState {
    Undecided {
        probe: Vec<u8>,
        limits: HttpDecodeLimits,
    },
    Zlib(HttpDecoder),
    Raw(Option<DeflateDecoder<RawBoundedSink>>),
}

impl DeflateState {
    fn looks_like_zlib_header(bytes: &[u8]) -> bool {
        if bytes.len() < 2 {
            return true;
        }
        let cmf = bytes[0];
        let flg = bytes[1];
        (cmf & 0x0f) == 8 && (cmf >> 4) <= 7 && (((u16::from(cmf) << 8) | u16::from(flg)) % 31 == 0)
    }

    fn push(&mut self, input: &[u8], out: &mut BytesMut) -> Result<(), PostieError> {
        if input.is_empty() {
            return Ok(());
        }
        match self {
            Self::Undecided { probe, limits } => {
                probe.extend_from_slice(input);
                if probe.len() < 2 {
                    return Ok(());
                }
                let buffered = std::mem::take(probe);
                let lim = *limits;
                if Self::looks_like_zlib_header(&buffered) {
                    let mut zlib = HttpDecoder::new(HttpEncoding::Deflate, lim)
                        .map_err(|e| PostieError::ContentEncodingError(e.to_string()))?;
                    if zlib.push_chunk(&buffered, out).is_ok() {
                        *self = Self::Zlib(zlib);
                        return Ok(());
                    }
                    // Fall back to raw RFC 1951 DEFLATE when a non-zlib stream matches header modulo 31.
                    out.clear();
                }
                let mut raw = DeflateDecoder::new(RawBoundedSink::new(lim));
                raw.get_mut().record_input(buffered.len());
                raw.write_all(&buffered)
                    .map_err(|e| PostieError::ContentEncodingError(e.to_string()))?;
                raw.get_mut().drain_into(out);
                *self = Self::Raw(Some(raw));
                Ok(())
            }
            Self::Zlib(dec) => dec
                .push_chunk(input, out)
                .map_err(|e| PostieError::ContentEncodingError(e.to_string())),
            Self::Raw(opt) => {
                let Some(raw) = opt.as_mut() else {
                    return Err(PostieError::ContentEncodingError(
                        "raw deflate decoder already finalized".into(),
                    ));
                };
                raw.get_mut().record_input(input.len());
                raw.write_all(input)
                    .map_err(|e| PostieError::ContentEncodingError(e.to_string()))?;
                raw.get_mut().drain_into(out);
                Ok(())
            }
        }
    }

    fn finish(&mut self, out: &mut BytesMut) -> Result<(), PostieError> {
        match self {
            Self::Undecided { probe, limits } => {
                if probe.is_empty() {
                    return Ok(());
                }
                let buffered = std::mem::take(probe);
                let lim = *limits;
                let mut raw = DeflateDecoder::new(RawBoundedSink::new(lim));
                raw.get_mut().record_input(buffered.len());
                raw.write_all(&buffered)
                    .map_err(|e| PostieError::ContentEncodingError(e.to_string()))?;
                let mut sink = raw
                    .finish()
                    .map_err(|e| PostieError::ContentEncodingError(e.to_string()))?;
                sink.drain_into(out);
                Ok(())
            }
            Self::Zlib(dec) => dec
                .finish(out)
                .map_err(|e| PostieError::ContentEncodingError(e.to_string())),
            Self::Raw(opt) => {
                if let Some(raw) = opt.take() {
                    let mut sink = raw
                        .finish()
                        .map_err(|e| PostieError::ContentEncodingError(e.to_string()))?;
                    sink.drain_into(out);
                }
                Ok(())
            }
        }
    }
}

enum Stage {
    Sqwsh(HttpDecoder),
    Deflate(DeflateState),
    SharedDict {
        is_dcz: bool,
        dict: Arc<[u8]>,
        wire: Vec<u8>,
        max_output_bytes: usize,
    },
}

impl Stage {
    fn push(&mut self, input: &[u8], out: &mut BytesMut) -> Result<(), PostieError> {
        if input.is_empty() {
            return Ok(());
        }
        match self {
            Self::Sqwsh(dec) => dec
                .push_chunk(input, out)
                .map_err(|e| PostieError::ContentEncodingError(e.to_string())),
            Self::Deflate(state) => state.push(input, out),
            Self::SharedDict {
                wire,
                max_output_bytes,
                ..
            } => {
                if wire.len().saturating_add(input.len()) > *max_output_bytes {
                    return Err(PostieError::ContentEncodingError(
                        "shared-dictionary wire payload exceeds output cap".into(),
                    ));
                }
                wire.extend_from_slice(input);
                Ok(())
            }
        }
    }

    fn finish(&mut self, out: &mut BytesMut) -> Result<(), PostieError> {
        match self {
            Self::Sqwsh(dec) => dec
                .finish(out)
                .map_err(|e| PostieError::ContentEncodingError(e.to_string())),
            Self::Deflate(state) => state.finish(out),
            Self::SharedDict {
                is_dcz,
                dict,
                wire,
                max_output_bytes,
            } => {
                if wire.is_empty() {
                    return Ok(());
                }
                let decoded = if *is_dcz {
                    decode_dcz(wire, dict, *max_output_bytes)
                } else {
                    decode_dcb(wire, dict, *max_output_bytes)
                }
                .map_err(|e| PostieError::ContentEncodingError(e.to_string()))?;
                wire.clear();
                out.extend_from_slice(&decoded);
                Ok(())
            }
        }
    }
}

/// Streaming response body writer supporting stacked `Content-Encoding` decoding chains.
pub struct BodyDecoder<'a, W: Write> {
    out: &'a mut W,
    stages: Vec<Stage>,
    saw_data: bool,
    buf_a: BytesMut,
    buf_b: BytesMut,
}

impl<'a, W: Write> BodyDecoder<'a, W> {
    /// Creates a plain pass-through writer when `compressed` is `false` or no encodings apply.
    ///
    /// # Errors
    /// Returns [`PostieError::ContentEncodingError`] on unsupported encodings, excessive chain
    /// depth, or `dcz`/`dcb` responses without a supplied dictionary.
    pub fn new(
        out: &'a mut W,
        content_encodings: &[String],
        compressed: bool,
        dictionary: Option<&Arc<[u8]>>,
        limits: HttpDecodeLimits,
    ) -> Result<Self, PostieError> {
        if !compressed || content_encodings.is_empty() {
            return Ok(Self {
                out,
                stages: Vec::new(),
                saw_data: false,
                buf_a: BytesMut::new(),
                buf_b: BytesMut::new(),
            });
        }

        let mut layers = Vec::new();
        for header_val in content_encodings {
            for tok in header_val.split(',') {
                if let Some(layer) = LayerKind::parse(tok)? {
                    layers.push(layer);
                }
            }
        }
        if layers.len() > MAX_ENCODING_DEPTH {
            return Err(PostieError::ContentEncodingError(format!(
                "Content-Encoding chain depth {} exceeds limit {MAX_ENCODING_DEPTH}",
                layers.len()
            )));
        }

        // RFC 9110 §8.4: decode in reverse order of application.
        let mut stages = Vec::with_capacity(layers.len());
        let max_out_usize = usize::try_from(limits.max_output_bytes).unwrap_or(usize::MAX);
        for layer in layers.into_iter().rev() {
            let stage = match layer {
                LayerKind::Gzip => Stage::Sqwsh(
                    HttpDecoder::new(HttpEncoding::Gzip, limits)
                        .map_err(|e| PostieError::ContentEncodingError(e.to_string()))?,
                ),
                LayerKind::Deflate => Stage::Deflate(DeflateState::Undecided {
                    probe: Vec::new(),
                    limits,
                }),
                LayerKind::Brotli => Stage::Sqwsh(
                    HttpDecoder::new(HttpEncoding::Brotli, limits)
                        .map_err(|e| PostieError::ContentEncodingError(e.to_string()))?,
                ),
                LayerKind::Zstd => Stage::Sqwsh(
                    HttpDecoder::new(HttpEncoding::Zstd, limits)
                        .map_err(|e| PostieError::ContentEncodingError(e.to_string()))?,
                ),
                LayerKind::Dcz => {
                    let dict = dictionary.ok_or_else(|| {
                        PostieError::ContentEncodingError(
                            "dcz response requires --dictionary <path>".into(),
                        )
                    })?;
                    Stage::SharedDict {
                        is_dcz: true,
                        dict: Arc::clone(dict),
                        wire: Vec::new(),
                        max_output_bytes: max_out_usize,
                    }
                }
                LayerKind::Dcb => {
                    let dict = dictionary.ok_or_else(|| {
                        PostieError::ContentEncodingError(
                            "dcb response requires --dictionary <path>".into(),
                        )
                    })?;
                    Stage::SharedDict {
                        is_dcz: false,
                        dict: Arc::clone(dict),
                        wire: Vec::new(),
                        max_output_bytes: max_out_usize,
                    }
                }
            };
            stages.push(stage);
        }

        Ok(Self {
            out,
            stages,
            saw_data: false,
            buf_a: BytesMut::new(),
            buf_b: BytesMut::new(),
        })
    }

    /// Streams `data` through all decode stages and writes decoded bytes to the sink.
    ///
    /// # Errors
    /// Returns [`PostieError::ContentEncodingError`] on corrupt input or bomb limits, or
    /// [`PostieError::WriteError`] if the underlying sink fails.
    pub fn write_bytes(&mut self, data: &[u8]) -> Result<(), PostieError> {
        if data.is_empty() {
            return Ok(());
        }
        self.saw_data = true;
        if self.stages.is_empty() {
            return self
                .out
                .write_all(data)
                .map_err(|e| PostieError::WriteError(e.to_string()));
        }

        self.buf_a.clear();
        self.stages[0].push(data, &mut self.buf_a)?;
        for stage in &mut self.stages[1..] {
            if self.buf_a.is_empty() {
                return Ok(());
            }
            self.buf_b.clear();
            stage.push(&self.buf_a, &mut self.buf_b)?;
            std::mem::swap(&mut self.buf_a, &mut self.buf_b);
        }
        if !self.buf_a.is_empty() {
            self.out
                .write_all(&self.buf_a)
                .map_err(|e| PostieError::WriteError(e.to_string()))?;
        }
        Ok(())
    }

    /// Finalizes all decode stages in order, verifying complete stream termination.
    ///
    /// # Errors
    /// Returns [`PostieError::ContentEncodingError`] on truncated/corrupt streams or
    /// [`PostieError::WriteError`] on sink errors.
    pub fn finish(mut self) -> Result<(), PostieError> {
        if !self.saw_data || self.stages.is_empty() {
            return Ok(());
        }

        let mut carry = BytesMut::new();
        for stage in &mut self.stages {
            self.buf_a.clear();
            if !carry.is_empty() {
                stage.push(&carry, &mut self.buf_a)?;
                carry.clear();
            }
            stage.finish(&mut self.buf_a)?;
            std::mem::swap(&mut carry, &mut self.buf_a);
        }
        if !carry.is_empty() {
            self.out
                .write_all(&carry)
                .map_err(|e| PostieError::WriteError(e.to_string()))?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::write::{DeflateEncoder, GzEncoder, ZlibEncoder};
    use flate2::Compression;
    use sqwsh::http::{encode_dcb, encode_dcz, HttpCompressionPreset, HttpEncoder};

    fn decode_all(
        enc_headers: &[&str],
        wire: &[u8],
        dict: Option<&Arc<[u8]>>,
        limits: HttpDecodeLimits,
    ) -> Result<Vec<u8>, PostieError> {
        let mut out = Vec::new();
        let hdrs: Vec<String> = enc_headers.iter().map(|s| (*s).to_string()).collect();
        let mut dec = BodyDecoder::new(&mut out, &hdrs, true, dict, limits)?;
        for chunk in wire.chunks(7) {
            dec.write_bytes(chunk)?;
        }
        dec.finish()?;
        Ok(out)
    }

    #[test]
    fn decodes_gzip_zlib_raw_deflate_brotli_and_zstd() {
        let payload = b"hello world from postie sqwsh codecs repeated repeated repeated!";

        // gzip
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(payload).unwrap();
        let gz_bytes = gz.finish().unwrap();
        assert_eq!(
            decode_all(&["gzip"], &gz_bytes, None, default_decode_limits()).unwrap(),
            payload
        );

        // zlib-wrapped deflate
        let mut zl = ZlibEncoder::new(Vec::new(), Compression::default());
        zl.write_all(payload).unwrap();
        let zl_bytes = zl.finish().unwrap();
        assert_eq!(
            decode_all(&["deflate"], &zl_bytes, None, default_decode_limits()).unwrap(),
            payload
        );

        // raw RFC 1951 deflate fallback
        let mut raw = DeflateEncoder::new(Vec::new(), Compression::default());
        raw.write_all(payload).unwrap();
        let raw_bytes = raw.finish().unwrap();
        assert_eq!(
            decode_all(&["deflate"], &raw_bytes, None, default_decode_limits()).unwrap(),
            payload
        );

        // brotli
        let mut br_enc =
            HttpEncoder::new(HttpEncoding::Brotli, HttpCompressionPreset::WebDynamic).unwrap();
        let mut br_bytes = BytesMut::new();
        br_enc.push_chunk(payload, &mut br_bytes).unwrap();
        br_enc.finish(&mut br_bytes).unwrap();
        assert_eq!(
            decode_all(&["br"], &br_bytes, None, default_decode_limits()).unwrap(),
            payload
        );

        // zstd
        let mut z_enc =
            HttpEncoder::new(HttpEncoding::Zstd, HttpCompressionPreset::WebDynamic).unwrap();
        let mut z_bytes = BytesMut::new();
        z_enc.push_chunk(payload, &mut z_bytes).unwrap();
        z_enc.finish(&mut z_bytes).unwrap();
        assert_eq!(
            decode_all(&["zstd"], &z_bytes, None, default_decode_limits()).unwrap(),
            payload
        );
    }

    #[test]
    fn decodes_stacked_gzip_then_brotli_and_rfc9842_dcz_dcb() {
        let payload = b"stacked encoding payload: alpha beta gamma delta epsilon!";

        // Inner gzip, outer brotli -> header "gzip, br"
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(payload).unwrap();
        let gz_bytes = gz.finish().unwrap();

        let mut br_enc =
            HttpEncoder::new(HttpEncoding::Brotli, HttpCompressionPreset::WebDynamic).unwrap();
        let mut stacked = BytesMut::new();
        br_enc.push_chunk(&gz_bytes, &mut stacked).unwrap();
        br_enc.finish(&mut stacked).unwrap();
        assert_eq!(
            decode_all(&["gzip, br"], &stacked, None, default_decode_limits()).unwrap(),
            payload
        );

        // RFC 9842 dcz & dcb
        let dict: Arc<[u8]> =
            Arc::from(b"common shared dictionary alpha beta gamma delta".as_slice());
        let dcz_wire = encode_dcz(payload, &dict, 3).unwrap();
        assert_eq!(
            decode_all(&["dcz"], &dcz_wire, Some(&dict), default_decode_limits()).unwrap(),
            payload
        );
        let dcb_wire = encode_dcb(payload, &dict, 5).unwrap();
        assert_eq!(
            decode_all(&["dcb"], &dcb_wire, Some(&dict), default_decode_limits()).unwrap(),
            payload
        );
        assert!(matches!(
            decode_all(&["dcz"], &dcz_wire, None, default_decode_limits()),
            Err(PostieError::ContentEncodingError(_))
        ));
    }

    #[test]
    fn enforces_bomb_limits_and_max_depth() {
        let zeros = vec![0u8; 2 * 1024 * 1024];
        let mut gz = GzEncoder::new(Vec::new(), Compression::best());
        gz.write_all(&zeros).unwrap();
        let bomb = gz.finish().unwrap();

        let strict_limits = HttpDecodeLimits {
            max_output_bytes: 512 * 1024,
            max_ratio: 100.0,
            ratio_grace_bytes: 64 * 1024,
        };
        assert!(matches!(
            decode_all(&["gzip"], &bomb, None, strict_limits),
            Err(PostieError::ContentEncodingError(_))
        ));

        let mut out = Vec::new();
        let too_deep = vec!["gzip, gzip, gzip, gzip, gzip, gzip, gzip, gzip, gzip".to_string()];
        assert!(matches!(
            BodyDecoder::new(&mut out, &too_deep, true, None, default_decode_limits()),
            Err(PostieError::ContentEncodingError(_))
        ));
    }
}

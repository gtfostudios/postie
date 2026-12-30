//! Error types and process exit code mappings for `postie`.

use std::fmt;

/// Transfer, protocol, TLS, I/O, and CLI errors returned by `postie`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PostieError {
    UnsupportedScheme(String),
    Cli(String),
    InvalidUrl(String),
    DnsFailed(String),
    ConnectFailed(String),
    ConnectRefused(String),
    Http2Protocol(String),
    HttpStatus(u16),
    OutputWrite(String),
    InputRead(String),
    Timeout(String),
    RangeUnsatisfiable(String),
    TlsHandshake(String),
    RedirectLimit(usize),
    EmptyResponse,
    TransportIo(String),
    TlsVerify(String),
    Decompression(String),
    Http2Stream(String),
}

impl PostieError {
    /// Returns the numeric CLI exit code for this error.
    #[must_use]
    pub const fn exit_code(&self) -> i32 {
        match self {
            Self::UnsupportedScheme(_) => 1,
            Self::Cli(_) => 2,
            Self::InvalidUrl(_) => 3,
            Self::DnsFailed(_) => 6,
            Self::ConnectFailed(_) | Self::ConnectRefused(_) => 7,
            Self::Http2Protocol(_) => 16,
            Self::HttpStatus(_) => 22,
            Self::OutputWrite(_) => 23,
            Self::InputRead(_) => 26,
            Self::Timeout(_) => 28,
            Self::RangeUnsatisfiable(_) => 33,
            Self::TlsHandshake(_) => 35,
            Self::RedirectLimit(_) => 47,
            Self::EmptyResponse => 52,
            Self::TransportIo(_) => 56,
            Self::TlsVerify(_) => 60,
            Self::Decompression(_) => 61,
            Self::Http2Stream(_) => 92,
        }
    }
}

impl fmt::Display for PostieError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedScheme(msg) => write!(f, "unsupported URL scheme \"{msg}\""),
            Self::Cli(msg) => write!(f, "{msg}"),
            Self::InvalidUrl(msg) => write!(f, "invalid URL: {msg}"),
            Self::DnsFailed(host) => write!(f, "DNS lookup failed for {host}"),
            Self::ConnectFailed(msg) | Self::ConnectRefused(msg) => {
                write!(f, "connection failed: {msg}")
            }
            Self::Http2Protocol(msg) => write!(f, "HTTP/2 protocol error: {msg}"),
            Self::HttpStatus(code) => write!(f, "HTTP request failed with status {code}"),
            Self::OutputWrite(msg) => write!(f, "failed to write output: {msg}"),
            Self::InputRead(msg) => write!(f, "failed to read input: {msg}"),
            Self::Timeout(msg) => write!(f, "request timed out: {msg}"),
            Self::RangeUnsatisfiable(msg) => write!(f, "byte range error: {msg}"),
            Self::TlsHandshake(msg) => write!(f, "TLS handshake failed: {msg}"),
            Self::RedirectLimit(n) => write!(f, "exceeded redirect limit ({n})"),
            Self::EmptyResponse => write!(f, "server closed connection without a response"),
            Self::TransportIo(msg) => write!(f, "network transfer error: {msg}"),
            Self::TlsVerify(msg) => write!(f, "TLS certificate verification failed: {msg}"),
            Self::Decompression(msg) => write!(f, "response decompression failed: {msg}"),
            Self::Http2Stream(msg) => write!(f, "HTTP/2 stream reset: {msg}"),
        }
    }
}

impl std::error::Error for PostieError {}

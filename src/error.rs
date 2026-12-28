//! Error types and curl-compatible exit code mappings for `postie`.

use std::fmt;

/// Transfer, protocol, TLS, and CLI errors mapped directly to curl exit codes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PostieError {
    UnsupportedProtocol(String),
    Cli(String),
    UrlMalformat(String),
    CouldntResolveHost(String),
    CouldntConnect(String),
    Http2Error(String),
    HttpReturnedError(u16),
    WriteError(String),
    ReadFileError(String),
    OperationTimedOut(String),
    RangeError(String),
    SslConnectError(String),
    TooManyRedirects(usize),
    GotNothing,
    RecvError(String),
    PeerFailedVerification(String),
    ContentEncodingError(String),
    Http2StreamError(String),
}

impl PostieError {
    /// Returns the curl-compatible process exit code for this error.
    #[must_use]
    pub const fn exit_code(&self) -> i32 {
        match self {
            Self::UnsupportedProtocol(_) => 1,
            Self::Cli(_) => 2,
            Self::UrlMalformat(_) => 3,
            Self::CouldntResolveHost(_) => 6,
            Self::CouldntConnect(_) => 7,
            Self::Http2Error(_) => 16,
            Self::HttpReturnedError(_) => 22,
            Self::WriteError(_) => 23,
            Self::ReadFileError(_) => 26,
            Self::OperationTimedOut(_) => 28,
            Self::RangeError(_) => 33,
            Self::SslConnectError(_) => 35,
            Self::TooManyRedirects(_) => 47,
            Self::GotNothing => 52,
            Self::RecvError(_) => 56,
            Self::PeerFailedVerification(_) => 60,
            Self::ContentEncodingError(_) => 61,
            Self::Http2StreamError(_) => 92,
        }
    }
}

impl fmt::Display for PostieError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedProtocol(msg) => write!(f, "Protocol \"{msg}\" not supported"),
            Self::Cli(msg) => write!(f, "{msg}"),
            Self::UrlMalformat(msg) => write!(f, "URL rejected: {msg}"),
            Self::CouldntResolveHost(host) => write!(f, "Could not resolve host: {host}"),
            Self::CouldntConnect(msg) => write!(f, "Failed to connect: {msg}"),
            Self::Http2Error(msg) => write!(f, "Error in the HTTP2 framing layer: {msg}"),
            Self::HttpReturnedError(code) => {
                write!(f, "The requested URL returned error: {code}")
            }
            Self::WriteError(msg) => write!(f, "Failed writing body: {msg}"),
            Self::ReadFileError(msg) => write!(f, "Failed reading file: {msg}"),
            Self::OperationTimedOut(msg) => write!(f, "Operation timed out: {msg}"),
            Self::RangeError(msg) => {
                write!(f, "HTTP server doesn't seem to support byte ranges: {msg}")
            }
            Self::SslConnectError(msg) => write!(f, "SSL connect error: {msg}"),
            Self::TooManyRedirects(n) => write!(f, "Maximum ({n}) redirects followed"),
            Self::GotNothing => write!(f, "Empty reply from server"),
            Self::RecvError(msg) => write!(f, "Recv failure: {msg}"),
            Self::PeerFailedVerification(msg) => write!(f, "SSL certificate problem: {msg}"),
            Self::ContentEncodingError(msg) => {
                write!(f, "Error while processing content unencoding: {msg}")
            }
            Self::Http2StreamError(msg) => {
                write!(f, "Stream error in the HTTP/2 framing layer: {msg}")
            }
        }
    }
}

impl std::error::Error for PostieError {}

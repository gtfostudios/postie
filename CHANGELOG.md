# Changelog

All notable changes to `postie` are documented in this file. This project follows [Semantic Versioning](https://semver.org/).

## Unreleased (0.2.0)

### Added
- **`sqwsh::http` codec integration (`src/encoding.rs`)**: Wired `sqwsh` (`default-features = false, features = ["http-codecs"]`) for `--compressed` decoding of `gzip`/`x-gzip`, `deflate` (zlib with raw RFC 1951 fallback), `br`, and `zstd` (RFC 8878), reversed stacked `Content-Encoding` chains (capped at depth 8), bomb limits (256 MiB output cap, 100x ratio after 1 MiB grace), and RFC 9842 shared-dictionary `dcz`/`dcb` decoding (`--dictionary <file>` + `Available-Dictionary` header).
- **Happy Eyeballs v2 (`src/eyeballs.rs`)**: Dual-stack IPv6-first address interleaving and 250 ms staggered TCP connection racing (RFC 8305) honoring `--connect-timeout` and `--max-time`.
- **Proxy support (`src/proxy.rs`)**: `-x`/`--proxy`, `--proxy-user`, `--noproxy`, and `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/`NO_PROXY` env vars (supporting `*`, suffixes, `host:port`, and IPv4/IPv6 CIDR). Supports HTTP absolute-form forwarding, HTTP `CONNECT` tunneling (over HTTP and HTTPS proxies), and SOCKS5/SOCKS5H (RFC 1928/1929, remote DNS `ATYP=0x03` for `socks5h://`).
- **HTTP Digest auth (`src/digest.rs`)**: Zero-dependency pure-Rust RFC 7616 Digest authentication (`--digest`) supporting `SHA-256`, `SHA-256-sess`, `MD5`, `MD5-sess`, and `qop=auth` over both HTTP/1.1 and HTTP/2.
- **`.netrc` credentials (`src/netrc.rs`)**: `-n`/`--netrc` and `--netrc-file <path>` supporting `machine`, `default`, `login`, `password`, `account`, `macdef`, and `#` comments.
- **mTLS client certificates (`src/tls.rs`)**: `--cert <file>` and `--key <file>` supporting PKCS#8, PKCS#1 RSA, and SEC1 EC PEM private keys (or embedded key inside `--cert`).
- **Resume downloads (`src/cli.rs`, `src/lib.rs`, `src/client.rs`)**: `-C -` / `--continue-at <offset>` sending `Range: bytes=<offset>-`, appending on `206` (validating `Content-Range`), restarting on `200`, and exiting `0` when `416` matches total file size (`RangeError` exit `33` otherwise).
- **RFC 6265bis cookies (`src/cookies.rs`)**: `SameSite` attribute parsing (rejecting `SameSite=None` without `Secure`), `Secure` origin enforcement, and `__Secure-` / `__Host-` cookie prefix validation.
- **`Retry-After` & safe mid-body retries (`src/http.rs`, `src/client.rs`, `src/lib.rs`)**: Parses delta-seconds and HTTP-date `Retry-After` values (clamped to 120s / remaining `--max-time`); rewinds/truncates seekable `-o` files on mid-body failure and skips mid-body retry on stdout.
- **Loopback integration & RFC test suite (`tests/features_and_rfcs.rs`)**: Expanded suite to `72` passing Rust tests (`40` unit, `10` `features_and_rfcs`, `12` `integration`, `10` `rfc_conformance`).

### Fixed
- **TLS session resumption (`src/tls.rs`, `src/client.rs`)**: Build `Arc<ClientConfig>` lazily once per invocation with in-memory session ticket caching and reuse it across redirects, retries, and tunneled HTTPS connections.
- **HTTP/2 RFC 9113 strictness, trailers, reuse, and streaming (`src/h2.rs`, `src/chunked.rs`, `src/client.rs`)**:
  - Reject `RST_STREAM`, `HEADERS`, `CONTINUATION`, and `DATA` on stream `0` as `PROTOCOL_ERROR` (exit `16`).
  - Validate trailing `HEADERS` contain no pseudo-headers (`PROTOCOL_ERROR`, exit `16`).
  - Capture trailing headers on both HTTP/1.1 chunked (bounded at 64 KiB) and HTTP/2, surfacing them in `-D`, `-i`, `-v`, and `TransferStats::trailers`.
  - Reuse HTTP/2 connections (`H2ConnState`) across same-origin redirects and Digest `401` challenges with automatic reconnect if an idle peer closes the socket.
  - Stream `-T <path>` uploads in 16 KiB chunks over HTTP/2 (`H2Body::Reader`) instead of buffering the entire file with `fs::read`.

## 0.1.0 - 2026-12-27

Initial release of `postie`, a clean-room, `#![forbid(unsafe_code)]`, synchronous Rust HTTP/1.1, HTTP/2, and TLS CLI with curl-compatible flags and a built-in `--stat` timing waterfall.

### Added
- Zero-copy HTTP/1.0 and HTTP/1.1 engine over a reusable 16 KiB buffer (`src/buf.rs`, `src/http.rs`, `src/chunked.rs`) with `TCP_NODELAY`, 1xx skip, chunked decoding, same-origin keep-alive redirect reuse with RFC 9112 reconnect fallback, and 16 KiB streaming `-T` uploads.
- Lazy synchronous TLS 1.2/1.3 via `rustls` and `ring` (`src/tls.rs`) with compiled-in Mozilla roots (`webpki-roots`), `--cacert` / `CURL_CA_BUNDLE` / `SSL_CERT_FILE` PEM loader, `-k` insecure mode, and accurate `time_appconnect` measurement.
- Clean-room RFC 7541 HPACK codec (`src/hpack.rs`) with full static table, dynamic table eviction, Appendix B Huffman decoder (verified via Kraft equality and Appendix C vectors), and never-indexed encoding for `authorization` and `cookie`.
- Synchronous RFC 9113 HTTP/2 client (`src/h2.rs`) supporting ALPN `h2` and cleartext `h2c` (`--http2-prior-knowledge`), coalesced preface/`SETTINGS`/`HEADERS`/`WINDOW_UPDATE` writes, `SETTINGS`/`PING` ACKs, `HEADERS`+`CONTINUATION`, trailing `HEADERS` (with `END_STREAM` validation), `RST_STREAM` (exit `92`), `GOAWAY` (exit `16`), and automatic `WINDOW_UPDATE` flow control.
- Curl-compatible CLI (`src/cli.rs`) covering `-s`, `-S`, `-v`, `-i`, `-I`, `-L`, `--max-redirs`, `-f`, `--fail-with-body`, `-X`, `-H`, `-A`, `-e`, `-u`, `-d`, `--data-raw`, `--data-binary`, `--data-urlencode` (space encoded as `+` matching curl), `--json`, `-G`, `-F`, `-T`, `-o` (including `/dev/null` everywhere plus `NUL` and `\\.\nul` on Windows), `-O`, `-D`, `-w`, `-b`, `-c`, `-r`, `--compressed`, `--resolve`, `--http1.0`, `--http1.1`, `--http2`, `--http2-prior-knowledge`, `-k`, `--cacert`, `-4`, `-6`, `--connect-timeout`, `-m`, `--retry`, `--retry-delay`, `-V`, and `-h`.
- Built-in `--stat` ASCII timing waterfall (`src/stat.rs`) respecting `NO_COLOR`.
- Netscape cookie-jar parser/writer and RFC 6265 matcher (`src/cookies.rs`).
- Streaming `gzip` and `deflate` decompression via `flate2` with `zlib-rs`.
- Offline test suite (`49` Rust tests across unit, HTTP/1.1 integration, and RFC 9110/9112/9113/7541 + adversarial conformance), `25`-case differential parity script (`tests/diff_vs_curl.py`), and GitHub Actions CI matrix (`.github/workflows/ci.yml` covering Linux `x86_64`, ARM64, static `musl`, and Windows MSVC).
- Verified binaries and benchmarks across ARM Cortex-A76, Intel Celeron J4105 (no AVX/AVX2), Intel Core i7-6700HQ, Intel Core i9-14900K (Linux WSL2), and Windows 11.

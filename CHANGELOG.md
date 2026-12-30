# Changelog

All notable changes to `postie` are documented in this file. This project follows [Semantic Versioning](https://semver.org/).

## Unreleased

### Added
- **Agent-readable HTTP probe mode (`--ai`, `--max-body <chars>`, `--top <n>`):** Added `src/ai.rs` emitting a bounded `@postie method=<M> status=<code> proto=<h1|h2> ms=<t> bytes=<N> ct=<ct> redirects=<r> url=<final_url>` summary line, `#headers[shown/total]` TSV table (single-line sanitized with automatic `REDACTED` masking for `set-cookie`, `authorization`, `x-api-key`, `proxy-authenticate`, and other credential/token headers), bounded head+tail 60/40 middle-truncated `#body[preview_chars/total_bytes]` preview for text/JSON/HTML/XML responses (`binary=true` on Line 1 for binary payloads, `--max-body 0` to omit, default `512`, `--top` default `25`, `0` = all), `> omitted=N` truncation receipts, and single-line `!err postie: <cause>` errors on stderr with existing numeric exit codes. Default raw `curl`-compatible stdout remains untouched.

## 0.2.0 - 2026-12-30

### Added
- **Quarantined hardware SIMD leaf crate (`crates/postie-hw`)**: Runtime-dispatched AVX2, SSSE3, SSE2, NEON, and portable SWAR kernels (cached `OnceLock` CPUID detection, zero `SIGILL` on SSE4.2-only CPUs) while preserving `#![forbid(unsafe_code)]` across the entire `postie` crate. Accelerates HTTP/1.1 header scanning (`10.6x`), response parsing (`2.8x`), chunked decoding, HTTP/2 header validation, `-w` literal scanning, and streaming PEM Base64 decoding (`10.4x`).
- **Buffered HTTP/2 & HPACK 4-bit nibble DFA (`src/h2.rs`, `src/hpack.rs`, `src/buf.rs`, `src/proxy.rs`)**: Persistent buffered HTTP/2 frame reader, 2 MiB stream / 4 MiB connection flow-control windows, throttled `-m` socket deadlines, `MSG_PEEK` TCP `CONNECT` tunneling, 4-bit HPACK Huffman nibble DFA (`1.55x`), O(1) length-bucketed HPACK static-table encoder (`4.2x`), and `[profile.release-dist]` (fat LTO).
- **Optional post-quantum TLS provider (`Cargo.toml`, `src/tls.rs`)**: Opt-in `--no-default-features --features aws-lc-rs` enabling `rustls/prefer-post-quantum` (`X25519MLKEM768` hybrid key exchange); `ring` stays default for minimum binary size and lowest single-shot HTTPS latency.
- **`sqwsh::http` codec integration (`src/encoding.rs`)**: Wired `sqwsh` (`default-features = false, features = ["http-codecs"]`) for `--compressed` decoding of `gzip`/`x-gzip`, `deflate` (zlib with raw RFC 1951 fallback), `br`, and `zstd` (RFC 8878), reversed stacked `Content-Encoding` chains (capped at depth 8), bomb limits (256 MiB output cap, 100x ratio after 1 MiB grace), and RFC 9842 shared-dictionary `dcz`/`dcb` decoding (`--dictionary <file>` + `Available-Dictionary` header).
- **Happy Eyeballs v2 (`src/eyeballs.rs`)**: Dual-stack IPv6-first address interleaving and 250 ms staggered TCP connection racing (RFC 8305) honoring `--connect-timeout` and `--max-time`.
- **Proxy support & Proxy Digest auth (`src/proxy.rs`, `src/client.rs`)**: `-x`/`--proxy`, `--proxy-user`, `--proxy-digest`, `--noproxy`, and `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/`NO_PROXY` env vars (supporting `*`, suffixes, `host:port`, and IPv4/IPv6 CIDR). Supports HTTP absolute-form forwarding, HTTP/HTTPS `CONNECT` tunneling, RFC 7616 `Proxy-Authenticate: Digest` on both forwarding proxies and `CONNECT` tunnels, and SOCKS5/SOCKS5H (RFC 1928/1929, remote DNS `ATYP=0x03` for `socks5h://`).
- **HTTP Digest auth (`src/digest.rs`)**: Zero-dependency pure-Rust RFC 7616 Digest authentication (`--digest`) supporting `SHA-256`, `SHA-256-sess`, `MD5`, `MD5-sess`, and `qop=auth` over both HTTP/1.1 and HTTP/2.
- **`.netrc` credentials (`src/netrc.rs`)**: `-n`/`--netrc` and `--netrc-file <path>` supporting `machine`, `default`, `login`, `password`, `account`, `macdef`, and `#` comments.
- **mTLS client certificates (`src/tls.rs`)**: `--cert <file>` and `--key <file>` supporting PKCS#8, PKCS#1 RSA, and SEC1 EC PEM private keys (or embedded key inside `--cert`).
- **Resume downloads (`src/cli.rs`, `src/lib.rs`, `src/client.rs`)**: `-C -` / `--continue-at <offset>` sending `Range: bytes=<offset>-`, appending on `206` (validating `Content-Range`), restarting on `200`, and exiting `0` when `416` matches total file size (`RangeUnsatisfiable` exit `33` otherwise).
- **RFC 6265bis cookies (`src/cookies.rs`)**: `SameSite` attribute parsing (rejecting `SameSite=None` without `Secure`), `Secure` origin enforcement, and `__Secure-` / `__Host-` cookie prefix validation.
- **Retry controls (`src/http.rs`, `src/client.rs`, `src/lib.rs`)**: Parses delta-seconds and HTTP-date `Retry-After` values (clamped to 120s / remaining `--max-time`); rewinds/truncates seekable `-o` files on mid-body failure and skips mid-body retry on stdout; added `--retry-connrefused` and `--retry-all-errors`.
- **`postie`-native short `--write-out` aliases (`src/writeout.rs`)**: Added `%{status}`, `%{bytes}`, `%{url}`, `%{dns_ms}`, `%{connect_ms}`, `%{tls_ms}`, `%{ttfb_ms}`, and `%{total_ms}` alongside compatibility variables.
- **Multi-arch Linux & Windows installers (`packaging/`, `.github/workflows/release.yml`)**: Added `packaging/nfpm.yaml` (`.deb` and `.rpm` for `amd64`/`arm64`), `packaging/windows/postie.wxs` (WiX v5 `.msi` installer with System `PATH` and `MajorUpgrade`), `packaging/windows/install.ps1` (zero-admin PowerShell installer with SHA-256 verification and `-Uninstall`), and automated release workflow.
- **Repeatable benchmark harness & expanded test suite (`benches/perf.rs`, `tests/features_and_rfcs.rs`)**: Expanded suite to `83` passing Rust workspace tests (`41` unit, `12` `features_and_rfcs`, `12` `integration`, `10` `rfc_conformance`, `8` `postie-hw`) plus `25/25` `tests/diff_vs_curl.py`.

### Changed
- **Independent internal API & terminal UX (`src/error.rs`, `src/writeout.rs`, `src/stat.rs`, `src/tls.rs`)**: Refactored `PostieError` variants/messages and `TransferStats` fields to idiomatic `postie`-native names (preserving numeric CLI exit codes), replaced `--stat` with `postie`'s compact proportional Gantt timing timeline, and switched CA bundle env var precedence to `--cacert` -> `POSTIE_CA_BUNDLE` -> `SSL_CERT_FILE` -> embedded Mozilla roots.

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

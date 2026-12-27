# Changelog

All notable changes to `postie` are documented in this file. This project follows [Semantic Versioning](https://semver.org/).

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

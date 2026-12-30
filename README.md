# postie

A small, synchronous Rust HTTP/1.1, HTTP/2, and TLS CLI with familiar shell flags and a built-in `--stat` proportional timing timeline.

[Benchmarks](BENCHMARKS.md) | [Compatibility](COMPATIBILITY.md) | [Install](INSTALL.md) | [Security](SECURITY.md) | [Changelog](CHANGELOG.md) | [Roadmap](TODO.md)

## Numbers Across Architectures

Measured directly on real hardware with `/usr/bin/time -f %M` peak RSS (1 warmup + 7 median runs on Linux; `--profile release-dist` fat LTO). Full details and `benches/perf.rs` microbenchmarks live in [BENCHMARKS.md](BENCHMARKS.md).

| Hardware / Target | Local HTTP GET (`postie` vs `curl`) | Local HTTPS GET (`postie` vs `curl`) | Differential Parity |
| :--- | :--- | :--- | :--- |
| ARM Cortex-A76 (`aarch64-gnu`, 2.50 MiB) | 3.87 ms, 2.64 MiB vs 11.84 ms, 11.80 MiB | 7.63 ms, 3.39 MiB vs 16.66 ms, 15.26 MiB | 25/25 |
| Intel Celeron J4105, no AVX (`x86_64-musl`, 3.08 MiB) | 4.28 ms, 1.45 MiB vs 13.05 ms, 10.45 MiB | 8.28 ms, 2.58 MiB vs 21.15 ms, 13.50 MiB | 25/25 (zero `SIGILL`) |
| Intel Core i9-14900K WSL2 (`x86_64-musl`, 3.08 MiB) | 0.96 ms, 1.38 MiB vs 3.19 ms, 12.49 MiB | 1.70 ms, 2.38 MiB vs 5.00 ms, 14.75 MiB | 25/25 |
| Intel Core i9-14900K Windows 11 (`postie.exe`, 2.85 MiB) | `-V`: 13.24 ms vs `curl.exe` 13.20 ms | WAN `example.com`: 62.89 ms (`--http2`) vs `curl.exe` 63.32 ms | `install.ps1` + `--http2` verified |

Timing timeline on ARM64: `postie -s --stat` runs in **3.67 ms / 2.95 MiB** vs Python `httpstat.py` at **114.33 ms / 16.91 MiB** (31.2x faster, 5.7x less RAM).

The honest trade-off: the stripped `postie` binary (2.50 to 3.08 MiB with default `ring`, or 3.69 to 4.96 MiB with optional post-quantum `aws-lc-rs`) is larger on disk than `/usr/bin/curl` (322.5 KiB) because `curl` dynamically loads 33 shared libraries (`OpenSSL`, `nghttp2`, `brotli`, `zstd`, `libssh2`, `LDAP`, `RTMP`, `Kerberos`) at runtime, whereas `postie` embeds `rustls`, `ring`, `webpki-roots`, `sqwsh` (`gzip`, `deflate`, `br`, `zstd`, `dcb`, `dcz`), runtime-dispatched SIMD (`postie-hw`), and its own RFC 9113 HTTP/2 stack directly.

## Why We Built It

Most shell scripts, health checks, and automated probes use a narrow slice of HTTP CLI features: loopback checks, JSON POSTs, redirect following, `-w '%{http_code}'`, `--resolve`, proxies, and TLS checks. Spawning `/usr/bin/curl` loads 33 shared libraries and burns 10 to 15 MiB of RSS per call, and Windows' built-in `curl.exe` does not support `--http2` at all.

We built `postie` as an independent, synchronous Rust CLI whose core crate enforces `#![forbid(unsafe_code)]` (quarantining optional SIMD intrinsics in a leaf `postie-hw` crate with runtime CPU feature detection). There is no async runtime (`tokio`), no `hyper`, no `clap`, and no `serde`. Plain `http://` transfers never allocate TLS or HTTP/2 state.

## Quickstart

```bash
# Build release binary (requires Rust toolchain)
cargo build --release

# Install system-wide (Linux)
sudo install -m 0755 target/release/postie /usr/local/bin/postie
```

Common usage mirrors `curl`:

```bash
# Basic probe with HTTP status code and timing
postie -sS -o /dev/null -w '%{http_code} %{time_total}s\n' http://127.0.0.1:8080/health

# JSON POST with custom header and fail exit code (22 on HTTP >= 400)
postie -fsS --json '{"ok":true}' -H 'X-Trace: 1' https://example.com/api

# Pinned DNS with custom CA bundle and HTTP/2
postie --http2 --cacert ./ca.pem --resolve example.test:8443:127.0.0.1 https://example.test:8443/data

# Built-in proportional timing timeline on stderr
postie -s -o /dev/null --stat https://example.com/

# Compact agent-readable HTTP probe summary (--ai, --top <N>, --max-body <chars>)
postie --ai https://example.com/api
postie --ai --top 10 --max-body 256 -L https://example.com/
postie --ai --max-body 0 https://example.com/health
```

Default stdout stays raw `curl`-compatible response bytes. Passing `--ai` switches stdout to a bounded `@postie` summary line (`method`, `status`, `proto`, `ms`, `bytes`, `ct`, `redirects`, `url`, plus `binary=true` for binary payloads), a sanitized `#headers[shown/total]` TSV table (auto-redacting sensitive auth and cookie headers such as `set-cookie`, `authorization`, `x-api-key`, and `proxy-authenticate` to `REDACTED`), and a 60/40 middle-truncated single-line `#body[preview_chars/total_bytes]` preview for text/JSON/HTML/XML payloads (`--max-body 0` omits the body preview; `--top 0` prints all headers). Errors under `--ai` print a single-line `!err postie: <cause>` on stderr while keeping the same numeric exit codes.

Sample `--stat` output over HTTP/2:

```text
postie timing  HTTP/2 200  (577 B, 172.66.147.243:443)
  Phase         Delta      Cumul   Timeline (163.8 ms)
  DNS         105.5ms    105.5ms   |================        |  64%
  TCP           9.7ms    115.2ms   |               ==       |   6%
  TLS          30.5ms    145.7ms   |                ======  |  19%
  Server       17.8ms    163.5ms   |                     ===|  11%
  Transfer      0.4ms    163.8ms   |                       =|   0%
  Total                  163.8ms
```

## Design Highlights

- Zero-copy header and chunked transfer parsing over reusable 32 KiB I/O buffers (`src/buf.rs`, `src/http.rs`, `src/chunked.rs`) accelerated by runtime-dispatched AVX2 / SSSE3 / SSE2 / NEON kernels in `crates/postie-hw`.
- Lazy synchronous TLS (`rustls` + `ring` by default, or opt-in post-quantum `--no-default-features --features aws-lc-rs`) with embedded Mozilla roots (`webpki-roots`), session ticket resumption, mTLS (`--cert` / `--key`), and `POSTIE_CA_BUNDLE` / `SSL_CERT_FILE` overrides.
- Clean-room RFC 7541 HPACK (4-bit nibble Huffman DFA verified against Kraft equality and Appendix C vectors) and RFC 9113 HTTP/2 (`h2` over ALPN and `h2c` via `--http2-prior-knowledge`) with buffered frame reads, 2 MiB stream / 4 MiB connection flow-control windows, trailing `HEADERS`, and same-origin connection reuse.
- Streaming decompression via `sqwsh::http` (`gzip`, `deflate` with raw RFC 1951 fallback, `br`, `zstd`, stacked chains, and RFC 9842 `dcb`/`dcz` shared dictionaries) with bomb limits.
- Happy Eyeballs v2 (RFC 8305) IPv6/IPv4 racing, HTTP/HTTPS/SOCKS5/SOCKS5H proxies with Basic and RFC 7616 `Proxy-Authenticate: Digest` support, RFC 7616 origin Digest auth, `.netrc`, RFC 6265bis cookies, `-C -` auto-resume, and safe mid-body retries (`--retry`, `--retry-connrefused`, `--retry-all-errors`).
- Streaming `-T` file uploads (64 KiB buffer on HTTP/1.x and streaming `DATA` pump on HTTP/2) and cross-platform `-o /dev/null` (`NUL` / `\\.\nul` on Windows).
- Drop-in shell exit codes (`1`, `2`, `3`, `6`, `7`, `16`, `22`, `23`, `26`, `28`, `33`, `35`, `47`, `52`, `56`, `60`, `61`, `92`).

## Tests

```bash
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
python3 tests/diff_vs_curl.py target/release/postie
```

The test suite runs offline with zero external network access: 92 Rust tests across the workspace (48 unit, 14 HTTP/1.1 integration, 10 RFC/adversarial conformance, 12 feature/proxy/mTLS/resume/retry integration tests, and 8 `postie-hw` SIMD tests) plus 25 head-to-head differential checks in [`tests/diff_vs_curl.py`](tests/diff_vs_curl.py).

## Scope

`postie` intentionally covers HTTP/1.0, HTTP/1.1, and HTTP/2 (`h2`/`h2c`) over direct TCP/TLS or HTTP/HTTPS/SOCKS5 proxies. It does not implement FTP, SFTP, SCP, SMTP, LDAP, or HTTP/3. See [COMPATIBILITY.md](COMPATIBILITY.md) for the exact flag table and behavioral deltas.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.

# postie

A small, synchronous Rust HTTP/1.1, HTTP/2, and TLS CLI with curl-compatible flags and a built-in `--stat` timing waterfall.

[Benchmarks](BENCHMARKS.md) | [Compatibility](COMPATIBILITY.md) | [Install](INSTALL.md) | [Security](SECURITY.md) | [Changelog](CHANGELOG.md) | [Roadmap](TODO.md)

## Numbers Across Architectures

Measured directly on real hardware with `/usr/bin/time -f %M` peak RSS (1 warmup + 7 median runs on Linux). Full details live in [BENCHMARKS.md](BENCHMARKS.md).

| Hardware / Target | Local HTTP GET (`postie` vs `curl`) | Local HTTPS GET (`postie` vs `curl`) | Differential Parity |
| :--- | :--- | :--- | :--- |
| ARM Cortex-A76 (`aarch64-gnu`, 1.69 MiB) | 3.78 ms, 2.57 MiB vs 15.76 ms, 12.10 MiB | 7.66 ms, 3.06 MiB vs 15.79 ms, 14.23 MiB | 25/25 |
| Intel Celeron J4105, no AVX (`x86_64-musl`, 2.07 MiB) | 1.74 ms, 1.02 MiB vs 11.54 ms, 10.36 MiB | 5.85 ms, 2.02 MiB vs 19.23 ms, 13.25 MiB | 25/25 (zero `SIGILL`) |
| Intel Core i7-6700HQ (`x86_64-musl`, 2.07 MiB) | 0.98 ms, 0.91 MiB vs 7.49 ms, 12.74 MiB | 3.17 ms, 1.96 MiB vs 11.57 ms, 14.85 MiB | 25/25 |
| Intel Core i9-14900K WSL2 (`x86_64-musl`, 2.07 MiB) | 0.38 ms, 0.79 MiB vs 2.56 ms, 10.83 MiB | 2.41 ms, 1.82 MiB vs 4.16 ms, 12.68 MiB | 25/25 |
| Intel Core i9-14900K Windows 11 (`postie.exe`, 1.85 MiB) | `-V`: 11.15 ms vs `curl.exe` 11.01 ms | WAN `example.com`: 58.71 ms vs `curl.exe` 64.98 ms | 28/28 unit tests |

Timing waterfall on ARM64: `postie -s --stat` runs in **3.67 ms / 2.95 MiB** vs Python `httpstat.py` at **114.33 ms / 16.91 MiB** (31.2x faster, 5.7x less RAM).

The honest trade-off: the stripped `postie` binary (1.69 to 2.07 MiB) is larger on disk than `/usr/bin/curl` (322.5 KiB) because `curl` dynamically loads 33 shared libraries (`OpenSSL`, `nghttp2`, `brotli`, `zstd`, `libssh2`, `LDAP`, `RTMP`, `Kerberos`) at runtime, whereas `postie` embeds `rustls`, `ring`, `webpki-roots`, `zlib-rs`, and its own RFC 9113 HTTP/2 stack directly.

## Why We Built It

Most shell scripts, health checks, and automated probes use a narrow slice of `curl`: loopback checks, JSON POSTs, redirect following, `-w '%{http_code}'`, `--resolve`, and TLS checks. Spawning `/usr/bin/curl` loads 33 shared libraries and burns 10 to 15 MiB of RSS per call, and Windows' built-in `curl.exe` does not support `--http2` at all.

We built `postie` to keep the CLI interface familiar while running as a single synchronous `#![forbid(unsafe_code)]` binary. There is no async runtime (`tokio`), no `hyper`, no `clap`, and no `serde`. Plain `http://` transfers never allocate TLS or HTTP/2 state.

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

# Built-in timing waterfall on stderr (replaces httpstat)
postie -s --stat https://example.com/
```

Sample `--stat` output over HTTP/2:

```text
HTTP/2 200  (577 bytes, 104.20.23.154:443)
  DNS Lookup   TCP Connection   TLS Handshake   Server Processing   Content Transfer
[   5.2ms |    7.7ms |   17.6ms |   10.4ms |    0.4ms]
             |                |               |                   |                  |
    namelookup:   5.2ms        |               |                   |                  |
                        connect:  12.9ms       |                   |                  |
                                    pretransfer:  30.6ms           |                  |
                                                        starttransfer:  41.0ms         |
                                                                                total:  41.4ms
```

## Design Highlights

- Zero-copy header and chunked transfer parsing over one reusable 16 KiB I/O buffer (`src/buf.rs`, `src/http.rs`, `src/chunked.rs`) with `TCP_NODELAY` enabled on every socket.
- Lazy synchronous TLS (`rustls` + `ring`) compiled with Mozilla roots via `webpki-roots`; skips root store setup on plain `http://`.
- Clean-room RFC 7541 HPACK (full Appendix B Huffman table verified against Kraft equality and Appendix C vectors) and RFC 9113 HTTP/2 (`h2` over ALPN and `h2c` via `--http2-prior-knowledge`) with coalesced frame writes, trailing `HEADERS` support, and automatic `WINDOW_UPDATE` flow control.
- Streaming gzip and deflate decompression via `flate2` with `zlib-rs` when `--compressed` is set.
- Streaming `-T` file uploads on HTTP/1.x (16 KiB stack buffer, constant memory regardless of file size).
- Works identically with `-o /dev/null` across Linux and Windows (plus `-o NUL` and `-o \\.\nul` on Windows).
- Curl-compatible exit codes (`1`, `2`, `3`, `6`, `7`, `16`, `22`, `23`, `26`, `28`, `35`, `47`, `52`, `56`, `60`, `61`, `92`).

## Tests

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --release
python3 tests/diff_vs_curl.py target/release/postie
```

The test suite runs offline with zero external network access: 49 Rust tests (28 unit, 12 HTTP/1.1 integration, and 9 RFC/adversarial conformance tests covering `h2c`, TLS ALPN `h2`, trailers, 103 Early Hints, 80 KiB H2 POST flow-control waits, `--resolve`, `--cacert`, `-k`, cookies, multipart uploads, gzip/deflate, retries, oversized headers, redirect loops, and exit codes) plus 25 head-to-head differential checks in [`tests/diff_vs_curl.py`](tests/diff_vs_curl.py).

## Scope

`postie` intentionally covers HTTP/1.0, HTTP/1.1, and HTTP/2 (`h2`/`h2c`) only. It does not implement FTP, SFTP, SCP, SMTP, LDAP, HTTP/3, or SOCKS/HTTP proxies yet. See [COMPATIBILITY.md](COMPATIBILITY.md) for the exact flag table and behavioral deltas against [curl](https://curl.se/docs/manpage.html).

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.

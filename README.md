# postie

A small, synchronous Rust HTTP/1.1, HTTP/2, and TLS CLI with curl-compatible flags and a built-in `--stat` timing waterfall.

[Benchmarks](BENCHMARKS.md) | [Compatibility](COMPATIBILITY.md) | [Install](INSTALL.md) | [Security](SECURITY.md) | [Changelog](CHANGELOG.md) | [Roadmap](TODO.md)

## Numbers on ARM64

Measured on a 4-core Cortex-A76 running Ubuntu 26.04.1 (`aarch64`, Linux 7.0.0) against `curl 8.18.0` and Python `httpstat.py`. Every row is the median of 7 runs after 1 warmup (`5` for `httpstat.py`), with peak RSS from `/usr/bin/time -f %M`. Full methodology lives in [BENCHMARKS.md](BENCHMARKS.md).

| Workload | `postie 0.1.0` | Incumbent | Ratio |
| :--- | ---: | ---: | :--- |
| Cold `--version` | 1.42 ms, 2.45 MiB | `curl`: 31.93 ms, 12.61 MiB | 22.5x faster, 5.1x less RAM |
| Local HTTP/1.1 GET (`-s`) | 3.78 ms, 2.57 MiB | `curl`: 15.76 ms, 12.10 MiB | 4.2x faster, 4.7x less RAM |
| Local HTTPS GET (`-sk`) | 7.66 ms, 3.06 MiB | `curl`: 15.82 ms, 14.23 MiB | 2.1x faster, 4.7x less RAM |
| Local HTTPS GET (`--cacert`) | 7.66 ms, 3.06 MiB | `curl`: 15.79 ms, 14.23 MiB | 2.1x faster, 4.7x less RAM |
| Timing waterfall (`--stat`) | 3.67 ms, 2.95 MiB | `httpstat.py`: 114.33 ms, 16.91 MiB | 31.2x faster, 5.7x less RAM |
| Shared libraries (`ldd`) | 4 (`libc`, `libgcc_s`, `ld-linux`, `vdso`) | `curl`: 33 | 8.3x fewer dynamic deps |

The honest trade-off: the stripped `postie` binary is 1.69 MiB on disk, while `/usr/bin/curl` is 322.5 KiB. `curl` looks smaller on disk only because it dynamically loads OpenSSL, nghttp2, brotli, zstd, libssh2, LDAP, RTMP, and Kerberos at startup (33 shared libraries), whereas `postie` links `rustls`, `ring`, Mozilla roots (`webpki-roots`), `zlib-rs`, and its own RFC 9113 HTTP/2 stack directly.

## Why We Built It

Most shell scripts, health checks, and AI tool calls only use a narrow slice of `curl`: loopback probes, JSON POSTs, redirect following, `-w '%{http_code}'`, `--resolve`, and TLS checks. On our ARM64 host, spawning `/usr/bin/curl` for each check loads 33 shared libraries and burns 12 to 14 MiB of RSS before a single byte hits the wire. Running Python `httpstat.py` for timing adds another 114 ms and 17 MiB.

We built `postie` to keep the CLI interface familiar while cutting process startup and memory overhead down to a single synchronous binary with `#![forbid(unsafe_code)]`. There is no async runtime (`tokio`), no `hyper`, no `clap`, and no `serde`. Plain `http://` transfers never allocate TLS or HTTP/2 state.

## Quickstart

```bash
# Build release binary (requires Rust toolchain)
cargo build --release

# Install system-wide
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

Sample `--stat` output on a local HTTPS request:

```text
HTTP/1.0 200  (18 bytes, 127.0.0.1:34685)
  DNS Lookup   TCP Connection   TLS Handshake   Server Processing   Content Transfer
[   0.0ms |    0.1ms |    2.9ms |    0.8ms |    0.1ms]
             |                |               |                   |                  |
    namelookup:   0.0ms        |               |                   |                  |
                        connect:   0.2ms       |                   |                  |
                                    pretransfer:   3.1ms           |                  |
                                                        starttransfer:   3.9ms         |
                                                                                total:   3.9ms
```

## Design Highlights

- Zero-copy header and chunked transfer parsing over one reusable 16 KiB I/O buffer (`src/buf.rs`, `src/http.rs`, `src/chunked.rs`).
- Lazy synchronous TLS (`rustls` + `ring`) compiled with Mozilla roots via `webpki-roots`; skips root store setup on plain `http://`.
- Clean-room RFC 7541 HPACK (full Appendix B Huffman table verified against Kraft equality and Appendix C vectors) and RFC 9113 HTTP/2 (`h2` over ALPN and `h2c` via `--http2-prior-knowledge`) with automatic `WINDOW_UPDATE` flow control.
- Streaming gzip and deflate decompression via `flate2` with `zlib-rs` when `--compressed` is set.
- Streaming `-T` file uploads on HTTP/1.x (16 KiB stack buffer, constant memory regardless of file size).
- Curl-compatible exit codes (`1`, `2`, `3`, `6`, `7`, `16`, `22`, `23`, `26`, `28`, `35`, `47`, `52`, `56`, `60`, `61`, `92`).

## Tests

```bash
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --release
```

All 46 tests run offline with zero external network access (28 unit tests, 12 HTTP/1.1 integration tests, and 6 RFC conformance tests covering `h2c`, TLS ALPN `h2`, `--resolve`, `--cacert`, `-k`, cookies, multipart uploads, gzip/deflate, retries, and exit codes).

## Scope

`postie` intentionally covers HTTP/1.0, HTTP/1.1, and HTTP/2 (`h2`/`h2c`) only. It does not implement FTP, SFTP, SCP, SMTP, LDAP, HTTP/3, or SOCKS/HTTP proxies yet. See [COMPATIBILITY.md](COMPATIBILITY.md) for the exact flag table and behavioral deltas against [curl](https://curl.se/docs/manpage.html).

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.

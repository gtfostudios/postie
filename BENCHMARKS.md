# Benchmarks

All numbers below were measured directly on real hardware with `/usr/bin/time -f %M` for peak RSS and Python `time.perf_counter()` (or PowerShell `Measure-Command` on Windows) for wall-clock latency. No estimates or synthetic simulations are included.

## Binary Footprint Across Targets

Built with `rustc 1.101.0 (4fe83d837 2026-12-22)` using `--profile release-dist` (`opt-level = 3`, `lto = "fat"`, `codegen-units = 1`, `strip = true`, `panic = "abort"`), including `sqwsh` (`gzip`, `deflate`, `br`, `zstd`, `dcb`, `dcz`), `rustls`, Mozilla roots, and runtime-dispatched SIMD (`postie-hw`):

| Target Triple / TLS Provider | Bytes | Size | Linking |
| :--- | ---: | ---: | :--- |
| `aarch64-unknown-linux-gnu` (`ring`, default) | 2,626,656 | 2.50 MiB | 4 dynamic libs (`libc`, `libgcc_s`, `ld-linux`, `vdso`) |
| `x86_64-pc-windows-gnu` (`postie.exe`, `ring`) | 2,992,640 | 2.85 MiB | Windows system DLLs only (no MinGW runtime DLLs) |
| `x86_64-unknown-linux-gnu` (`ring`, default) | 3,091,376 | 2.95 MiB | Standard glibc dynamic libs |
| `x86_64-unknown-linux-musl` (`ring`, default) | 3,224,584 | 3.08 MiB | Statically linked (0 external `.so` deps) |
| `aarch64-unknown-linux-gnu` (`aws-lc-rs+pq`) | 3,871,840 | 3.69 MiB | Optional post-quantum `X25519MLKEM768` build |
| `x86_64-unknown-linux-gnu` (`aws-lc-rs+pq`) | 5,197,704 | 4.96 MiB | Optional post-quantum `X25519MLKEM768` build |
| System `/usr/bin/curl` (`aarch64`) | 330,288 | 322.5 KiB | 33 shared libs (OpenSSL, nghttp2, brotli, zstd, SSH2, LDAP, RTMP, Kerberos) |

## Multi-Architecture Fleet Matrix

Local loopback benchmarks return an 18-byte `200 OK` body (1 warmup + 7 runs median on Linux). Local HTTPS uses an ephemeral EC P-256 CA and a `CA:FALSE` leaf certificate. WAN HTTP/2 measures 5 median cold runs against `https://example.com/`.

| Hardware / OS | Target / TLS | HTTP GET (`postie` vs `curl`) | HTTPS GET (`postie` vs `curl`) | WAN H2 (`postie` vs `curl`) | Parity / Tests |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 4-core ARM Cortex-A76 (Ubuntu 26.04.1, kernel 7.0.0) | `aarch64-gnu` (`ring`) | 3.87 ms, 2.64 MiB vs 11.84 ms, 11.80 MiB | 7.63 ms, 3.39 MiB vs 16.66 ms, 15.26 MiB | 58.1 ms, 5.89 MiB vs 60.4 ms, 17.79 MiB | 25/25 `diff_vs_curl.py`, zero `SIGILL` |
| 4-core ARM Cortex-A76 (Ubuntu 26.04.1, kernel 7.0.0) | `aarch64-gnu` (`aws-lc-rs+pq`) | 3.63 ms, 2.88 MiB vs 11.84 ms, 11.80 MiB | 65.90 ms, 4.75 MiB vs 16.66 ms, 15.26 MiB | 109.7 ms, 7.14 MiB vs 60.4 ms, 17.79 MiB | 25/25 `diff_vs_curl.py` |
| Intel Celeron J4105 1.50 GHz, SSE4.2/SSSE3, no AVX/AVX2 (Ubuntu 26.10, kernel 7.3.0) | `x86_64-musl` (`ring`) | 4.28 ms, 1.45 MiB vs 13.05 ms, 10.45 MiB | 8.28 ms, 2.58 MiB vs 21.15 ms, 13.50 MiB | 55.3 ms, 2.70 MiB vs 147.4 ms, 27.68 MiB | 25/25 `diff_vs_curl.py`, zero `SIGILL` |
| Intel Celeron J4105 1.50 GHz, no AVX/AVX2 (Ubuntu 26.10, kernel 7.3.0) | `x86_64-gnu` (`ring`) | 5.80 ms, 3.20 MiB vs 13.05 ms, 10.45 MiB | 10.48 ms, 4.45 MiB vs 21.15 ms, 13.50 MiB | 56.4 ms, 4.71 MiB vs 147.4 ms, 27.68 MiB | 25/25 `diff_vs_curl.py`, zero `SIGILL` |
| Intel Celeron J4105 1.50 GHz, no AVX/AVX2 (Ubuntu 26.10, kernel 7.3.0) | `x86_64-gnu` (`aws-lc-rs+pq`) | 5.35 ms, 3.81 MiB vs 13.05 ms, 10.45 MiB | 97.13 ms, 5.68 MiB vs 21.15 ms, 13.50 MiB | 132.1 ms, 6.00 MiB vs 147.4 ms, 27.68 MiB | 25/25 `diff_vs_curl.py`, zero `SIGILL` |
| Intel Core i9-14900K (Ubuntu 24.04.5 WSL2, GLIBC 2.39) | `x86_64-musl` (`ring`) | 0.96 ms, 1.38 MiB vs 3.19 ms, 12.49 MiB | 1.70 ms, 2.38 MiB vs 5.00 ms, 14.75 MiB | 49.9 ms, 2.63 MiB vs 41.1 ms, 15.63 MiB | 81/81 Rust, 25/25 `diff_vs_curl.py` |
| Intel Core i9-14900K (Ubuntu 24.04.5 WSL2, GLIBC 2.39) | `x86_64-gnu` (`ring`) | 1.25 ms, 2.89 MiB vs 3.19 ms, 12.49 MiB | 2.18 ms, 4.39 MiB vs 5.00 ms, 14.75 MiB | 49.5 ms, 4.64 MiB vs 41.1 ms, 15.63 MiB | 81/81 Rust, 25/25 `diff_vs_curl.py` |
| Intel Core i9-14900K (Ubuntu 24.04.5 WSL2, GLIBC 2.39) | `x86_64-gnu` (`aws-lc-rs+pq`) | 1.22 ms, 3.62 MiB vs 3.19 ms, 12.49 MiB | 19.19 ms, 5.38 MiB vs 5.00 ms, 14.75 MiB | 53.2 ms, 5.88 MiB vs 41.1 ms, 15.63 MiB | 73/73 Rust, 25/25 `diff_vs_curl.py` |
| Intel Core i9-14900K (Windows 11 Pro, `postie 0.2.0`) | `x86_64-windows-gnu` (`ring`) | `postie -V` med 13.24 ms vs `curl.exe` 13.20 ms | `install.ps1` + `-Uninstall` verified | WAN `example.com`: 62.89 ms (`--http2`) vs `curl.exe` 63.32 ms | `--http2` 200 OK (51.4 ms `--stat`) |

Note on Windows 11: the built-in `curl.exe` reports `option --http2: the installed libcurl version does not support this`, while `postie.exe` negotiates HTTP/2 over ALPN directly with zero extra DLLs.

## Hardware-Accelerated Pipeline Microbenchmarks (`benches/perf.rs`)

`postie-hw` uses cached `OnceLock` CPUID / NEON runtime dispatch (AVX2 -> SSSE3 -> SSE2 -> SWAR on `x86_64`; NEON on `aarch64`), keeping `#![forbid(unsafe_code)]` across the main `postie` crate and avoiding `-C target-cpu=native` so binaries run cleanly on SSE4.2-only CPUs.

| Workload | Intel Core i9-14900K (AVX2) | ARM Cortex-A76 (NEON) | Intel Celeron J4105 (SSE4.2/SSSE3) |
| :--- | ---: | ---: | ---: |
| `http1_find_header_end (2 KiB)` | 32,287 MiB/s (0.06 us) | 6,299 MiB/s (0.31 us) | 3,871 MiB/s (0.50 us) |
| `http1_find_header_end (16 KiB)` | 36,421 MiB/s (0.43 us) | 6,838 MiB/s (2.28 us) | 4,303 MiB/s (3.62 us) |
| `http1_parse_response_head (2 KiB)` | 4,117 MiB/s (0.47 us) | 1,172 MiB/s (1.64 us) | 657 MiB/s (2.93 us) |
| `chunked_decode (128B x 128 KiB)` | 18,044 MiB/s (7.25 us) | 6,304 MiB/s (20.76 us) | 3,780 MiB/s (34.62 us) |
| `hpack_decode_huffman_block` (4-bit nibble DFA) | 218.8 MiB/s (1.08 us) | 67.6 MiB/s (3.48 us) | 7.8 MiB/s (30.36 us, musl) |
| `hpack_encode_request_headers` | 2,410 MiB/s (0.10 us) | 869 MiB/s (0.28 us) | 327 MiB/s (0.75 us) |
| `base64_decode_pem (220 KiB)` | 6,913 MiB/s (31.56 us) | 1,393 MiB/s (156.65 us) | 521 MiB/s (418.70 us) |
| `body_decode_gzip (4 MiB)` | 837 MiB/s (4.78 ms) | 363 MiB/s (11.02 ms) | 264 MiB/s (15.13 ms) |
| `body_decode_raw_deflate (4 MiB)` | 853 MiB/s (4.69 ms) | 376 MiB/s (10.64 ms) | 287 MiB/s (13.95 ms) |
| `body_decode_zstd (4 MiB)` | 2,852 MiB/s (1.40 ms) | 379 MiB/s (10.56 ms) | 452 MiB/s (8.86 ms) |
| `h2_loopback_16MiB (no deadline)` | 2,736 MiB/s (5.85 ms) | 337 MiB/s (47.45 ms) | 314 MiB/s (51.03 ms) |
| `h2_loopback_16MiB (-m deadline)` | 2,448 MiB/s (6.54 ms) | 274 MiB/s (58.50 ms) | 315 MiB/s (50.78 ms) |

Before vs after on Intel Core i9-14900K (scalar baseline vs SIMD + buffered HTTP/2 + 2 MiB/4 MiB flow-control windows + 4-bit HPACK nibble DFA):

- `http1_find_header_end (16 KiB)`: 3,442 MiB/s -> 36,421 MiB/s (10.6x)
- `base64_decode_pem (220 KiB)`: 662 MiB/s -> 6,913 MiB/s (10.4x)
- `hpack_encode_request_headers`: 571 MiB/s -> 2,410 MiB/s (4.2x)
- `http1_parse_response_head (2 KiB)`: 1,461 MiB/s -> 4,117 MiB/s (2.8x)
- `h2_loopback_16MiB (no deadline)`: 1,583 MiB/s -> 2,736 MiB/s (1.7x; WAN BDP ceiling raised from ~1.3 MiB/s to 40+ MiB/s)
- `hpack_decode_huffman_block`: 141 MiB/s -> 219 MiB/s (1.55x)

## ARM64 Detailed Results (Phase 0 vs `postie 0.1.0`)

Environment: 4-core ARM Cortex-A76 (`aarch64`), Ubuntu 26.04.1 LTS, kernel `7.0.0-1024-raspi`, `curl 8.18.0`, `Python 3.14.4`.

| Workload | Min (ms) | Median (ms) | Max (ms) | Peak RSS (KiB) | Peak RSS (MiB) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `postie -V` | 1.40 | 1.42 | 1.62 | 2,508 | 2.45 |
| `curl --version` | 15.85 | 31.93 | 32.00 | 12,916 | 12.61 |
| `postie -s http://127.0.0.1:<port>/hello` | 3.66 | 3.78 | 3.79 | 2,636 | 2.57 |
| `curl -s http://127.0.0.1:<port>/hello` | 15.72 | 15.76 | 15.84 | 12,392 | 12.10 |
| `postie -sk https://127.0.0.1:<port>/hello` | 7.64 | 7.66 | 7.73 | 3,132 | 3.06 |
| `curl -sk https://127.0.0.1:<port>/hello` | 15.77 | 15.82 | 31.97 | 14,568 | 14.23 |
| `postie -s --cacert ca.crt https://127.0.0.1:<port>/hello` | 7.61 | 7.66 | 7.72 | 3,132 | 3.06 |
| `curl -s --cacert ca.crt https://127.0.0.1:<port>/hello` | 15.76 | 15.79 | 15.86 | 14,568 | 14.23 |
| `postie -s --stat http://127.0.0.1:<port>/hello` | 3.65 | 3.67 | 3.87 | 3,020 | 2.95 |
| `python3 httpstat.py http://127.0.0.1:<port>/hello` | 114.20 | 114.33 | 114.37 | 17,320 | 16.91 |

## WAN HTTP/2 Before vs After `TCP_NODELAY` and Frame Coalescing (ARM64)

Enabling `TCP_NODELAY` and coalescing the HTTP/2 preface, `SETTINGS`, and `HEADERS` into a single write removed the Nagle + Delayed ACK stall on remote endpoints:

| Endpoint | Before (Server Processing / Total) | After (Server Processing / Total) | `curl --http2` (Total) |
| :--- | ---: | ---: | ---: |
| `https://example.com/` | 23.9 ms / 66.0 ms | 13.6 ms / 54.5 ms | 39.5 ms |
| `https://httpbin.org/headers` | 62.9 ms / 105.3 ms | 12.2 ms / 62.6 ms | 50.1 ms |

## Honest Trade-Offs

- On disk, `postie` (2.44 to 3.06 MiB for default `ring`, or 3.69 to 4.96 MiB with optional `aws-lc-rs+pq`) is larger than `/usr/bin/curl` (322.5 KiB) because crypto, TLS, Mozilla roots, brotli, zstd, zlib-rs, and HTTP/2 are compiled in instead of loaded from 33 shared libraries.
- The opt-in `aws-lc-rs` feature adds hybrid post-quantum `X25519MLKEM768` key exchange, but `aws-lc-sys` incurs a cold-start DRBG / jitter-entropy seeding cost on single-shot HTTPS invocations (+17 ms on Core i9-14900K, +58 ms on Cortex-A76, +87 ms on Celeron J4105) and increases binary size by ~1.25 to 2.0 MiB. Keep the default `ring` feature for fast single-shot CLI latency; opt into `--no-default-features --features aws-lc-rs` only when post-quantum key exchange is required.
- Multi-threaded bulk downloads and cross-invocation connection pools are intentionally out of scope.

## Reproducing

```bash
# Offline differential suite against system curl
python3 tests/diff_vs_curl.py target/release-dist/postie

# Hardware microbenchmarks (HTTP/1.1, chunked, HPACK, Base64, gzip/deflate/zstd, H2 loopback)
cargo bench --bench perf

# Check static musl linking
ldd target/x86_64-unknown-linux-musl/release-dist/postie

# Compare local cold startup and memory
/usr/bin/time -f '%es %MKB' postie -V
/usr/bin/time -f '%es %MKB' curl --version
```

# Benchmarks

All numbers below were measured directly on real hardware with `/usr/bin/time -f %M` for peak RSS and Python `time.perf_counter()` (or PowerShell `Measure-Command` on Windows) for wall-clock latency. No estimates or synthetic simulations are included.

## Binary Footprint Across Targets

Built with `rustc 1.101.0 (4fe83d837 2026-12-22)` (`opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, `strip = true`, `panic = "abort"`):

| Target Triple | Bytes | Size | Linking |
| :--- | ---: | ---: | :--- |
| `aarch64-unknown-linux-gnu` | 1,774,504 | 1.69 MiB | 4 dynamic libs (`libc`, `libgcc_s`, `ld-linux`, `vdso`) |
| `x86_64-pc-windows-gnu` (`postie.exe`) | 1,937,920 | 1.85 MiB | Windows system DLLs only (no MinGW runtime DLLs) |
| `x86_64-unknown-linux-gnu` | 2,053,112 | 1.96 MiB | Standard glibc dynamic libs |
| `x86_64-unknown-linux-musl` | 2,167,696 | 2.07 MiB | Statically linked (0 external `.so` deps) |
| System `/usr/bin/curl` (`aarch64`) | 330,288 | 322.5 KiB | 33 shared libs (OpenSSL, nghttp2, brotli, zstd, SSH2, LDAP, RTMP, Kerberos) |

## Multi-Architecture Fleet Matrix

Local loopback benchmarks return an 18-byte `200 OK` body (1 warmup + 7 runs median on Linux). Local HTTPS uses an ephemeral EC P-256 CA and a `CA:FALSE` leaf certificate.

| Hardware / OS | Target | HTTP GET (`postie` vs `curl`) | HTTPS GET (`postie` vs `curl`) | Parity / Tests |
| :--- | :--- | :--- | :--- | :--- |
| 4-core ARM Cortex-A76 (Ubuntu 26.04.1, kernel 7.0.0) | `aarch64-gnu` | 3.78 ms, 2.57 MiB vs 15.76 ms, 12.10 MiB | 7.66 ms, 3.06 MiB vs 15.79 ms, 14.23 MiB | 49/49 Rust, 9/9 `verify_curl.py`, 25/25 `diff_vs_curl.py` |
| Intel Celeron J4105 1.50 GHz, SSE4.2/AES/SHA-NI, no AVX/AVX2 (Ubuntu 26.10) | `x86_64-musl` | 1.74 ms, 1.02 MiB vs 11.54 ms, 10.36 MiB | 5.85 ms, 2.02 MiB vs 19.23 ms, 13.25 MiB | 25/25 `diff_vs_curl.py` (`musl` and `gnu`), zero `SIGILL` |
| Intel Celeron J4105 1.50 GHz, no AVX/AVX2 (Ubuntu 26.10) | `x86_64-gnu` | 2.85 ms, 2.79 MiB vs 11.54 ms, 10.36 MiB | 6.92 ms, 3.84 MiB vs 19.23 ms, 13.25 MiB | 25/25 `diff_vs_curl.py` |
| Intel Core i7-6700HQ (Ubuntu 26.04.1) | `x86_64-musl` | 0.98 ms, 0.91 MiB vs 7.49 ms, 12.74 MiB | 3.17 ms, 1.96 MiB vs 11.57 ms, 14.85 MiB | 25/25 `diff_vs_curl.py` |
| Intel Core i9-14900K (Ubuntu 24.04.5 WSL2, GLIBC 2.39) | `x86_64-musl` | 0.38 ms, 0.79 MiB vs 2.56 ms, 10.83 MiB | 2.41 ms, 1.82 MiB vs 4.16 ms, 12.68 MiB | 49/49 Rust, 25/25 `diff_vs_curl.py` |
| Intel Core i9-14900K (Ubuntu 24.04.5 WSL2, GLIBC 2.39) | `x86_64-gnu` | 0.64 ms, 2.40 MiB vs 2.56 ms, 10.83 MiB | 2.60 ms, 3.33 MiB vs 4.16 ms, 12.68 MiB | 49/49 Rust, 25/25 `diff_vs_curl.py` |
| Intel Core i9-14900K (Windows 11 build 26300) | `x86_64-windows-gnu` | `postie -V` avg 11.15 ms vs `curl.exe` 11.01 ms | WAN `example.com`: 58.71 ms vs `curl.exe` 64.98 ms | 28/28 unit tests, `--http2` 200 OK (41.4 ms `--stat`) |

Note on Windows 11: the built-in `curl.exe` reports `option --http2: the installed libcurl version does not support this`, while `postie.exe` negotiates HTTP/2 over ALPN directly with zero extra DLLs.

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

- On disk, `postie` (1.69 to 2.07 MiB depending on target) is larger than `/usr/bin/curl` (322.5 KiB) because crypto, TLS, Mozilla roots, compression, and HTTP/2 are compiled in instead of loaded from 33 shared libraries.
- Remote HTTPS cold requests remain slightly slower than `curl` (~12 to 15 ms gap on ARM64) due to `rustls` + `ring` vs OpenSSL 3.5 assembly tuning and TLS record buffering on a single connection.
- Multi-threaded bulk downloads and cross-invocation connection pools are intentionally out of scope.

## Reproducing

```bash
# Offline differential suite against system curl
python3 tests/diff_vs_curl.py target/release/postie

# Check static musl linking
ldd target/x86_64-unknown-linux-musl/release/postie

# Compare local cold startup and memory
/usr/bin/time -f '%es %MKB' postie -V
/usr/bin/time -f '%es %MKB' curl --version
```

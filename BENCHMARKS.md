# Benchmarks

All numbers below were measured directly on real hardware with `/usr/bin/time -f %M` for peak RSS and Python `time.perf_counter()` for wall-clock latency. No estimates or synthetic simulations are included.

## Environment

- CPU: 4-core ARM Cortex-A76 (`aarch64`)
- OS: Ubuntu 26.04.1 LTS (Resolute Raccoon), kernel `7.0.0-1024-raspi`
- Compiler: `rustc 1.101.0 (4fe83d837 2026-12-22)` (cross-compiled release with `opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, `strip = true`, `panic = "abort"`)
- Baselines:
  - `curl 8.18.0 (aarch64-unknown-linux-gnu) libcurl/8.18.0 OpenSSL/3.5.5 zlib/1.3.1 brotli/1.2.0 zstd/1.5.7 libidn2/2.3.8 libpsl/0.21.2 libssh2/1.11.1 nghttp2/1.68.0 librtmp/2.3 mit-krb5/1.22.1 OpenLDAP/2.6.13`
  - `Python 3.14.4` running `httpstat.py`

## Binary Footprint and Shared Libraries

| Binary | Size (bytes) | Size | Shared libs (`ldd`) | Notes |
| :--- | ---: | ---: | ---: | :--- |
| `/usr/local/bin/postie` | 1,774,504 | 1.69 MiB | 4 | Includes `rustls`, `ring`, `webpki-roots`, `zlib-rs`, HTTP/2, `--stat` |
| `/usr/bin/curl` | 330,288 | 322.5 KiB | 33 | Loads OpenSSL, nghttp2, brotli, zstd, libssh2, LDAP, RTMP, Kerberos |

`postie` shared library list:

```text
linux-vdso.so.1
libc.so.6
/lib/ld-linux-aarch64.so.1
libgcc_s.so.1
```

## Phase 0 Baseline (Before Build)

Recorded on the same host against a local Python `ThreadingHTTPServer` returning an 18-byte `200 OK` body (`runs=5`, median reported):

| Command | Min (ms) | Median (ms) | Max (ms) | Peak RSS (KiB) | Peak RSS (MiB) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `curl -s http://127.0.0.1:<port>/hello` | 16.10 | 16.20 | 16.21 | 12,208 | 11.92 |
| `curl --version` | 32.19 | 32.20 | 32.34 | 12,716 | 12.42 |
| `python3 httpstat.py http://127.0.0.1:<port>/hello` | 216.05 | 270.01 | 368.22 | 18,680 | 18.24 |

## Head-to-Head Results (`postie 0.1.0` vs `curl 8.18.0` and `httpstat.py`)

Measured with 1 warmup run followed by 7 timed runs (5 timed runs for `httpstat.py`). Local TLS used an ephemeral EC P-256 CA and a leaf certificate (`basicConstraints=CA:FALSE`, SAN `DNS:localhost,IP:127.0.0.1`).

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

## External Black-Box Parity Verifiers

- `verify_curl.py` (9 HTTP/1.1 checks: GET, `-i`, `-I`, POST+`-H`+`-d`, `-L`, `-f` exit 22, `-u`, chunked decode, `-o`+`-w`): **9/9 passed**. Median `3.73 ms` / `2.38 MiB` RSS vs `curl` `15.87 ms` / `12.04 MiB` RSS.
- `verify_httpstat.py` (4 checks via `postie --stat` wrapper: status, timing breakdown, `-H`, `-X POST`): **4/4 passed**. Median `3.59 ms` / `2.38 MiB` RSS vs `httpstat.py` `114.29 ms` / `16.91 MiB` RSS.

## Honest Trade-Offs

- On disk, `postie` (1.69 MiB) is 5.2x larger than `/usr/bin/curl` (322.5 KiB) because crypto, TLS, root certificates, and compression are statically compiled in rather than pulled from system `.so` files.
- Single-connection HTTPS throughput is bound by `rustls` + `ring` handshake cost (~2.9 ms for EC P-256 on Cortex-A76), and `postie` has no HTTP/3 (QUIC) or persistent connection pool across separate CLI invocations.
- Multi-threaded bulk downloads are out of scope; `postie` is built as a single-request synchronous CLI.

## Reproducing

```bash
# Verify size and shared libraries
ls -lh target/release/postie
ldd target/release/postie

# Compare cold startup
/usr/bin/time -f '%es %MKB' postie -V
/usr/bin/time -f '%es %MKB' curl --version

# Compare local HTTP/1.1 GET (replace <port> with a local server)
/usr/bin/time -f '%es %MKB' postie -s http://127.0.0.1:<port>/hello
/usr/bin/time -f '%es %MKB' curl -s http://127.0.0.1:<port>/hello
```

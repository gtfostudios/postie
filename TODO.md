# Roadmap

## Completed in 0.2.0

- `sqwsh::http` codec integration for `gzip`, `deflate` (with raw RFC 1951 fallback), `br`, `zstd` (RFC 8878), stacked `Content-Encoding` chains, and RFC 9842 `dcz`/`dcb` shared dictionaries (`--dictionary`) with bomb limits.
- HTTP/2 RFC 9113 strictness (`PROTOCOL_ERROR` on stream-0 `RST_STREAM`/`HEADERS`/`CONTINUATION`/`DATA` and pseudo-headers in trailing `HEADERS`), trailer capture/surfacing (HTTP/1.1 & HTTP/2), same-origin H2 connection reuse, and streaming `-T` uploads.
- Shared per-invocation `Arc<ClientConfig>` for TLS session ticket resumption across redirects and retries, plus mTLS client certs (`--cert` / `--key`).
- Happy Eyeballs v2 (RFC 8305) IPv6/IPv4 interleaving and 250 ms staggered connection racing.
- Proxy support (`-x`/`--proxy`, `--proxy-user`, `--proxy-digest`, `--noproxy`, `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/`NO_PROXY`), HTTP `CONNECT` tunneling (over HTTP and HTTPS proxies), `Proxy-Authenticate: Digest` (forwarding + `CONNECT`), and SOCKS5/SOCKS5H (RFC 1928/1929).
- `Retry-After` (delta-seconds & HTTP-date) with safe mid-body rewind/stdout protection, `--retry-connrefused`, `--retry-all-errors`, `-C -` auto-resume, RFC 6265bis cookies (`SameSite`, `__Host-`, `__Secure-`), HTTP Digest auth (`--digest`, SHA-256 & MD5), and `.netrc` (`-n` / `--netrc-file`).
- Hardware-accelerated parsing and streaming pipeline: quarantined `postie-hw` SIMD crate (runtime-dispatched AVX2 / SSSE3 / SSE2 / NEON, `#![forbid(unsafe_code)]` preserved in `postie`), buffered HTTP/2 frame reader with 2 MiB stream / 4 MiB connection flow-control windows and throttled `-m` deadlines, 4-bit HPACK Huffman nibble DFA, and single-pass SIMD PEM Base64 decoding.
- Optional post-quantum TLS provider feature flag (`--no-default-features --features aws-lc-rs`, enabling `rustls/prefer-post-quantum` `X25519MLKEM768` hybrid key exchange; `ring` remains the default for minimum binary size and fastest single-shot HTTPS startup).
- Independent internal API & terminal UX: `postie`-native error types/messages (`PostieError`), `TransferStats` field names, `POSTIE_CA_BUNDLE` / `SSL_CERT_FILE` CA override precedence, `postie`-native short `-w` aliases (`%{status}`, `%{bytes}`, `%{url}`, `%{dns_ms}`, `%{connect_ms}`, `%{tls_ms}`, `%{ttfb_ms}`, `%{total_ms}`), and original proportional `--stat` Gantt timing timeline.
- Multi-arch Linux `.deb` / `.rpm` packaging (`packaging/nfpm.yaml`), Windows `.msi` installer (`packaging/windows/postie.wxs`), zero-admin PowerShell installer (`packaging/windows/install.ps1`), and automated release CI (`.github/workflows/release.yml`).

## Planned

- Pin `sqwsh` dependency in `Cargo.toml` to a published `v0.9.6+` tag / crates.io version (replacing the local `../sqwsh` path dependency) once `sqwsh v0.9.6` is pushed publicly.
- Publish `gtfostudios/postie` `v0.2.0` GitHub Release (triggering signed/checksummed `.deb`, `.rpm`, static `musl`, Windows `.msi`, `.zip`, and `install.ps1`) and add `.deb` packages to the public APT repository.
- Optional Winget manifest submission once the first public Windows `.msi` GitHub Release URL is live.

## Intentionally Out of Scope

- Non-HTTP protocols (FTP, SFTP, SCP, SMTP, IMAP, LDAP, RTMP, Gopher).
- HTTP/3 (QUIC) until a lean synchronous option makes sense without pulling an async runtime.
- Legacy enterprise auth schemes (NTLM, Negotiate/Kerberos) and curl `.curlrc` / `-K` config scripting.
- Parallel transfer orchestration (`-Z`) and URL glob expansion.

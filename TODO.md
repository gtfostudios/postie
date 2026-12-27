# Roadmap

## Planned

- Optional `brotli` and `zstd` response decoding for `--compressed` (likely behind Cargo features to keep default binary size small).
- HTTP/2 streaming file upload for `-T <path>` (currently buffered in memory on H2 while HTTP/1.x streams in 16 KiB chunks).
- `--http-proxy` / `HTTPS_PROXY` support (`CONNECT` tunneling).
- Optional post-quantum TLS provider feature flag (`aws-lc-rs`) for users who prefer ML-KEM hybrid key exchange over minimum binary size.
- Prebuilt multi-arch Linux `.deb` and `.rpm` release artifacts.

## Intentionally Out of Scope

- Non-HTTP protocols (FTP, SFTP, SCP, SMTP, IMAP, LDAP, RTMP, Gopher).
- HTTP/3 (QUIC) until a lean synchronous option makes sense without pulling an async runtime.
- Complex legacy auth schemes (NTLM, Negotiate/Kerberos, Digest) and curl `.curlrc` / `-K` config scripting.
- Parallel transfer orchestration (`-Z`) and URL glob expansion.

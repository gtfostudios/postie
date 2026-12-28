# Security

## Safety Posture

- **Zero `unsafe` code:** Both `src/lib.rs` and `src/main.rs` enforce `#![forbid(unsafe_code)]`. All parsing (URLs, HTTP/1.x headers, chunked bodies, Base64, Netscape cookies, HPACK integers/Huffman, and HTTP/2 frames) is pure safe Rust with bounds checks and overflow checks.
- **TLS implementation:** Uses `rustls 0.23` with the `ring` crypto backend and `webpki-roots` (Mozilla CA roots). TLS 1.2 and 1.3 are enabled via `with_safe_default_protocol_versions()`. Certificate validation failures return exit code `60`.
- **Certificate strictness:** `rustls-webpki` rejects CA-flagged leaf certificates (`CaUsedAsEndEntity`), mismatched hostnames, and expired chains. `-k` / `--insecure` explicitly opts into a bypass verifier and should only be used against local test targets.
- **Credential and cookie scoping:** `Authorization` and `Cookie` headers are stripped automatically on cross-origin redirects (scheme, host, or port mismatch). HTTP/2 marks `authorization` and `cookie` as HPACK never-indexed (`0x10`) literals to prevent compression-table leakage across intermediaries.
- **Cookie jar handling:** `Set-Cookie` rejects unmatched `Domain` attributes, single-label TLDs, IP-literal subdomain matching, and control characters (`\r`, `\n`, `\0`, `\t`), gives `Max-Age` precedence over `Expires`, and writes cookie jars with mode `0600` on Unix.
- **Bounded memory:** Response headers cap at 64 KiB (`MAX_HEADER_BYTES`), HTTP/2 frame payloads cap at the advertised 16 KiB `SETTINGS_MAX_FRAME_SIZE`, accumulated `HEADERS`/`CONTINUATION` and decoded HPACK header lists cap at 64 KiB, and response bodies stream directly to stdout, file, or decompression sinks without buffering whole responses in memory.
- **Lazy output creation:** `-o <file>` opens the destination file only after headers pass `-f` checks, avoiding accidental truncation on HTTP errors.
- **Minimal attack surface:** Only 4 runtime dynamic libraries (`libc`, `libgcc_s`, `ld-linux`, `linux-vdso`) and 4 direct runtime crates (`flate2`, `rustls`, `rustls-pki-types`, `webpki-roots`).

## Known Limitations

- `postie` currently uses `ring` rather than a post-quantum hybrid KEM provider (`aws-lc-rs`) to keep the stripped binary compact (1.69 MiB) and fast to cross-compile.
- Request bodies passed via `-d`, `-F`, or `-T -` are buffered in memory before sending. File uploads via `-T <path>` stream in 16 KiB chunks on HTTP/1.x only (HTTP/2 buffers the upload payload).

## Reporting Vulnerabilities

Please report security issues privately through GitHub Security Advisories at `https://github.com/gtfostudios/postie/security/advisories/new` instead of opening a public issue. Include the `postie -V` output, minimal reproduction command, and expected vs actual behavior.

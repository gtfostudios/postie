# Compatibility

`postie` follows the flag names, exit codes, and core HTTP semantics documented in the official [curl manual](https://curl.se/docs/manpage.html), plus RFC 9110, RFC 9112, RFC 9113, and RFC 7541. It is not a full replacement for every curl protocol or feature.

## Supported Flags

| Flag(s) | Status | Notes |
| :--- | :--- | :--- |
| `-s`, `--silent` | Supported | Suppresses error messages unless `-S` is also set |
| `-S`, `--show-error` | Supported | Prints error messages even with `-s` |
| `-v`, `--verbose` | Supported | Prints `*`, `>`, and `<` trace lines to stderr |
| `-i`, `--include` | Supported | Prepends response headers to output |
| `-I`, `--head` | Supported | Sends `HEAD` and outputs response headers only |
| `-L`, `--location` | Supported | Follows `301`, `302`, `303`, `307`, `308`; switches method like curl |
| `--max-redirs <n>` | Supported | Default `50` |
| `-f`, `--fail` | Supported | Exits `22` without writing headers or body on HTTP `>= 400` |
| `--fail-with-body` | Supported | Writes headers and body, then exits `22` on HTTP `>= 400` |
| `-X`, `--request <m>` | Supported | Overrides method explicitly |
| `-H`, `--header <h>` | Supported | `Name: Value` overrides, `Name:` removes default, `Name;` emits empty value |
| `-A`, `--user-agent <s>` | Supported | Overrides default `postie/0.1.0` User-Agent |
| `-e`, `--referer <url>` | Supported | Sets `Referer` header |
| `-u`, `--user <u:p>` | Supported | HTTP Basic authentication; stripped on cross-origin redirects |
| `-d`, `--data`, `--data-ascii` | Supported | Supports `@file` and `@-` (strips CR/LF on file reads), joins repeats with `&` |
| `--data-raw <data>` | Supported | Does not expand `@file` |
| `--data-binary <data>` | Supported | Preserves newlines in `@file` and `@-` |
| `--data-urlencode <data>` | Supported | Supports `val`, `name=val`, `@file`, `name@file` (encodes space as `+`, matching curl) |
| `--json <data>` | Supported | Sets `Content-Type: application/json`, `Accept: application/json`, and `POST` |
| `-G`, `--get` | Supported | Appends `-d` data onto the URL query string and uses `GET` |
| `-F`, `--form <spec>` | Supported | `name=val` and `name=@file[;type=...;filename=...]` multipart encoding |
| `-T`, `--upload-file <f>` | Supported | `PUT` streaming in 16 KiB chunks on HTTP/1.x (`-` reads stdin) |
| `-o`, `--output <file>` | Supported | Lazy open so `-f` never clobbers target; `/dev/null` (plus `NUL` / `\\.\nul` on Windows) discards without opening a file |
| `-O`, `--remote-name` | Supported | Uses URL path basename |
| `-D`, `--dump-header <f>` | Supported | Writes response headers to file or `-` (stdout) |
| `-w`, `--write-out <fmt>` | Supported | Supports `@file`, `%{stderr}`, `%{stdout}`, escapes, and core vars below |
| `-b`, `--cookie <s\|f>` | Supported | Inline `k=v; k2=v2` or Netscape cookie jar file |
| `-c`, `--cookie-jar <f>` | Supported | Writes Netscape HTTP Cookie File format |
| `-r`, `--range <bytes>` | Supported | Sends `Range: bytes=<range>` |
| `--compressed` | Supported | Sends `Accept-Encoding: gzip, deflate` and streams decode (`zlib-rs`) |
| `--resolve <h:p:addr>` | Supported | Repeatable; supports `+` prefix, `*` wildcard host, IPv6 `[::1]`, comma lists |
| `--http1.0`, `--http1.1` | Supported | Forces HTTP/1.0 or HTTP/1.1 (restricts TLS ALPN to `http/1.1`) |
| `--http2` | Supported | Offers ALPN `h2,http/1.1` on HTTPS; supports trailers (`HEADERS` after `DATA`) and 1xx skips |
| `--http2-prior-knowledge` | Supported | Speaks cleartext HTTP/2 (`h2c`) directly |
| `-k`, `--insecure` | Supported | Disables TLS certificate verification |
| `--cacert <file>` | Supported | Loads PEM CA bundle; also honors `CURL_CA_BUNDLE` and `SSL_CERT_FILE` |
| `-4`, `--ipv4`, `-6`, `--ipv6` | Supported | Filters resolved addresses by IP family |
| `--connect-timeout <s>` | Supported | Fractional seconds allowed |
| `-m`, `--max-time <s>` | Supported | Deadline covering TCP, TLS, HTTP/1.x, and HTTP/2 send/receive (OS DNS is synchronous) |
| `--retry <n>` | Supported | Retries connect/timeout/empty/recv errors and HTTP `408,429,500,502,503,504` |
| `--retry-delay <s>` | Supported | Fixed delay (defaults to exponential backoff capped at 16s) |
| `--stat` | `postie` extra | Prints `httpstat`-style timing waterfall on stderr (`NO_COLOR` respected) |
| `-V`, `--version`, `-h`, `--help` | Supported | Exits `0` without requiring a URL |

## `--write-out` Variables

Supported variables: `%{http_code}`, `%{response_code}`, `%{http_version}`, `%{scheme}`, `%{size_download}`, `%{size_header}`, `%{size_upload}`, `%{speed_download}`, `%{content_type}`, `%{url_effective}`, `%{redirect_url}`, `%{num_redirects}`, `%{remote_ip}`, `%{remote_port}`, `%{time_namelookup}`, `%{time_connect}`, `%{time_appconnect}`, `%{time_pretransfer}`, `%{time_starttransfer}`, `%{time_total}`, `%{stderr}`, `%{stdout}`, plus `%%`, `\n`, `\r`, and `\t`.

## Exit Codes

| Code | Meaning |
| ---: | :--- |
| 0 | Success |
| 1 | Unsupported protocol (only `http://` and `https://` are supported) |
| 2 | CLI usage or invalid flag error |
| 3 | Malformed URL |
| 6 | Could not resolve host |
| 7 | Failed to connect |
| 16 | HTTP/2 framing error or `GOAWAY` rejection |
| 22 | HTTP error returned with `-f` or `--fail-with-body` |
| 23 | Failed writing output body or file |
| 26 | Failed reading input file (`-d @`, `-T`, `-F @`, `-b`, `-w @`) |
| 28 | Operation timed out |
| 35 | TLS connect or handshake error |
| 47 | Too many redirects |
| 52 | Empty reply from server |
| 56 | Receive/send failure |
| 60 | TLS certificate verification failed |
| 61 | Content decompression error (`gzip`/`deflate`) |
| 92 | HTTP/2 stream error (`RST_STREAM`) |

## Intentional Deltas from curl

- **Strict X.509 end-entity validation:** `rustls-webpki` rejects bare self-signed leaf certificates generated with `basicConstraints=CA:TRUE` (such as plain `openssl req -x509` without a separate CA or `CA:FALSE`), returning exit `60` (`CaUsedAsEndEntity`). Sign local test leaves from a CA with `CA:FALSE` or pass `-k`.
- **Bundled Mozilla root store:** Uses compiled-in `webpki-roots` rather than parsing `/etc/ssl/certs` on every invocation. Pass `--cacert`, `CURL_CA_BUNDLE`, or `SSL_CERT_FILE` for private CAs.
- **No `brotli` or `zstd` HTTP decoding yet:** `--compressed` advertises `gzip, deflate` only so servers send encodings `postie` can decode cleanly.
- **Single-URL CLI:** One URL per invocation; multiple URLs on one command line exit `2`.
- **HTTP/2 server push disabled:** Sends `SETTINGS_ENABLE_PUSH = 0`.
- **Cross-origin redirect hygiene:** Strips `Authorization` and `Cookie` headers whenever scheme, host, or port changes.

## Unsupported Features

- Non-HTTP protocols (`ftp://`, `ftps://`, `sftp://`, `scp://`, `smtp://`, `ldap://`, `file://`, `rtmp://`).
- HTTP/3 (QUIC) and HTTP/2 cleartext `Upgrade: h2c` (use `--http2-prior-knowledge` for direct `h2c`).
- HTTP/HTTPS/SOCKS proxies (`-x`, `--proxy`, `HTTPS_PROXY`).
- Client TLS certificates (`--cert`, `--key`), Digest/NTLM/Negotiate auth, `.netrc`, and curl config files (`-K`).
- Resuming downloads (`-C -`), rate limiting (`--limit-rate`), URL globbing (`[1-10]`), and parallel transfers (`-Z`).

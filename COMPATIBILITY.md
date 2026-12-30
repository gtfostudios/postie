# Compatibility

`postie` follows the flag names, exit codes, and core HTTP semantics documented in the official [curl manual](https://curl.se/docs/manpage.html), plus RFC 9110, RFC 9112, RFC 9113, RFC 7541, RFC 8878, RFC 9842, RFC 8305, RFC 1928/1929, RFC 6265bis, and RFC 7616. It is not a full replacement for every curl protocol or feature.

## Supported Flags

| Flag(s) | Status | Notes |
| :--- | :--- | :--- |
| `-s`, `--silent` | Supported | Suppresses error messages unless `-S` is also set |
| `-S`, `--show-error` | Supported | Prints error messages even with `-s` |
| `-v`, `--verbose` | Supported | Prints `*`, `>`, and `<` trace lines (including trailers) to stderr |
| `-i`, `--include` | Supported | Prepends response headers and appends trailing headers if present |
| `-I`, `--head` | Supported | Sends `HEAD` and outputs response headers only |
| `-L`, `--location` | Supported | Follows `301`, `302`, `303`, `307`, `308`; reuses HTTP/1.1 & HTTP/2 connections on same-origin hops |
| `--max-redirs <n>` | Supported | Default `50` |
| `-f`, `--fail` | Supported | Exits `22` without writing headers or body on HTTP `>= 400` |
| `--fail-with-body` | Supported | Writes headers and body, then exits `22` on HTTP `>= 400` |
| `-X`, `--request <m>` | Supported | Overrides method explicitly |
| `-H`, `--header <h>` | Supported | `Name: Value` overrides, `Name:` removes default, `Name;` emits empty value |
| `-A`, `--user-agent <s>` | Supported | Overrides default `postie/0.1.0` User-Agent |
| `-e`, `--referer <url>` | Supported | Sets `Referer` header |
| `-u`, `--user <u:p>` | Supported | HTTP Basic (or Digest with `--digest`) auth; stripped on cross-origin redirects |
| `--digest` | Supported | RFC 7616 HTTP Digest auth (`SHA-256`, `SHA-256-sess`, `MD5`, `MD5-sess`, `qop=auth`) over HTTP/1.1 & HTTP/2 |
| `-n`, `--netrc` | Supported | Reads credentials from `$NETRC` or `~/.netrc` (`_netrc` on Windows) |
| `--netrc-file <f>` | Supported | Reads credentials from an explicit netrc file |
| `-d`, `--data`, `--data-ascii` | Supported | Supports `@file` and `@-` (strips CR/LF on file reads), joins repeats with `&` |
| `--data-raw <data>` | Supported | Does not expand `@file` |
| `--data-binary <data>` | Supported | Preserves newlines in `@file` and `@-` |
| `--data-urlencode <data>` | Supported | Supports `val`, `name=val`, `@file`, `name@file` (encodes space as `+`, matching curl) |
| `--json <data>` | Supported | Sets `Content-Type: application/json`, `Accept: application/json`, and `POST` |
| `-G`, `--get` | Supported | Appends `-d` data onto the URL query string and uses `GET` |
| `-F`, `--form <spec>` | Supported | `name=val` and `name=@file[;type=...;filename=...]` multipart encoding |
| `-T`, `--upload-file <f>` | Supported | `PUT` streaming in 64 KiB chunks on HTTP/1.x and streaming frames on HTTP/2 (`-` reads stdin) |
| `-o`, `--output <file>` | Supported | Lazy open so `-f` never clobbers target; rewind/truncate safe on mid-body retry; `/dev/null` (`NUL` / `\\.\nul` on Windows) discards |
| `-O`, `--remote-name` | Supported | Uses URL path basename |
| `-C`, `--continue-at <off\|->` | Supported | Auto-resume (`Range: bytes=<offset>-`, `206` append, `200` restart, `416` complete check) |
| `-D`, `--dump-header <f>` | Supported | Writes response headers and captured trailers to file or `-` (stdout) |
| `-w`, `--write-out <fmt>` | Supported | Supports `@file`, `%{stderr}`, `%{stdout}`, escapes, and core vars below |
| `-b`, `--cookie <s\|f>` | Supported | Inline `k=v; k2=v2` or Netscape cookie jar; RFC 6265bis `SameSite`, `__Host-`, `__Secure-` enforcement |
| `-c`, `--cookie-jar <f>` | Supported | Writes Netscape HTTP Cookie File format |
| `-r`, `--range <bytes>` | Supported | Sends `Range: bytes=<range>` |
| `--compressed` | Supported | Advertises & decodes `gzip, deflate, br, zstd` via `sqwsh::http` with stacked chains, raw-DEFLATE fallback, and bomb limits |
| `--dictionary <file>` | Supported | RFC 9842 shared-dictionary decoding (`dcb`, `dcz`) and `Available-Dictionary` header |
| `-x`, `--proxy <url>` | Supported | `http://`, `https://`, `socks5://`, `socks5h://` (remote DNS `ATYP=0x03`); honors `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/`NO_PROXY` |
| `--proxy-user <u:p>` | Supported | Proxy Basic, RFC 7616 `Proxy-Authenticate: Digest` (forwarding + `CONNECT`), or RFC 1929 SOCKS5 credentials |
| `--proxy-digest` | Supported | Skips proactive Basic auth to the proxy and authenticates strictly via RFC 7616 Digest on `407` |
| `--noproxy <list>` | Supported | Comma-separated `*`, host, domain suffix, `host:port`, and IPv4/IPv6 CIDR bypass list |
| `--resolve <h:p:addr>` | Supported | Repeatable; supports `+` prefix, `*` wildcard host, IPv6 `[::1]`, comma lists |
| `--http1.0`, `--http1.1` | Supported | Forces HTTP/1.0 or HTTP/1.1 (restricts TLS ALPN to `http/1.1`) |
| `--http2` | Supported | Offers ALPN `h2,http/1.1` on HTTPS; strict stream-0 checks, trailer capture & validation, connection reuse, streaming uploads |
| `--http2-prior-knowledge` | Supported | Speaks cleartext HTTP/2 (`h2c`) directly |
| `-k`, `--insecure` | Supported | Disables TLS certificate verification |
| `--cacert <file>` | Supported | Loads PEM CA bundle; also honors `POSTIE_CA_BUNDLE` and `SSL_CERT_FILE` |
| `--cert <file>` | Supported | Client TLS certificate (PEM) for mTLS; reads embedded private key if `--key` is omitted |
| `--key <file>` | Supported | Client TLS private key (PKCS#8, PKCS#1 RSA, or SEC1 EC PEM) for mTLS |
| `-4`, `--ipv4`, `-6`, `--ipv6` | Supported | Filters resolved addresses by IP family |
| `--connect-timeout <s>` | Supported | Fractional seconds allowed; honored across Happy Eyeballs v2 (RFC 8305) racing |
| `-m`, `--max-time <s>` | Supported | Deadline covering TCP racing, proxy tunnel, TLS, HTTP/1.x, HTTP/2, and retry sleep (OS DNS is synchronous) |
| `--retry <n>` | Supported | Retries transient errors (timeout, empty/recv I/O, non-refused connect, HTTP `408,429,500,502,503,504`); honors `Retry-After` (delta-seconds & HTTP-date); safe mid-body rewind/stdout guard |
| `--retry-delay <s>` | Supported | Fixed delay (overrides `Retry-After`; defaults to exponential backoff capped at 16s) |
| `--retry-connrefused` | Supported | Also retries `ECONNREFUSED` connection errors when `--retry` is set |
| `--retry-all-errors` | Supported | Retries any transfer error or HTTP `>= 400` response when `--retry` is set |
| `--stat` | `postie` extra | Prints proportional Gantt timing timeline on stderr (`NO_COLOR` respected) |
| `-V`, `--version`, `-h`, `--help` | Supported | Exits `0` without requiring a URL |

## `--write-out` Variables

Supported compatibility variables: `%{http_code}`, `%{response_code}`, `%{http_version}`, `%{scheme}`, `%{size_download}`, `%{size_header}`, `%{size_upload}`, `%{speed_download}`, `%{content_type}`, `%{url_effective}`, `%{redirect_url}`, `%{num_redirects}`, `%{remote_ip}`, `%{remote_port}`, `%{time_namelookup}`, `%{time_connect}`, `%{time_appconnect}`, `%{time_pretransfer}`, `%{time_starttransfer}`, `%{time_total}`, `%{stderr}`, `%{stdout}`, plus `%%`, `\n`, `\r`, and `\t`.

`postie`-native short aliases: `%{status}`, `%{bytes}`, `%{url}`, `%{dns_ms}`, `%{connect_ms}`, `%{tls_ms}`, `%{ttfb_ms}`, and `%{total_ms}` (milliseconds formatted to two decimal places).

## Exit Codes

| Code | Meaning |
| ---: | :--- |
| 0 | Success |
| 1 | Unsupported protocol (only `http://` and `https://` are supported; proxies support `http`, `https`, `socks5`, `socks5h`) |
| 2 | CLI usage or invalid flag error |
| 3 | Malformed URL |
| 6 | Could not resolve host |
| 7 | Failed to connect |
| 16 | HTTP/2 framing error, `PROTOCOL_ERROR`, or `GOAWAY` rejection |
| 22 | HTTP error returned with `-f` or `--fail-with-body` |
| 23 | Failed writing output body or file |
| 26 | Failed reading input file (`-d @`, `-T`, `-F @`, `-b`, `-w @`, `--dictionary`, `--netrc-file`, `--key`) |
| 28 | Operation timed out |
| 33 | HTTP range error (unexpected `Content-Range` or unsatisfiable `416` on `-C -`) |
| 35 | TLS connect or handshake error |
| 47 | Too many redirects |
| 52 | Empty reply from server |
| 56 | Receive/send failure |
| 60 | TLS certificate verification failed |
| 61 | Content decompression error (`gzip`/`deflate`/`br`/`zstd`/`dcb`/`dcz`) |
| 92 | HTTP/2 stream error (`RST_STREAM`) |

## Intentional Deltas from curl

- **Strict X.509 end-entity validation:** `rustls-webpki` rejects bare self-signed leaf certificates generated with `basicConstraints=CA:TRUE` (such as plain `openssl req -x509` without a separate CA or `CA:FALSE`), returning exit `60` (`CaUsedAsEndEntity`). Sign local test leaves from a CA with `CA:FALSE` or pass `-k`.
- **Bundled Mozilla root store:** Uses compiled-in `webpki-roots` rather than parsing `/etc/ssl/certs` on every invocation. Pass `--cacert`, `POSTIE_CA_BUNDLE`, or `SSL_CERT_FILE` for private CAs.
- **Single-URL CLI:** One URL per invocation; multiple URLs on one command line exit `2`.
- **HTTP/2 server push disabled:** Sends `SETTINGS_ENABLE_PUSH = 0`.
- **Cross-origin redirect hygiene:** Strips `Authorization` and `Cookie` headers whenever scheme, host, or port changes.
- **TLS session resumption:** Shares one `Arc<ClientConfig>` per transfer invocation across redirects and retries so TLS 1.2/1.3 session tickets resume automatically.
- **Happy Eyeballs v2:** Interleaves IPv6 before IPv4 and staggers connection attempts by 250 ms (RFC 8305).
- **Safe mid-body retries:** Rewinds/truncates seekable `-o` output files on mid-body failure, and skips mid-body retry on stdout to prevent corrupted concatenated output.

## Unsupported Features

- Non-HTTP protocols (`ftp://`, `ftps://`, `sftp://`, `scp://`, `smtp://`, `ldap://`, `file://`, `rtmp://`).
- HTTP/3 (QUIC) and HTTP/2 cleartext `Upgrade: h2c` (use `--http2-prior-knowledge` for direct `h2c`).
- NTLM and Negotiate/Kerberos auth, and curl config files (`-K`).
- Rate limiting (`--limit-rate`), URL globbing (`[1-10]`), and parallel transfers (`-Z`).

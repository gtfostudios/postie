# Install

## Build from Source

Requirements: Rust stable toolchain (`1.88+` recommended for `as_chunks`; built and verified on `rustc 1.101.0`). No system OpenSSL, libcurl, zlib, or nghttp2 development headers are required.

```bash
git clone https://github.com/gtfostudios/postie.git
cd postie
cargo build --release
sudo install -m 0755 target/release/postie /usr/local/bin/postie
```

Verify the install:

```bash
postie -V
# postie 0.1.0 (HTTP/1.1, HTTP/2, rustls/ring, zlib-rs)
```

## Cross-Compiling for ARM64 (`aarch64-unknown-linux-gnu`)

From an `x86_64` Linux machine with `gcc-aarch64-linux-gnu` installed:

```bash
rustup target add aarch64-unknown-linux-gnu
CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc \
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
  cargo build --release --target aarch64-unknown-linux-gnu
```

## Private CA Bundles

`postie` embeds Mozilla root certificates via `webpki-roots` so it starts without reading `/etc/ssl/certs`. To trust a corporate or local CA, pass `--cacert /path/to/ca.pem` or export `CURL_CA_BUNDLE` / `SSL_CERT_FILE`.

## Upgrading and Rollback

Because `postie` is a single stripped binary with no config files or background daemon, upgrading or rolling back is a single atomic `install` command:

```bash
# Keep previous copy if needed
sudo cp /usr/local/bin/postie /usr/local/bin/postie.bak
sudo install -m 0755 target/release/postie /usr/local/bin/postie

# Roll back
sudo mv /usr/local/bin/postie.bak /usr/local/bin/postie
```

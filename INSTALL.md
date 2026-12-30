# Install

## Prebuilt Packages (Linux `.deb` / `.rpm` and Windows Installer)

### Linux (`.deb` / `.rpm`)

Download the matching release package (`amd64` or `arm64`) and verify `SHA256SUMS` from GitHub Releases:

```bash
# Debian / Ubuntu
sudo dpkg -i postie_0.2.0_amd64.deb

# Fedora / RHEL / Rocky
sudo rpm -Uvh postie-0.2.0-1.x86_64.rpm
```

You can also package `.deb` and `.rpm` artifacts locally from a built binary using `nfpm` and `packaging/nfpm.yaml`.

### Windows (MSI Installer or Zero-Admin PowerShell)

Option 1 (System-wide `.msi` installer, adds `%ProgramFiles%\GTFO Studios\postie` to System `PATH`, supports silent `/qn` installs and clean Add/Remove Programs uninstall):

```powershell
msiexec /i postie-0.2.0-x86_64-windows.msi
```

Option 2 (Zero-admin user install to `%LOCALAPPDATA%\Programs\postie`, verifies SHA-256 against `SHA256SUMS`, updates User `PATH`):

```powershell
irm https://raw.githubusercontent.com/gtfostudios/postie/main/packaging/windows/install.ps1 | iex
```

To install from a local `postie.exe` or uninstall cleanly (passing `-ExecutionPolicy Bypass` on default Windows PowerShell policies):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File packaging\windows\install.ps1 -LocalBinary .\postie.exe
powershell -NoProfile -ExecutionPolicy Bypass -File packaging\windows\install.ps1 -Uninstall
```

## Build from Source (Linux)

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
# postie 0.2.0 (HTTP/1.1, HTTP/2, rustls/ring, sqwsh[gzip,deflate,br,zstd,dcb,dcz])
```

For maximum release optimization (fat LTO), use `--profile release-dist`. To build with post-quantum hybrid TLS (`X25519MLKEM768` via `aws-lc-rs`, requires a C compiler and `cmake`; adds cold-start DRBG latency and ~1.25 to 2.0 MiB binary size):

```bash
cargo build --profile release-dist --no-default-features --features aws-lc-rs
```

## Static Linux Binary (`x86_64-unknown-linux-musl`)

Produces a single 3.06 MiB executable with zero shared library dependencies, suitable for copying across different Linux distributions or older CPUs without AVX/AVX2:

```bash
sudo apt-get install -y musl-tools
rustup target add x86_64-unknown-linux-musl
CC_x86_64_unknown_linux_musl=musl-gcc \
CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc \
  cargo build --release --target x86_64-unknown-linux-musl
```

## Cross-Compiling for ARM64 (`aarch64-unknown-linux-gnu`)

From an `x86_64` Linux machine with `gcc-aarch64-linux-gnu` installed:

```bash
rustup target add aarch64-unknown-linux-gnu
CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc \
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
  cargo build --release --target aarch64-unknown-linux-gnu
```

## Windows Builds

Native builds on Windows (used by CI on `windows-latest`) keep full ASLR via MSVC:

```powershell
cargo build --release
```

When cross-compiling `x86_64-pc-windows-gnu` from Ubuntu Linux with `mingw-w64` GCC 13, Ubuntu's `x86_64-w64-mingw32-ld` emits `DYNAMIC_BASE` without valid Rust relocations, causing `0xC0000005` on Windows 11. Pass `--disable-dynamicbase` via `RUSTFLAGS` only for that cross-compile target (do not commit it into `.cargo/config.toml` so native MSVC builds keep ASLR):

```bash
rustup target add x86_64-pc-windows-gnu
RUSTFLAGS="-C link-arg=-Wl,--disable-dynamicbase" \
CC_x86_64_pc_windows_gnu=x86_64-w64-mingw32-gcc \
CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc \
  cargo build --release --target x86_64-pc-windows-gnu
```

## Private CA Bundles

`postie` embeds Mozilla root certificates via `webpki-roots` so it starts without reading `/etc/ssl/certs`. To trust a corporate or local CA, pass `--cacert /path/to/ca.pem` or export `POSTIE_CA_BUNDLE` / `SSL_CERT_FILE`.

## Upgrading and Rollback

Because `postie` is a single stripped binary with no config files or background daemon, upgrading or rolling back is a single atomic `install` command:

```bash
# Keep previous copy if needed
sudo cp /usr/local/bin/postie /usr/local/bin/postie.bak
sudo install -m 0755 target/release/postie /usr/local/bin/postie

# Roll back
sudo mv /usr/local/bin/postie.bak /usr/local/bin/postie
```

//! Clean-room, zero-copy Rust HTTP/1.1, HTTP/2, and TLS CLI modeled on curl.
#![forbid(unsafe_code)]

pub mod base64;
pub mod buf;
pub mod chunked;
pub mod cli;
pub mod client;
pub mod cookies;
pub mod error;
pub mod h2;
pub mod hpack;
pub mod http;
pub mod stat;
pub mod tls;
pub mod url;
pub mod writeout;

use std::fs::File;
use std::io::{self, BufWriter, Write};

use crate::cli::{help_text, Config, VERSION};
use crate::error::PostieError;
use crate::url::Url;
use crate::writeout::format_write_out_streams;

/// Lazily opens `-o <file>` on first write so `-f` failures never clobber target files.
enum OutputSink<W: Write> {
    Stdout(W),
    Discard,
    File {
        path: String,
        writer: Option<BufWriter<File>>,
    },
}

impl<W: Write> OutputSink<W> {
    fn ensure_file(&mut self) -> io::Result<()> {
        if let Self::File { path, writer } = self {
            if writer.is_none() {
                let file = File::create(path)?;
                *writer = Some(BufWriter::new(file));
            }
        }
        Ok(())
    }
}

impl<W: Write> Write for OutputSink<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Stdout(w) => w.write(buf),
            Self::Discard => Ok(buf.len()),
            Self::File { .. } => {
                self.ensure_file()?;
                if let Self::File {
                    writer: Some(w), ..
                } = self
                {
                    w.write(buf)
                } else {
                    Ok(0)
                }
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Stdout(w) => w.flush(),
            Self::Discard => Ok(()),
            Self::File {
                writer: Some(w), ..
            } => w.flush(),
            Self::File { writer: None, .. } => Ok(()),
        }
    }
}

/// Runs the CLI against standard process stdout and stderr.
#[must_use]
pub fn run_cli<I>(args: I) -> i32
where
    I: IntoIterator<Item = String>,
{
    let stdout = io::stdout();
    let stderr = io::stderr();
    run_with_io(args, stdout.lock(), stderr.lock())
}

/// Runs the CLI with injected output streams for testing.
pub fn run_with_io<I, W, E>(args: I, mut stdout: W, mut stderr: E) -> i32
where
    I: IntoIterator<Item = String>,
    W: Write,
    E: Write,
{
    let config = match Config::parse(args) {
        Ok(cfg) => cfg,
        Err(err) => {
            let _ = writeln!(stderr, "postie: ({}) {err}", err.exit_code());
            return err.exit_code();
        }
    };

    if config.show_version {
        let _ = writeln!(
            stdout,
            "postie {VERSION} (HTTP/1.1, HTTP/2, rustls/ring, zlib-rs)"
        );
        return 0;
    }
    if config.show_help {
        let _ = stdout.write_all(help_text().as_bytes());
        return 0;
    }

    let output_path = if let Some(p) = &config.output_file {
        Some(p.clone())
    } else if config.remote_name {
        match derive_remote_name(&config.url) {
            Ok(name) => Some(name),
            Err(err) => {
                emit_error(&config, &err, &mut stderr);
                return err.exit_code();
            }
        }
    } else {
        None
    };

    let (result, stats) = match output_path.as_deref() {
        Some(path) if is_discard_path(path) => {
            let mut sink = OutputSink::<W>::Discard;
            client::execute(&config, &mut sink, &mut stderr)
        }
        Some(path) => {
            let mut sink = OutputSink::<W>::File {
                path: path.to_string(),
                writer: None,
            };
            let res = client::execute(&config, &mut sink, &mut stderr);
            if res.0.is_ok() {
                // Create empty output file on successful 0-byte transfer, matching curl.
                if let Err(e) = sink.ensure_file().and_then(|()| sink.flush()) {
                    let err = PostieError::WriteError(e.to_string());
                    emit_error(&config, &err, &mut stderr);
                    emit_write_out(&config, &res.1, &mut stdout, &mut stderr);
                    return err.exit_code();
                }
            } else {
                let _ = sink.flush();
            }
            res
        }
        None => {
            let mut sink = OutputSink::Stdout(&mut stdout);
            let res = client::execute(&config, &mut sink, &mut stderr);
            let _ = sink.flush();
            res
        }
    };

    if config.stat_mode {
        let waterfall = stat::format_waterfall(&stats, stat::should_use_color());
        let _ = stderr.write_all(waterfall.as_bytes());
    }

    if let Err(err) = &result {
        emit_error(&config, err, &mut stderr);
    }

    emit_write_out(&config, &stats, &mut stdout, &mut stderr);
    let _ = stdout.flush();
    let _ = stderr.flush();

    match result {
        Ok(_) => 0,
        Err(err) => err.exit_code(),
    }
}

fn is_discard_path(path: &str) -> bool {
    #[cfg(windows)]
    {
        path == "/dev/null"
            || path.eq_ignore_ascii_case("nul")
            || path.eq_ignore_ascii_case("\\\\.\\nul")
    }
    #[cfg(not(windows))]
    {
        path == "/dev/null"
    }
}

fn derive_remote_name(raw_url: &str) -> Result<String, PostieError> {
    let url = Url::parse(raw_url)?;
    let path = url.path();
    let name = path.rsplit(['/', '\\']).next().unwrap_or("");
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains(':')
        || name.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return Err(PostieError::Cli(
            "Remote file name is empty or unsafe".to_string(),
        ));
    }
    Ok(name.to_string())
}

fn emit_error<E: Write>(config: &Config, err: &PostieError, stderr: &mut E) {
    if !config.silent || config.show_error {
        let _ = writeln!(stderr, "postie: ({}) {err}", err.exit_code());
    }
}

fn emit_write_out<W: Write, E: Write>(
    config: &Config,
    stats: &writeout::TransferStats,
    stdout: &mut W,
    stderr: &mut E,
) {
    if let Some(fmt) = &config.write_out {
        let mut warn: Option<&mut dyn Write> = if !config.silent || config.show_error {
            Some(stderr)
        } else {
            None
        };
        let res = format_write_out_streams(fmt, stats, &mut warn);
        if !res.stdout.is_empty() {
            let _ = stdout.write_all(res.stdout.as_bytes());
        }
        if !res.stderr.is_empty() {
            let _ = stderr.write_all(res.stderr.as_bytes());
        }
    }
}

//! Clean-room, zero-copy Rust HTTP/1.1, HTTP/2, and TLS CLI with built-in transfer timing.
#![forbid(unsafe_code)]

pub mod ai;
pub mod base64;
pub mod buf;
pub mod chunked;
pub mod cli;
pub mod client;
pub mod cookies;
pub mod digest;
pub mod encoding;
pub mod error;
pub mod eyeballs;
pub mod h2;
pub mod hpack;
pub mod http;
pub mod netrc;
pub mod proxy;
pub mod stat;
pub mod tls;
pub mod url;
pub mod writeout;

use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, IsTerminal, Seek, SeekFrom, Write};

use crate::cli::{help_text, Config, ContinueAt, VERSION};
use crate::error::PostieError;
use crate::url::Url;
use crate::writeout::format_write_out_streams;

/// Output sink supporting lazy open (`-f` safety), `-C -` resume/truncate, and mid-body rewind.
enum OutputSink<W: Write> {
    Stdout {
        writer: W,
        bytes_written: u64,
    },
    Discard,
    File {
        path: String,
        writer: Option<BufWriter<File>>,
        initial_offset: u64,
        append_mode: bool,
        bytes_written: u64,
    },
}

impl<W: Write> OutputSink<W> {
    fn ensure_file(&mut self) -> io::Result<()> {
        if let Self::File {
            path,
            writer,
            initial_offset,
            append_mode,
            ..
        } = self
        {
            if writer.is_none() {
                let mut file = if *append_mode {
                    let f = OpenOptions::new()
                        .create(true)
                        .write(true)
                        .truncate(false)
                        .open(path)?;
                    let mut f = f;
                    f.set_len(*initial_offset)?;
                    f.seek(SeekFrom::Start(*initial_offset))?;
                    f
                } else {
                    File::create(path)?
                };
                if !*append_mode {
                    let _ = file.seek(SeekFrom::Start(0));
                }
                *writer = Some(BufWriter::with_capacity(64 * 1024, file));
            }
        }
        Ok(())
    }
}

impl<W: Write> client::TransferSink for OutputSink<W> {
    fn bytes_written(&self) -> u64 {
        match self {
            Self::Stdout { bytes_written, .. } => *bytes_written,
            Self::Discard => 0,
            Self::File { bytes_written, .. } => *bytes_written,
        }
    }

    fn can_reset(&self) -> bool {
        !matches!(self, Self::Stdout { .. })
    }

    fn reset_for_retry(&mut self) -> io::Result<()> {
        match self {
            Self::Stdout { .. } => Ok(()),
            Self::Discard => Ok(()),
            Self::File {
                writer,
                initial_offset,
                bytes_written,
                ..
            } => {
                if let Some(w) = writer.as_mut() {
                    w.flush()?;
                    let file = w.get_mut();
                    file.set_len(*initial_offset)?;
                    file.seek(SeekFrom::Start(*initial_offset))?;
                }
                *bytes_written = 0;
                Ok(())
            }
        }
    }

    fn prepare_resume_append(&mut self, offset: u64) -> io::Result<()> {
        if let Self::File {
            initial_offset,
            append_mode,
            writer,
            bytes_written,
            ..
        } = self
        {
            *initial_offset = offset;
            *append_mode = true;
            *bytes_written = 0;
            *writer = None;
        }
        Ok(())
    }

    fn prepare_truncate_restart(&mut self) -> io::Result<()> {
        if let Self::File {
            initial_offset,
            append_mode,
            writer,
            bytes_written,
            ..
        } = self
        {
            *initial_offset = 0;
            *append_mode = false;
            *bytes_written = 0;
            if let Some(w) = writer.as_mut() {
                w.flush()?;
                let file = w.get_mut();
                file.set_len(0)?;
                file.seek(SeekFrom::Start(0))?;
            }
        }
        Ok(())
    }
}

impl<W: Write> Write for OutputSink<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Stdout {
                writer,
                bytes_written,
            } => {
                let n = writer.write(buf)?;
                *bytes_written += n as u64;
                Ok(n)
            }
            Self::Discard => Ok(buf.len()),
            Self::File { .. } => {
                self.ensure_file()?;
                if let Self::File {
                    writer: Some(w),
                    bytes_written,
                    ..
                } = self
                {
                    let n = w.write(buf)?;
                    *bytes_written += n as u64;
                    Ok(n)
                } else {
                    Ok(0)
                }
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Stdout { writer, .. } => writer.flush(),
            Self::Discard => Ok(()),
            Self::File {
                writer: Some(w), ..
            } => w.flush(),
            Self::File { writer: None, .. } => Ok(()),
        }
    }
}

/// Wraps a sink in `--ai` mode so body bytes are bounded-captured for `#body` previews
/// while still honoring `-o <file>` / `-O` persistence when requested.
struct AiCaptureSink<S> {
    inner: Option<S>,
    capture: ai::AiBodyCapture,
}

impl<S: client::TransferSink> client::TransferSink for AiCaptureSink<S> {
    fn bytes_written(&self) -> u64 {
        self.inner.as_ref().map_or_else(
            || self.capture.total_bytes(),
            client::TransferSink::bytes_written,
        )
    }

    fn can_reset(&self) -> bool {
        self.inner
            .as_ref()
            .is_none_or(client::TransferSink::can_reset)
    }

    fn reset_for_retry(&mut self) -> io::Result<()> {
        self.capture.reset();
        if let Some(inner) = self.inner.as_mut() {
            inner.reset_for_retry()?;
        }
        Ok(())
    }

    fn prepare_resume_append(&mut self, offset: u64) -> io::Result<()> {
        if let Some(inner) = self.inner.as_mut() {
            inner.prepare_resume_append(offset)?;
        }
        Ok(())
    }

    fn prepare_truncate_restart(&mut self) -> io::Result<()> {
        self.capture.reset();
        if let Some(inner) = self.inner.as_mut() {
            inner.prepare_truncate_restart()?;
        }
        Ok(())
    }
}

impl<S: Write> Write for AiCaptureSink<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let written = if let Some(inner) = self.inner.as_mut() {
            inner.write(buf)?
        } else {
            buf.len()
        };
        self.capture.push(&buf[..written]);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Some(inner) = self.inner.as_mut() {
            inner.flush()?;
        }
        Ok(())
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
    if stdout.is_terminal() {
        run_with_io(args, stdout.lock(), stderr.lock())
    } else {
        let mut buffered = BufWriter::with_capacity(64 * 1024, stdout.lock());
        let code = run_with_io(args, &mut buffered, stderr.lock());
        let _ = buffered.flush();
        code
    }
}

/// Runs the CLI with injected output streams for testing.
pub fn run_with_io<I, W, E>(args: I, mut stdout: W, mut stderr: E) -> i32
where
    I: IntoIterator<Item = String>,
    W: Write,
    E: Write,
{
    let raw_args: Vec<String> = args.into_iter().collect();
    let want_ai = raw_args.iter().any(|a| a == "--ai");
    let config = match Config::parse(raw_args) {
        Ok(cfg) => cfg,
        Err(err) => {
            if want_ai {
                let _ = writeln!(stderr, "{}", ai::format_ai_error(&err.to_string()));
            } else {
                let _ = writeln!(stderr, "postie: ({}) {err}", err.exit_code());
            }
            return err.exit_code();
        }
    };

    if config.show_version {
        let _ = writeln!(
            stdout,
            "postie {VERSION} (HTTP/1.1, HTTP/2, {}, sqwsh[gzip,deflate,br,zstd,dcb,dcz])",
            tls::CRYPTO_PROVIDER_NAME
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

    let resume_offset = match (config.continue_at, output_path.as_deref()) {
        (Some(ContinueAt::Offset(n)), _) => Some(n),
        (Some(ContinueAt::Auto), Some(path)) if !is_discard_path(path) => std::fs::metadata(path)
            .ok()
            .map(|m| m.len())
            .filter(|&l| l > 0),
        _ => None,
    };

    let mut ai_capture: Option<ai::AiBodyCapture> = None;

    let (result, stats) = if config.ai_mode {
        match output_path.as_deref() {
            Some(path) if is_discard_path(path) => {
                let mut sink = AiCaptureSink::<OutputSink<W>> {
                    inner: Some(OutputSink::Discard),
                    capture: ai::AiBodyCapture::new(config.ai_max_body),
                };
                let res = client::execute_with_sink(&config, &mut sink, &mut stderr, resume_offset);
                ai_capture = Some(sink.capture);
                res
            }
            Some(path) => {
                let mut sink = AiCaptureSink::<OutputSink<W>> {
                    inner: Some(OutputSink::File {
                        path: path.to_string(),
                        writer: None,
                        initial_offset: 0,
                        append_mode: false,
                        bytes_written: 0,
                    }),
                    capture: ai::AiBodyCapture::new(config.ai_max_body),
                };
                let res = client::execute_with_sink(&config, &mut sink, &mut stderr, resume_offset);
                if res.0.is_ok() {
                    let already_done = res.1.status_code == 416;
                    if !already_done {
                        if let Some(inner) = sink.inner.as_mut() {
                            if let Err(e) = inner.ensure_file().and_then(|()| inner.flush()) {
                                let err = PostieError::OutputWrite(e.to_string());
                                emit_error(&config, &err, &mut stderr);
                                emit_write_out(&config, &res.1, &mut stdout, &mut stderr);
                                return err.exit_code();
                            }
                        }
                    }
                } else {
                    let _ = sink.flush();
                }
                ai_capture = Some(sink.capture);
                res
            }
            None => {
                let mut sink = AiCaptureSink::<OutputSink<W>> {
                    inner: None,
                    capture: ai::AiBodyCapture::new(config.ai_max_body),
                };
                let res = client::execute_with_sink(&config, &mut sink, &mut stderr, resume_offset);
                ai_capture = Some(sink.capture);
                res
            }
        }
    } else {
        match output_path.as_deref() {
            Some(path) if is_discard_path(path) => {
                let mut sink = OutputSink::<W>::Discard;
                client::execute_with_sink(&config, &mut sink, &mut stderr, resume_offset)
            }
            Some(path) => {
                let mut sink = OutputSink::<W>::File {
                    path: path.to_string(),
                    writer: None,
                    initial_offset: 0,
                    append_mode: false,
                    bytes_written: 0,
                };
                let res = client::execute_with_sink(&config, &mut sink, &mut stderr, resume_offset);
                if res.0.is_ok() {
                    // Only create an empty file when we weren't already complete via 416 resume.
                    let already_done = res.1.status_code == 416;
                    if !already_done {
                        if let Err(e) = sink.ensure_file().and_then(|()| sink.flush()) {
                            let err = PostieError::OutputWrite(e.to_string());
                            emit_error(&config, &err, &mut stderr);
                            emit_write_out(&config, &res.1, &mut stdout, &mut stderr);
                            return err.exit_code();
                        }
                    }
                } else {
                    let _ = sink.flush();
                }
                res
            }
            None => {
                let mut sink = OutputSink::Stdout {
                    writer: &mut stdout,
                    bytes_written: 0,
                };
                let res = client::execute_with_sink(&config, &mut sink, &mut stderr, resume_offset);
                let _ = sink.flush();
                res
            }
        }
    };

    if config.stat_mode {
        let waterfall = stat::format_waterfall(&stats, stat::should_use_color());
        let _ = stderr.write_all(waterfall.as_bytes());
    }

    if config.ai_mode && (result.is_ok() || (config.fail_with_body && stats.status_code > 0)) {
        if let Some(cap) = ai_capture.as_ref() {
            let summary = ai::format_ai_response(&stats, cap, &config);
            let _ = stdout.write_all(summary.as_bytes());
        }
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
    if config.ai_mode {
        let _ = writeln!(stderr, "{}", ai::format_ai_error(&err.to_string()));
    } else if !config.silent || config.show_error {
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

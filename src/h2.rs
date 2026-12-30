//! Synchronous zero-copy RFC 9113 HTTP/2 client (works over TLS ALPN `h2` and plain `h2c`).

use std::io::{self, Read, Write};
use std::time::{Duration, Instant};

use crate::buf::IoBuf;
use crate::error::PostieError;
use crate::hpack;

pub const CLIENT_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

const FRAME_DATA: u8 = 0x0;
const FRAME_HEADERS: u8 = 0x1;
const FRAME_RST_STREAM: u8 = 0x3;
const FRAME_SETTINGS: u8 = 0x4;
const FRAME_PING: u8 = 0x6;
const FRAME_GOAWAY: u8 = 0x7;
const FRAME_WINDOW_UPDATE: u8 = 0x8;
const FRAME_CONTINUATION: u8 = 0x9;

const FLAG_END_STREAM: u8 = 0x1;
const FLAG_ACK: u8 = 0x1;
const FLAG_END_HEADERS: u8 = 0x4;
const FLAG_PADDED: u8 = 0x8;
const FLAG_PRIORITY: u8 = 0x20;

const SETTINGS_ENABLE_PUSH: u16 = 0x2;
const SETTINGS_INITIAL_WINDOW_SIZE: u16 = 0x4;
const SETTINGS_MAX_FRAME_SIZE: u16 = 0x5;
const SETTINGS_MAX_HEADER_LIST_SIZE: u16 = 0x6;

const DEFAULT_MAX_FRAME_SIZE: usize = 16_384;
/// Advertised local `SETTINGS_MAX_FRAME_SIZE` (64 KiB) to cut framing overhead 4x on bulk streams.
const LOCAL_MAX_FRAME_SIZE: usize = 64 * 1024;
/// Reusable buffered read capacity per HTTP/2 connection (holds two full 64 KiB frames + headers).
const H2_READ_BUF_CAPACITY: usize = 128 * 1024 + 9;
const MAX_HEADER_BLOCK_BYTES: usize = 64 * 1024;
const MAX_DRAIN_BYTES: u64 = 64 * 1024;
const MAX_FLOW_WINDOW: i64 = 0x7fff_ffff;
const DEFAULT_FLOW_WINDOW: i64 = 65_535;
/// Local HTTP/2 receive windows (2 MiB stream / 4 MiB connection) to saturate high-BDP WAN links.
const LOCAL_STREAM_WINDOW: u32 = 2 * 1024 * 1024;
const LOCAL_CONN_WINDOW: u32 = 4 * 1024 * 1024;
const STREAM_WINDOW_UPDATE_THRESHOLD: u32 = LOCAL_STREAM_WINDOW / 2;
const CONN_WINDOW_UPDATE_THRESHOLD: u32 = LOCAL_CONN_WINDOW / 2;

/// Decoded HTTP/2 response metadata captured across HEADERS and optional trailing HEADERS.
#[derive(Debug, Clone)]
pub struct H2ResponseHead {
    pub status_code: u16,
    pub headers: Vec<(String, String)>,
    pub trailers: Vec<(String, String)>,
    pub raw_header_bytes: u64,
}

impl H2ResponseHead {
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn headers_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.headers
            .iter()
            .filter(move |(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Persistent connection-level HTTP/2 state allowing stream reuse across same-origin redirects
/// and authentication challenges.
pub struct H2ConnState {
    next_stream_id: u32,
    preface_sent: bool,
    peer_max_frame_size: usize,
    peer_initial_window_size: i64,
    conn_send_window: i64,
    hpack_dec: hpack::Decoder,
    unacked_conn_recv: u32,
    goaway_received: bool,
    last_stream_clean: bool,
    /// Persistent buffered reader preserving leftover wire bytes across reused H2 streams.
    read_buf: IoBuf,
}

impl Default for H2ConnState {
    fn default() -> Self {
        Self::new()
    }
}

impl H2ConnState {
    #[must_use]
    pub fn new() -> Self {
        Self {
            next_stream_id: 1,
            preface_sent: false,
            peer_max_frame_size: DEFAULT_MAX_FRAME_SIZE,
            peer_initial_window_size: DEFAULT_FLOW_WINDOW,
            conn_send_window: DEFAULT_FLOW_WINDOW,
            hpack_dec: hpack::Decoder::default(),
            unacked_conn_recv: 0,
            goaway_received: false,
            last_stream_clean: true,
            read_buf: IoBuf::with_capacity(0),
        }
    }

    /// Returns `true` when another request stream can safely be opened on this connection.
    #[must_use]
    pub const fn can_reuse(&self) -> bool {
        !self.goaway_received && self.last_stream_clean && self.next_stream_id < 0x7fff_fff0
    }
}

/// Request body source for HTTP/2 exchanges (in-memory slice or streaming `Read`).
pub enum H2Body<'a> {
    Empty,
    Bytes(&'a [u8]),
    Reader {
        reader: &'a mut dyn Read,
        len: Option<u64>,
    },
}

struct BodyPump<'a> {
    source: H2Body<'a>,
    slice_offset: usize,
    buf: [u8; DEFAULT_MAX_FRAME_SIZE],
    buf_pos: usize,
    buf_end: usize,
    reader_eof: bool,
    sent_bytes: u64,
    total_len: Option<u64>,
    done: bool,
}

impl<'a> BodyPump<'a> {
    fn new(source: H2Body<'a>) -> Self {
        let (done, total_len) = match &source {
            H2Body::Empty => (true, Some(0)),
            H2Body::Bytes(b) => (b.is_empty(), Some(b.len() as u64)),
            H2Body::Reader { len, .. } => (*len == Some(0), *len),
        };
        Self {
            source,
            slice_offset: 0,
            buf: [0u8; DEFAULT_MAX_FRAME_SIZE],
            buf_pos: 0,
            buf_end: 0,
            reader_eof: false,
            sent_bytes: 0,
            total_len,
            done,
        }
    }

    const fn is_empty(&self) -> bool {
        self.done
    }

    fn append_available(
        &mut self,
        out_buf: &mut Vec<u8>,
        stream_id: u32,
        max_frame_size: usize,
        conn_window: &mut i64,
        stream_window: &mut i64,
    ) -> Result<(), PostieError> {
        while !self.done {
            let avail_win = (*conn_window).min(*stream_window);
            if avail_win <= 0 {
                break;
            }
            let max_send = max_frame_size.min(avail_win as usize);

            match &mut self.source {
                H2Body::Empty => {
                    self.done = true;
                }
                H2Body::Bytes(bytes) => {
                    let remaining = bytes.len() - self.slice_offset;
                    if remaining == 0 {
                        self.done = true;
                        break;
                    }
                    let chunk = remaining.min(max_send);
                    let end = self.slice_offset + chunk;
                    let flags = if end == bytes.len() {
                        FLAG_END_STREAM
                    } else {
                        0
                    };
                    append_frame(
                        out_buf,
                        FRAME_DATA,
                        flags,
                        stream_id,
                        &bytes[self.slice_offset..end],
                    );
                    self.slice_offset = end;
                    self.sent_bytes += chunk as u64;
                    *conn_window -= chunk as i64;
                    *stream_window -= chunk as i64;
                    if end == bytes.len() {
                        self.done = true;
                    }
                }
                H2Body::Reader { reader, .. } => {
                    if self.buf_pos >= self.buf_end && !self.reader_eof {
                        self.buf_pos = 0;
                        self.buf_end = 0;
                        let n = reader.read(&mut self.buf).map_err(|e| {
                            PostieError::InputRead(format!("failed reading upload stream: {e}"))
                        })?;
                        if n == 0 {
                            self.reader_eof = true;
                        } else {
                            self.buf_end = n;
                        }
                    }

                    if self.buf_pos >= self.buf_end {
                        // Reader hit EOF after previous DATA frame lacked END_STREAM.
                        append_frame(out_buf, FRAME_DATA, FLAG_END_STREAM, stream_id, &[]);
                        self.done = true;
                        break;
                    }

                    let buffered = self.buf_end - self.buf_pos;
                    let chunk = buffered.min(max_send);
                    let end = self.buf_pos + chunk;
                    let next_sent = self.sent_bytes + chunk as u64;
                    let at_known_end = self.total_len.is_some_and(|total| next_sent >= total);
                    let flags = if at_known_end { FLAG_END_STREAM } else { 0 };
                    append_frame(
                        out_buf,
                        FRAME_DATA,
                        flags,
                        stream_id,
                        &self.buf[self.buf_pos..end],
                    );
                    self.buf_pos = end;
                    self.sent_bytes = next_sent;
                    *conn_window -= chunk as i64;
                    *stream_window -= chunk as i64;
                    if at_known_end {
                        self.done = true;
                    }
                }
            }
        }
        Ok(())
    }
}

/// Raw 9-byte HTTP/2 frame header.
#[derive(Debug, Clone, Copy)]
struct FrameHeader {
    length: usize,
    frame_type: u8,
    flags: u8,
    stream_id: u32,
}

#[inline]
fn parse_frame_header(hdr: &[u8]) -> FrameHeader {
    let length = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
    let frame_type = hdr[3];
    let flags = hdr[4];
    let stream_id = u32::from_be_bytes([hdr[5] & 0x7f, hdr[6], hdr[7], hdr[8]]);
    FrameHeader {
        length,
        frame_type,
        flags,
        stream_id,
    }
}

#[inline]
fn encode_frame_header(frame_type: u8, flags: u8, stream_id: u32, len: usize) -> [u8; 9] {
    let sid = stream_id & 0x7fff_ffff;
    [
        ((len >> 16) & 0xff) as u8,
        ((len >> 8) & 0xff) as u8,
        (len & 0xff) as u8,
        frame_type,
        flags,
        ((sid >> 24) & 0xff) as u8,
        ((sid >> 16) & 0xff) as u8,
        ((sid >> 8) & 0xff) as u8,
        (sid & 0xff) as u8,
    ]
}

/// Throttles `setsockopt(SO_RCVTIMEO/SO_SNDTIMEO)` updates under `-m` so bulk transfers avoid
/// thousands of redundant kernel syscalls while keeping timeout precision tight near expiry.
struct DeadlineThrottle {
    deadline: Option<Instant>,
    last_applied: Option<Instant>,
}

impl DeadlineThrottle {
    const fn new(deadline: Option<Instant>) -> Self {
        Self {
            deadline,
            last_applied: None,
        }
    }

    #[inline]
    fn refresh<T: FnMut(Option<Duration>)>(
        &mut self,
        set_timeout: &mut T,
    ) -> Result<(), PostieError> {
        let Some(dl) = self.deadline else {
            return Ok(());
        };
        let now = Instant::now();
        let rem = dl
            .checked_duration_since(now)
            .filter(|d| !d.is_zero())
            .ok_or_else(|| PostieError::Timeout("deadline exceeded".into()))?;
        let should_update = match self.last_applied {
            None => true,
            Some(prev) => {
                let interval = if rem <= Duration::from_secs(1) {
                    Duration::from_millis(50)
                } else {
                    Duration::from_millis(250)
                };
                now.saturating_duration_since(prev) >= interval
            }
        };
        if should_update {
            set_timeout(Some(rem));
            self.last_applied = Some(now);
        }
        Ok(())
    }
}

/// Ensures at least `needed` bytes are buffered in `read_buf` without allocating or zero-filling.
fn ensure_buffered<S: Read, T: FnMut(Option<Duration>)>(
    stream: &mut S,
    read_buf: &mut IoBuf,
    needed: usize,
    throttle: &mut DeadlineThrottle,
    set_timeout: &mut T,
) -> Result<(), PostieError> {
    if read_buf.filled().len() >= needed {
        return Ok(());
    }
    read_buf.ensure_contiguous_space(needed);
    while read_buf.filled().len() < needed {
        throttle.refresh(set_timeout)?;
        match read_buf.read_more(stream, false) {
            Ok(0) => return Err(PostieError::EmptyResponse),
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                return Err(PostieError::Timeout("HTTP/2 read timed out".into()));
            }
            Err(e) => return Err(PostieError::Http2Protocol(e.to_string())),
        }
    }
    Ok(())
}

fn append_frame(buf: &mut Vec<u8>, frame_type: u8, flags: u8, stream_id: u32, payload: &[u8]) {
    let hdr = encode_frame_header(frame_type, flags, stream_id, payload.len());
    buf.reserve(9 + payload.len());
    buf.extend_from_slice(&hdr);
    if !payload.is_empty() {
        buf.extend_from_slice(payload);
    }
}

fn write_control_frame<S: Write>(
    stream: &mut S,
    frame_type: u8,
    flags: u8,
    stream_id: u32,
    payload: &[u8],
) -> Result<(), PostieError> {
    debug_assert!(payload.len() <= 16);
    let mut stack = [0u8; 25];
    let hdr = encode_frame_header(frame_type, flags, stream_id, payload.len());
    stack[..9].copy_from_slice(&hdr);
    stack[9..9 + payload.len()].copy_from_slice(payload);
    write_all_mapped(stream, &stack[..9 + payload.len()])
}

fn write_all_mapped<S: Write>(stream: &mut S, mut data: &[u8]) -> Result<(), PostieError> {
    while !data.is_empty() {
        match stream.write(data) {
            Ok(0) => {
                return Err(PostieError::Http2Protocol(
                    "connection closed during write".into(),
                ))
            }
            Ok(n) => data = &data[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                return Err(PostieError::Timeout("HTTP/2 write timed out".into()));
            }
            Err(e) => return Err(PostieError::Http2Protocol(e.to_string())),
        }
    }
    Ok(())
}

/// Event emitted by [`exchange`] while decoding an HTTP/2 response.
pub enum H2Event<'a> {
    Headers(&'a H2ResponseHead),
    Body(&'a [u8]),
}

/// Executes a single HTTP/2 request on a fresh connection (stream 1).
///
/// # Errors
/// Returns [`PostieError::Http2Protocol`] (exit 16) on framing/GOAWAY errors and
/// [`PostieError::Http2Stream`] (exit 92) on `RST_STREAM`.
pub fn exchange<S, F>(
    stream: &mut S,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    is_head: bool,
    on_event: F,
) -> Result<(H2ResponseHead, u64), PostieError>
where
    S: Read + Write,
    F: FnMut(H2Event<'_>) -> Result<bool, PostieError>,
{
    exchange_with_deadline(stream, headers, body, is_head, None, |_| {}, on_event)
}

/// Executes an HTTP/2 request on a fresh connection while enforcing an optional `deadline`.
///
/// # Errors
/// Returns [`PostieError::Http2Protocol`] (exit 16), [`PostieError::Http2Stream`] (exit 92),
/// or [`PostieError::Timeout`] (exit 28).
pub fn exchange_with_deadline<S, T, F>(
    stream: &mut S,
    headers: &[(&str, &str)],
    body: Option<&[u8]>,
    is_head: bool,
    deadline: Option<Instant>,
    set_timeout: T,
    on_event: F,
) -> Result<(H2ResponseHead, u64), PostieError>
where
    S: Read + Write,
    T: FnMut(Option<Duration>),
    F: FnMut(H2Event<'_>) -> Result<bool, PostieError>,
{
    let mut state = H2ConnState::new();
    let h2_body = match body {
        Some(b) if !b.is_empty() => H2Body::Bytes(b),
        _ => H2Body::Empty,
    };
    exchange_on_conn(
        stream,
        &mut state,
        headers,
        h2_body,
        is_head,
        deadline,
        set_timeout,
        on_event,
    )
}

/// Executes an HTTP/2 request on a potentially reused [`H2ConnState`] with streaming body upload.
///
/// # Errors
/// Returns [`PostieError::Http2Protocol`] (exit 16), [`PostieError::Http2Stream`] (exit 92),
/// [`PostieError::InputRead`] (exit 26), or [`PostieError::Timeout`] (exit 28).
#[allow(clippy::too_many_arguments)]
pub fn exchange_on_conn<S, T, F>(
    stream: &mut S,
    conn: &mut H2ConnState,
    headers: &[(&str, &str)],
    body: H2Body<'_>,
    is_head: bool,
    deadline: Option<Instant>,
    mut set_timeout: T,
    mut on_event: F,
) -> Result<(H2ResponseHead, u64), PostieError>
where
    S: Read + Write,
    T: FnMut(Option<Duration>),
    F: FnMut(H2Event<'_>) -> Result<bool, PostieError>,
{
    let stream_id = conn.next_stream_id;
    conn.next_stream_id = conn.next_stream_id.saturating_add(2);
    conn.last_stream_clean = false;

    let mut stream_send_window = conn.peer_initial_window_size;
    let mut unacked_stream_recv = 0u32;
    let mut pump = BodyPump::new(body);
    let has_body = !pump.is_empty();

    // 1. Coalesce preface + initial SETTINGS + connection WINDOW_UPDATE (first request only) + HEADERS (+ initial DATA).
    let mut out_buf = Vec::with_capacity(512);
    if !conn.preface_sent {
        out_buf.extend_from_slice(CLIENT_PREFACE);
        let mut settings_payload = [0u8; 24];
        settings_payload[0..2].copy_from_slice(&SETTINGS_ENABLE_PUSH.to_be_bytes());
        settings_payload[2..6].copy_from_slice(&0u32.to_be_bytes());
        settings_payload[6..8].copy_from_slice(&SETTINGS_INITIAL_WINDOW_SIZE.to_be_bytes());
        settings_payload[8..12].copy_from_slice(&LOCAL_STREAM_WINDOW.to_be_bytes());
        settings_payload[12..14].copy_from_slice(&SETTINGS_MAX_FRAME_SIZE.to_be_bytes());
        settings_payload[14..18].copy_from_slice(&(LOCAL_MAX_FRAME_SIZE as u32).to_be_bytes());
        settings_payload[18..20].copy_from_slice(&SETTINGS_MAX_HEADER_LIST_SIZE.to_be_bytes());
        settings_payload[20..24].copy_from_slice(&(MAX_HEADER_BLOCK_BYTES as u32).to_be_bytes());
        append_frame(&mut out_buf, FRAME_SETTINGS, 0, 0, &settings_payload);
        // Raise connection-level receive window from 64 KiB to 4 MiB in the same flight (0 extra RTT).
        let conn_inc = LOCAL_CONN_WINDOW - (DEFAULT_FLOW_WINDOW as u32);
        append_frame(
            &mut out_buf,
            FRAME_WINDOW_UPDATE,
            0,
            0,
            &conn_inc.to_be_bytes(),
        );
        conn.preface_sent = true;
    }

    // 2. Encode request HEADERS (+ CONTINUATION if exceeding peer max frame size).
    let mut hpack_buf = Vec::with_capacity(256);
    hpack::encode_request_headers(&mut hpack_buf, headers);
    let first_chunk = hpack_buf.len().min(conn.peer_max_frame_size);
    let mut hdr_flags = if !has_body { FLAG_END_STREAM } else { 0 };
    if first_chunk == hpack_buf.len() {
        hdr_flags |= FLAG_END_HEADERS;
    }
    append_frame(
        &mut out_buf,
        FRAME_HEADERS,
        hdr_flags,
        stream_id,
        &hpack_buf[..first_chunk],
    );
    let mut h_off = first_chunk;
    while h_off < hpack_buf.len() {
        let end = (h_off + conn.peer_max_frame_size).min(hpack_buf.len());
        let cont_flags = if end == hpack_buf.len() {
            FLAG_END_HEADERS
        } else {
            0
        };
        append_frame(
            &mut out_buf,
            FRAME_CONTINUATION,
            cont_flags,
            stream_id,
            &hpack_buf[h_off..end],
        );
        h_off = end;
    }

    // 3. Append initial request DATA frames fitting in flow-control windows.
    if has_body {
        pump.append_available(
            &mut out_buf,
            stream_id,
            conn.peer_max_frame_size,
            &mut conn.conn_send_window,
            &mut stream_send_window,
        )?;
    }

    let mut throttle = DeadlineThrottle::new(deadline);
    throttle.refresh(&mut set_timeout)?;
    write_all_mapped(stream, &out_buf)?;
    let _ = stream.flush();

    // Lazily size the persistent H2 read buffer once per connection so plain HTTP/1.1 pays 0 bytes.
    conn.read_buf.ensure_capacity(H2_READ_BUF_CAPACITY);
    let mut header_block = Vec::new();
    let mut awaiting_continuation = false;
    let mut header_end_stream = false;
    let mut final_head: Option<H2ResponseHead> = None;
    let mut write_body = false;
    let mut draining_skip = false;
    let mut drained_bytes = 0u64;
    let mut body_bytes = 0u64;
    let mut stream_ended = false;

    // 4. Receive frames from buffered zero-copy `conn.read_buf` until active stream ends cleanly.
    loop {
        ensure_buffered(
            stream,
            &mut conn.read_buf,
            9,
            &mut throttle,
            &mut set_timeout,
        )?;
        let fh = parse_frame_header(&conn.read_buf.filled()[..9]);
        // Enforce advertised SETTINGS_MAX_FRAME_SIZE per RFC 9113 §4.2.
        if fh.length > LOCAL_MAX_FRAME_SIZE {
            return Err(PostieError::Http2Protocol(
                "frame payload exceeds advertised SETTINGS_MAX_FRAME_SIZE".into(),
            ));
        }
        let frame_total = 9 + fh.length;
        ensure_buffered(
            stream,
            &mut conn.read_buf,
            frame_total,
            &mut throttle,
            &mut set_timeout,
        )?;
        let payload_buf = &conn.read_buf.filled()[9..frame_total];

        if awaiting_continuation
            && !(fh.frame_type == FRAME_CONTINUATION && fh.stream_id == stream_id)
        {
            conn.read_buf.consume(frame_total);
            return Err(PostieError::Http2Protocol(
                "expected CONTINUATION frame on active stream".into(),
            ));
        }

        match fh.frame_type {
            FRAME_SETTINGS => {
                if fh.stream_id != 0 {
                    conn.read_buf.consume(frame_total);
                    return Err(PostieError::Http2Protocol(
                        "SETTINGS on non-zero stream".into(),
                    ));
                }
                if fh.flags & FLAG_ACK != 0 {
                    if fh.length != 0 {
                        conn.read_buf.consume(frame_total);
                        return Err(PostieError::Http2Protocol(
                            "SETTINGS ACK with non-zero length".into(),
                        ));
                    }
                } else {
                    if fh.length % 6 != 0 {
                        conn.read_buf.consume(frame_total);
                        return Err(PostieError::Http2Protocol("invalid SETTINGS length".into()));
                    }
                    let mut window_grew = false;
                    for entry in payload_buf.as_chunks::<6>().0 {
                        let id = u16::from_be_bytes([entry[0], entry[1]]);
                        let val = u32::from_be_bytes([entry[2], entry[3], entry[4], entry[5]]);
                        match id {
                            SETTINGS_MAX_FRAME_SIZE => {
                                if !(16_384..=16_777_215).contains(&val) {
                                    conn.read_buf.consume(frame_total);
                                    return Err(PostieError::Http2Protocol(
                                        "invalid SETTINGS_MAX_FRAME_SIZE".into(),
                                    ));
                                }
                                conn.peer_max_frame_size = val as usize;
                            }
                            SETTINGS_INITIAL_WINDOW_SIZE => {
                                if val > 0x7fff_ffff {
                                    conn.read_buf.consume(frame_total);
                                    return Err(PostieError::Http2Protocol(
                                        "invalid SETTINGS_INITIAL_WINDOW_SIZE".into(),
                                    ));
                                }
                                // RFC 9113 §6.9.2: apply delta relative to previous initial window
                                let delta = i64::from(val) - conn.peer_initial_window_size;
                                conn.peer_initial_window_size = i64::from(val);
                                let next_win = stream_send_window + delta;
                                if next_win > MAX_FLOW_WINDOW {
                                    conn.read_buf.consume(frame_total);
                                    return Err(PostieError::Http2Protocol(
                                        "stream flow-control window overflow".into(),
                                    ));
                                }
                                if delta > 0 {
                                    window_grew = true;
                                }
                                stream_send_window = next_win;
                            }
                            _ => {}
                        }
                    }
                    conn.read_buf.consume(frame_total);
                    write_control_frame(stream, FRAME_SETTINGS, FLAG_ACK, 0, &[])?;
                    if window_grew && !pump.done {
                        send_pump_data(
                            stream,
                            &mut out_buf,
                            &mut pump,
                            stream_id,
                            conn.peer_max_frame_size,
                            &mut conn.conn_send_window,
                            &mut stream_send_window,
                        )?;
                    }
                    let _ = stream.flush();
                    continue;
                }
            }
            FRAME_PING => {
                if fh.stream_id != 0 || fh.length != 8 {
                    conn.read_buf.consume(frame_total);
                    return Err(PostieError::Http2Protocol("invalid PING frame".into()));
                }
                if fh.flags & FLAG_ACK == 0 {
                    let mut ping_data = [0u8; 8];
                    ping_data.copy_from_slice(payload_buf);
                    conn.read_buf.consume(frame_total);
                    write_control_frame(stream, FRAME_PING, FLAG_ACK, 0, &ping_data)?;
                    let _ = stream.flush();
                    continue;
                }
            }
            FRAME_WINDOW_UPDATE => {
                if fh.length != 4 {
                    conn.read_buf.consume(frame_total);
                    return Err(PostieError::Http2Protocol(
                        "invalid WINDOW_UPDATE length".into(),
                    ));
                }
                let inc = u32::from_be_bytes([
                    payload_buf[0] & 0x7f,
                    payload_buf[1],
                    payload_buf[2],
                    payload_buf[3],
                ]);
                conn.read_buf.consume(frame_total);
                if inc == 0 {
                    return Err(PostieError::Http2Protocol(
                        "zero WINDOW_UPDATE increment".into(),
                    ));
                }
                if fh.stream_id == 0 {
                    let next = conn.conn_send_window + i64::from(inc);
                    if next > MAX_FLOW_WINDOW {
                        return Err(PostieError::Http2Protocol(
                            "connection flow-control window overflow".into(),
                        ));
                    }
                    conn.conn_send_window = next;
                } else if fh.stream_id == stream_id {
                    let next = stream_send_window + i64::from(inc);
                    if next > MAX_FLOW_WINDOW {
                        return Err(PostieError::Http2Protocol(
                            "stream flow-control window overflow".into(),
                        ));
                    }
                    stream_send_window = next;
                }
                if !pump.done {
                    send_pump_data(
                        stream,
                        &mut out_buf,
                        &mut pump,
                        stream_id,
                        conn.peer_max_frame_size,
                        &mut conn.conn_send_window,
                        &mut stream_send_window,
                    )?;
                    let _ = stream.flush();
                }
                continue;
            }
            FRAME_GOAWAY => {
                if fh.stream_id != 0 || fh.length < 8 {
                    conn.read_buf.consume(frame_total);
                    return Err(PostieError::Http2Protocol("invalid GOAWAY frame".into()));
                }
                let last_stream = u32::from_be_bytes([
                    payload_buf[0] & 0x7f,
                    payload_buf[1],
                    payload_buf[2],
                    payload_buf[3],
                ]);
                let err_code = u32::from_be_bytes([
                    payload_buf[4],
                    payload_buf[5],
                    payload_buf[6],
                    payload_buf[7],
                ]);
                conn.read_buf.consume(frame_total);
                conn.goaway_received = true;
                if last_stream < stream_id || err_code != 0 {
                    return Err(PostieError::Http2Protocol(format!(
                        "received GOAWAY last_stream={last_stream} error={err_code}"
                    )));
                }
                continue;
            }
            FRAME_RST_STREAM => {
                // RFC 9113 §6.4: RST_STREAM on stream 0 is a connection PROTOCOL_ERROR.
                if fh.stream_id == 0 {
                    conn.read_buf.consume(frame_total);
                    return Err(PostieError::Http2Protocol(
                        "RST_STREAM on stream 0 (PROTOCOL_ERROR)".into(),
                    ));
                }
                if fh.length != 4 {
                    conn.read_buf.consume(frame_total);
                    return Err(PostieError::Http2Protocol(
                        "invalid RST_STREAM length".into(),
                    ));
                }
                if fh.stream_id == stream_id {
                    let err_code = u32::from_be_bytes([
                        payload_buf[0],
                        payload_buf[1],
                        payload_buf[2],
                        payload_buf[3],
                    ]);
                    conn.read_buf.consume(frame_total);
                    return Err(PostieError::Http2Stream(format!(
                        "stream {stream_id} reset (error code {err_code})"
                    )));
                }
            }
            FRAME_HEADERS => {
                // RFC 9113 §6.2: HEADERS on stream 0 is a connection PROTOCOL_ERROR.
                if fh.stream_id == 0 {
                    conn.read_buf.consume(frame_total);
                    return Err(PostieError::Http2Protocol(
                        "HEADERS on stream 0 (PROTOCOL_ERROR)".into(),
                    ));
                }
                if fh.stream_id == stream_id {
                    let slice = strip_padding_and_priority(payload_buf, fh.flags)?;
                    if slice.len() > MAX_HEADER_BLOCK_BYTES {
                        conn.read_buf.consume(frame_total);
                        return Err(PostieError::Http2Protocol(
                            "HEADERS block exceeds 64 KiB cap".into(),
                        ));
                    }
                    header_block.clear();
                    header_block.extend_from_slice(slice);
                    conn.read_buf.consume(frame_total);
                    header_end_stream = fh.flags & FLAG_END_STREAM != 0;
                    if fh.flags & FLAG_END_HEADERS != 0 {
                        if let Some(head) = final_head.as_mut() {
                            let trailers =
                                decode_trailer_block(&mut conn.hpack_dec, &header_block)?;
                            if !header_end_stream {
                                return Err(PostieError::Http2Protocol(
                                    "trailing HEADERS missing END_STREAM".into(),
                                ));
                            }
                            if !draining_skip {
                                for (k, v) in &trailers {
                                    head.raw_header_bytes += (k.len() + v.len() + 4) as u64;
                                }
                                head.trailers = trailers;
                            }
                            stream_ended = true;
                            break;
                        }
                        let (done, wants_body) = process_header_block(
                            &mut conn.hpack_dec,
                            &header_block,
                            header_end_stream,
                            is_head,
                            &mut on_event,
                            &mut final_head,
                        )?;
                        if done {
                            stream_ended = header_end_stream;
                            // If the caller skipped a normal/redirect/challenge body (e.g. 302/401),
                            // drain up to 64 KiB until END_STREAM to preserve connection reuse.
                            if !header_end_stream && !wants_body && !is_head {
                                draining_skip = true;
                                write_body = false;
                            } else {
                                break;
                            }
                        } else {
                            write_body = wants_body;
                        }
                    } else {
                        awaiting_continuation = true;
                    }
                    continue;
                }
            }
            FRAME_CONTINUATION => {
                // RFC 9113 §6.10: CONTINUATION on stream 0 is a connection PROTOCOL_ERROR.
                if fh.stream_id == 0 {
                    conn.read_buf.consume(frame_total);
                    return Err(PostieError::Http2Protocol(
                        "CONTINUATION on stream 0 (PROTOCOL_ERROR)".into(),
                    ));
                }
                if fh.stream_id == stream_id {
                    if !awaiting_continuation {
                        conn.read_buf.consume(frame_total);
                        return Err(PostieError::Http2Protocol(
                            "unsolicited CONTINUATION frame".into(),
                        ));
                    }
                    if header_block.len().saturating_add(payload_buf.len()) > MAX_HEADER_BLOCK_BYTES
                    {
                        conn.read_buf.consume(frame_total);
                        return Err(PostieError::Http2Protocol(
                            "CONTINUATION header block exceeds 64 KiB cap".into(),
                        ));
                    }
                    header_block.extend_from_slice(payload_buf);
                    conn.read_buf.consume(frame_total);
                    if fh.flags & FLAG_END_HEADERS != 0 {
                        awaiting_continuation = false;
                        if let Some(head) = final_head.as_mut() {
                            let trailers =
                                decode_trailer_block(&mut conn.hpack_dec, &header_block)?;
                            if !header_end_stream {
                                return Err(PostieError::Http2Protocol(
                                    "trailing HEADERS missing END_STREAM".into(),
                                ));
                            }
                            if !draining_skip {
                                for (k, v) in &trailers {
                                    head.raw_header_bytes += (k.len() + v.len() + 4) as u64;
                                }
                                head.trailers = trailers;
                            }
                            stream_ended = true;
                            break;
                        }
                        let (done, wants_body) = process_header_block(
                            &mut conn.hpack_dec,
                            &header_block,
                            header_end_stream,
                            is_head,
                            &mut on_event,
                            &mut final_head,
                        )?;
                        if done {
                            stream_ended = header_end_stream;
                            if !header_end_stream && !wants_body && !is_head {
                                draining_skip = true;
                                write_body = false;
                            } else {
                                break;
                            }
                        } else {
                            write_body = wants_body;
                        }
                    }
                    continue;
                }
            }
            FRAME_DATA => {
                // RFC 9113 §6.1: DATA on stream 0 is a connection PROTOCOL_ERROR.
                if fh.stream_id == 0 {
                    conn.read_buf.consume(frame_total);
                    return Err(PostieError::Http2Protocol(
                        "DATA on stream 0 (PROTOCOL_ERROR)".into(),
                    ));
                }
                if fh.stream_id == stream_id {
                    if final_head.is_none() {
                        conn.read_buf.consume(frame_total);
                        return Err(PostieError::Http2Protocol(
                            "DATA received before HEADERS".into(),
                        ));
                    }
                    let data_slice = strip_padding(payload_buf, fh.flags)?;
                    let mut hit_drain_cap = false;
                    if draining_skip {
                        drained_bytes += data_slice.len() as u64;
                        if drained_bytes > MAX_DRAIN_BYTES {
                            hit_drain_cap = true;
                        }
                    } else if write_body && !data_slice.is_empty() {
                        let _ = on_event(H2Event::Body(data_slice))?;
                        body_bytes += data_slice.len() as u64;
                    }
                    conn.read_buf.consume(frame_total);
                    if hit_drain_cap {
                        break;
                    }

                    // RFC 9113 §6.9: flow control counts full frame payload length including padding.
                    let flow_len = fh.length as u32;
                    conn.unacked_conn_recv = conn.unacked_conn_recv.saturating_add(flow_len);
                    unacked_stream_recv = unacked_stream_recv.saturating_add(flow_len);

                    if fh.flags & FLAG_END_STREAM != 0 {
                        stream_ended = true;
                        break;
                    }

                    if conn.unacked_conn_recv >= CONN_WINDOW_UPDATE_THRESHOLD
                        || unacked_stream_recv >= STREAM_WINDOW_UPDATE_THRESHOLD
                    {
                        let mut wu_buf = [0u8; 26];
                        let mut wu_len = 0usize;
                        if conn.unacked_conn_recv >= CONN_WINDOW_UPDATE_THRESHOLD {
                            let hdr = encode_frame_header(FRAME_WINDOW_UPDATE, 0, 0, 4);
                            wu_buf[wu_len..wu_len + 9].copy_from_slice(&hdr);
                            wu_buf[wu_len + 9..wu_len + 13]
                                .copy_from_slice(&conn.unacked_conn_recv.to_be_bytes());
                            wu_len += 13;
                            conn.unacked_conn_recv = 0;
                        }
                        if unacked_stream_recv >= STREAM_WINDOW_UPDATE_THRESHOLD {
                            let hdr = encode_frame_header(FRAME_WINDOW_UPDATE, 0, stream_id, 4);
                            wu_buf[wu_len..wu_len + 9].copy_from_slice(&hdr);
                            wu_buf[wu_len + 9..wu_len + 13]
                                .copy_from_slice(&unacked_stream_recv.to_be_bytes());
                            wu_len += 13;
                            unacked_stream_recv = 0;
                        }
                        let _ = write_all_mapped(stream, &wu_buf[..wu_len]);
                        let _ = stream.flush();
                    }
                    continue;
                }
            }
            _ => {
                // Ignore unknown frame types per RFC 9113 §4.1.
            }
        }
        conn.read_buf.consume(frame_total);
    }

    let head = final_head.ok_or(PostieError::EmptyResponse)?;
    conn.last_stream_clean = stream_ended && pump.done && !conn.goaway_received;
    Ok((head, body_bytes))
}

fn send_pump_data<S: Write>(
    stream: &mut S,
    out_buf: &mut Vec<u8>,
    pump: &mut BodyPump<'_>,
    stream_id: u32,
    max_frame_size: usize,
    conn_window: &mut i64,
    stream_window: &mut i64,
) -> Result<(), PostieError> {
    out_buf.clear();
    pump.append_available(
        out_buf,
        stream_id,
        max_frame_size,
        conn_window,
        stream_window,
    )?;
    if !out_buf.is_empty() {
        write_all_mapped(stream, out_buf)?;
    }
    Ok(())
}

fn strip_padding(payload: &[u8], flags: u8) -> Result<&[u8], PostieError> {
    if flags & FLAG_PADDED == 0 {
        return Ok(payload);
    }
    if payload.is_empty() {
        return Err(PostieError::Http2Protocol(
            "padded frame missing pad length".into(),
        ));
    }
    let pad_len = usize::from(payload[0]);
    if pad_len >= payload.len() {
        return Err(PostieError::Http2Protocol(
            "padding exceeds frame payload".into(),
        ));
    }
    Ok(&payload[1..payload.len() - pad_len])
}

fn strip_padding_and_priority(payload: &[u8], flags: u8) -> Result<&[u8], PostieError> {
    let mut slice = strip_padding(payload, flags)?;
    if flags & FLAG_PRIORITY != 0 {
        if slice.len() < 5 {
            return Err(PostieError::Http2Protocol(
                "truncated priority fields in HEADERS".into(),
            ));
        }
        slice = &slice[5..];
    }
    Ok(slice)
}

fn decode_trailer_block(
    dec: &mut hpack::Decoder,
    block: &[u8],
) -> Result<Vec<(String, String)>, PostieError> {
    let pairs = dec.decode_block(block)?;
    let mut trailers = Vec::with_capacity(pairs.len());
    for (k, v) in pairs {
        let name = String::from_utf8(k)
            .map_err(|_| PostieError::Http2Protocol("non-UTF-8 HPACK trailer name".into()))?;
        let val = String::from_utf8(v)
            .map_err(|_| PostieError::Http2Protocol("non-UTF-8 HPACK trailer value".into()))?;
        // RFC 9113 §8.1: trailing HEADERS MUST NOT include pseudo-headers.
        if name.starts_with(':') {
            return Err(PostieError::Http2Protocol(format!(
                "pseudo-header {name} forbidden in trailing HEADERS (PROTOCOL_ERROR)"
            )));
        }
        if postie_hw::has_http_invalid_bytes(name.as_bytes(), true)
            || postie_hw::has_http_invalid_bytes(val.as_bytes(), false)
        {
            return Err(PostieError::Http2Protocol(
                "invalid control char or uppercase byte in HTTP/2 trailer".into(),
            ));
        }
        trailers.push((name, val));
    }
    Ok(trailers)
}

fn process_header_block<F>(
    dec: &mut hpack::Decoder,
    block: &[u8],
    end_stream: bool,
    is_head: bool,
    on_event: &mut F,
    final_head: &mut Option<H2ResponseHead>,
) -> Result<(bool, bool), PostieError>
where
    F: FnMut(H2Event<'_>) -> Result<bool, PostieError>,
{
    let pairs = dec.decode_block(block)?;
    let mut status_code = 0u16;
    let mut headers = Vec::new();
    let mut raw_bytes = 0u64;

    for (k, v) in pairs {
        let name = String::from_utf8(k)
            .map_err(|_| PostieError::Http2Protocol("non-UTF-8 HPACK header name".into()))?;
        let val = String::from_utf8(v)
            .map_err(|_| PostieError::Http2Protocol("non-UTF-8 HPACK header value".into()))?;
        if postie_hw::has_http_invalid_bytes(name.as_bytes(), true)
            || postie_hw::has_http_invalid_bytes(val.as_bytes(), false)
        {
            return Err(PostieError::Http2Protocol(
                "invalid control char or uppercase byte in HTTP/2 header".into(),
            ));
        }
        if name == ":status" {
            if val.len() != 3 || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err(PostieError::Http2Protocol(format!("invalid :status {val}")));
            }
            status_code = val
                .parse::<u16>()
                .map_err(|_| PostieError::Http2Protocol(format!("invalid :status {val}")))?;
            if !(100..=599).contains(&status_code) {
                return Err(PostieError::Http2Protocol(format!(
                    "out-of-range :status {status_code}"
                )));
            }
        } else if !name.starts_with(':') {
            raw_bytes += (name.len() + val.len() + 4) as u64;
            headers.push((name, val));
        }
    }

    if status_code == 0 {
        return Err(PostieError::Http2Protocol(
            "missing :status pseudo-header".into(),
        ));
    }
    // Skip 1xx informational responses (e.g., 100 Continue, 103 Early Hints).
    if (100..=199).contains(&status_code) {
        return Ok((false, false));
    }

    let head = H2ResponseHead {
        status_code,
        headers,
        trailers: Vec::new(),
        raw_header_bytes: raw_bytes,
    };
    let wants_body = on_event(H2Event::Headers(&head))?;
    *final_head = Some(head);
    let done = end_stream || is_head || status_code == 204 || status_code == 304 || !wants_body;
    Ok((done, wants_body))
}

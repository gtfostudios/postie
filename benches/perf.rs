//! Zero-dependency repeatable microbenchmark & throughput harness for `postie`.
//!
//! Run with: `cargo bench --bench perf`

use std::hint::black_box;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;
use std::time::{Duration, Instant};

use flate2::write::{DeflateEncoder, GzEncoder};
use flate2::Compression;
use postie::base64;
use postie::chunked::ChunkDecoder;
use postie::encoding::{default_decode_limits, BodyDecoder};
use postie::h2::{self, H2Event};
use postie::hpack;
use postie::http::{find_header_end, parse_response_head};
use sqwsh::http::{HttpCompressionPreset, HttpEncoder, HttpEncoding};

fn median_ns(mut samples: Vec<u128>) -> f64 {
    samples.sort_unstable();
    samples[samples.len() / 2] as f64
}

fn bench_throughput(name: &str, bytes_per_iter: usize, iters: usize, mut f: impl FnMut()) {
    // Warmup
    f();
    let mut samples = Vec::with_capacity(7);
    for _ in 0..7 {
        let t0 = Instant::now();
        for _ in 0..iters {
            f();
        }
        samples.push(t0.elapsed().as_nanos());
    }
    let med_ns = median_ns(samples);
    let total_bytes = (bytes_per_iter * iters) as f64;
    let mib_s = (total_bytes / (1024.0 * 1024.0)) / (med_ns / 1e9);
    let per_iter_us = (med_ns / iters as f64) / 1e3;
    println!("{name:<42} {per_iter_us:9.2} us/op  {mib_s:9.1} MiB/s");
}

fn build_sample_http1_headers(target_bytes: usize) -> Vec<u8> {
    let mut buf = Vec::with_capacity(target_bytes + 64);
    buf.extend_from_slice(b"HTTP/1.1 200 OK\r\n");
    buf.extend_from_slice(b"Date: Tue, 29 Dec 2026 18:00:00 GMT\r\n");
    buf.extend_from_slice(b"Content-Type: application/json; charset=utf-8\r\n");
    buf.extend_from_slice(b"Content-Length: 1048576\r\n");
    buf.extend_from_slice(b"Connection: keep-alive\r\n");
    buf.extend_from_slice(b"Cache-Control: public, max-age=31536000, immutable\r\n");
    buf.extend_from_slice(b"ETag: \"a1b2c3d4e5f60718293a4b5c6d7e8f90\"\r\n");
    buf.extend_from_slice(b"Strict-Transport-Security: max-age=63072000; includeSubDomains\r\n");
    buf.extend_from_slice(b"X-Content-Type-Options: nosniff\r\n");
    buf.extend_from_slice(b"Vary: Accept-Encoding, Origin\r\n");
    let mut i = 0usize;
    while buf.len() + 64 < target_bytes {
        buf.extend_from_slice(
            format!("X-Custom-Header-{i:03}: value-payload-0123456789abcdef\r\n").as_bytes(),
        );
        i += 1;
    }
    buf.extend_from_slice(b"\r\n");
    buf
}

fn build_chunked_stream(chunk_size: usize, total_payload: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(total_payload + (total_payload / chunk_size) * 16 + 16);
    let chunk = vec![b'A'; chunk_size];
    let mut rem = total_payload;
    while rem > 0 {
        let take = rem.min(chunk_size);
        out.extend_from_slice(format!("{take:x}\r\n").as_bytes());
        out.extend_from_slice(&chunk[..take]);
        out.extend_from_slice(b"\r\n");
        rem -= take;
    }
    out.extend_from_slice(b"0\r\n\r\n");
    out
}

/// Builds an RFC 7541 Huffman-encoded HTTP/2 response header block.
fn build_hpack_huffman_block() -> Vec<u8> {
    // Mix of indexed static (:status 200), literal-indexed Huffman headers, and dynamic lookups.
    // Standard RFC 7541 Appendix C.4.1/C.4.2-style Huffman-coded strings:
    let mut block = Vec::new();
    // :status: 200 (static index 8)
    block.push(0x88);
    // Literal with incremental indexing, static name :authority (1) + Huffman "www.example.com"
    block.push(0x41);
    let huff_host: &[u8] = &[
        0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff,
    ];
    block.push(0x80 | huff_host.len() as u8);
    block.extend_from_slice(huff_host);
    // Literal without indexing, cache-control (24) + Huffman "no-cache"
    let huff_nocache: &[u8] = &[0xa8, 0xeb, 0x10, 0x64, 0x9c, 0xbf];
    for _ in 0..8 {
        block.push(0x0f);
        block.push(24 - 15);
        block.push(0x80 | huff_nocache.len() as u8);
        block.extend_from_slice(huff_nocache);
        // Literal without indexing, custom-key + custom-value (Huffman)
        let huff_k: &[u8] = &[0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xa9, 0x7d, 0x7f];
        let huff_v: &[u8] = &[0x25, 0xa8, 0x49, 0xe9, 0x5b, 0xb8, 0xe8, 0xb4, 0xbf];
        block.push(0x00);
        block.push(0x80 | huff_k.len() as u8);
        block.extend_from_slice(huff_k);
        block.push(0x80 | huff_v.len() as u8);
        block.extend_from_slice(huff_v);
    }
    block
}

fn bench_h2_loopback(total_bytes: usize, with_deadline: bool) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback H2 bench listener");
    let addr = listener.local_addr().expect("read loopback bench addr");

    // Pre-build a 16 KiB payload chunk to stream from the local mock H2 server.
    let chunk = vec![0x5Au8; 16_384];
    let server = thread::spawn(move || {
        let (mut sock, _) = listener.accept().expect("accept H2 bench client");
        let _ = sock.set_nodelay(true);
        // Read 24-byte preface
        let mut preface = [0u8; 24];
        sock.read_exact(&mut preface)
            .expect("read H2 client preface");

        // Read client SETTINGS + HEADERS
        let mut peer_stream_win: i64 = 65_535;
        let mut peer_conn_win: i64 = 65_535;
        let mut got_headers = false;
        while !got_headers {
            let mut hdr = [0u8; 9];
            sock.read_exact(&mut hdr)
                .expect("read H2 client frame header");
            let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
            let ftype = hdr[3];
            let sid = u32::from_be_bytes([hdr[5] & 0x7f, hdr[6], hdr[7], hdr[8]]);
            let mut payload = vec![0u8; len];
            if len > 0 {
                sock.read_exact(&mut payload)
                    .expect("read H2 client frame payload");
            }
            if ftype == 0x4 && hdr[4] & 0x1 == 0 {
                for entry in payload.as_chunks::<6>().0 {
                    let id = u16::from_be_bytes([entry[0], entry[1]]);
                    let val = u32::from_be_bytes([entry[2], entry[3], entry[4], entry[5]]);
                    if id == 0x4 {
                        peer_stream_win = i64::from(val);
                    }
                }
                // Send server empty SETTINGS + SETTINGS ACK
                let resp = [
                    0, 0, 0, 0x4, 0, 0, 0, 0, 0, // SETTINGS
                    0, 0, 0, 0x4, 0x1, 0, 0, 0, 0, // SETTINGS ACK
                ];
                sock.write_all(&resp).expect("write server H2 SETTINGS");
            } else if ftype == 0x8 {
                let inc =
                    u32::from_be_bytes([payload[0] & 0x7f, payload[1], payload[2], payload[3]]);
                if sid == 0 {
                    peer_conn_win += i64::from(inc);
                } else {
                    peer_stream_win += i64::from(inc);
                }
            } else if ftype == 0x1 {
                got_headers = true;
            }
        }

        // Send HEADERS (:status 200 = 0x88)
        let hdr_frame = [0, 0, 1, 0x1, 0x4, 0, 0, 0, 1, 0x88];
        sock.write_all(&hdr_frame).expect("write server H2 HEADERS");

        let mut sent = 0usize;
        let mut frame_hdr = [0u8; 9];
        while sent < total_bytes {
            while peer_conn_win <= 0 || peer_stream_win <= 0 {
                let mut h = [0u8; 9];
                sock.read_exact(&mut h)
                    .expect("read H2 WINDOW_UPDATE header");
                let len = ((h[0] as usize) << 16) | ((h[1] as usize) << 8) | (h[2] as usize);
                let ftype = h[3];
                let sid = u32::from_be_bytes([h[5] & 0x7f, h[6], h[7], h[8]]);
                let mut p = vec![0u8; len];
                if len > 0 {
                    sock.read_exact(&mut p)
                        .expect("read H2 WINDOW_UPDATE payload");
                }
                if ftype == 0x8 && len == 4 {
                    let inc = u32::from_be_bytes([p[0] & 0x7f, p[1], p[2], p[3]]);
                    if sid == 0 {
                        peer_conn_win += i64::from(inc);
                    } else {
                        peer_stream_win += i64::from(inc);
                    }
                }
            }
            let avail = peer_conn_win.min(peer_stream_win) as usize;
            let take = (total_bytes - sent).min(chunk.len()).min(avail);
            let flags = if sent + take == total_bytes { 0x1 } else { 0x0 };
            frame_hdr[0] = ((take >> 16) & 0xff) as u8;
            frame_hdr[1] = ((take >> 8) & 0xff) as u8;
            frame_hdr[2] = (take & 0xff) as u8;
            frame_hdr[3] = 0x0; // DATA
            frame_hdr[4] = flags;
            frame_hdr[5..9].copy_from_slice(&1u32.to_be_bytes());
            sock.write_all(&frame_hdr).expect("write H2 DATA header");
            sock.write_all(&chunk[..take])
                .expect("write H2 DATA payload");
            sent += take;
            peer_conn_win -= take as i64;
            peer_stream_win -= take as i64;
        }
        let _ = sock.flush();
        // Drain any trailing client WINDOW_UPDATE frames until client closes so TCP never sends RST.
        let mut drain = [0u8; 256];
        while matches!(sock.read(&mut drain), Ok(n) if n > 0) {}
    });

    let t0 = Instant::now();
    let mut client = std::net::TcpStream::connect(addr).expect("connect to H2 bench server");
    let _ = client.set_nodelay(true);
    let sock_clone = client.try_clone().expect("clone H2 bench client socket");
    let deadline = with_deadline.then(|| Instant::now() + Duration::from_secs(30));
    let req_headers = [
        (":method", "GET"),
        (":scheme", "http"),
        (":authority", "127.0.0.1"),
        (":path", "/bench"),
        ("user-agent", "postie/0.2.0"),
        ("accept", "*/*"),
    ];
    let mut sink = std::io::sink();
    let (_, received) = h2::exchange_with_deadline(
        &mut client,
        &req_headers,
        None,
        false,
        deadline,
        |t| {
            let _ = sock_clone.set_read_timeout(t);
            let _ = sock_clone.set_write_timeout(t);
        },
        |ev| {
            if let H2Event::Body(b) = ev {
                let _ = sink.write_all(b);
            }
            Ok(true)
        },
    )
    .expect("complete H2 loopback exchange");
    let elapsed = t0.elapsed();
    drop(client);
    drop(sock_clone);
    server.join().expect("join H2 bench server thread");
    assert_eq!(received as usize, total_bytes);
    let label = if with_deadline {
        "h2_loopback_16MiB (-m deadline)"
    } else {
        "h2_loopback_16MiB (no deadline)"
    };
    let mib_s = (total_bytes as f64 / (1024.0 * 1024.0)) / elapsed.as_secs_f64();
    println!(
        "{label:<42} {:9.2} ms     {mib_s:9.1} MiB/s",
        elapsed.as_secs_f64() * 1000.0
    );
}

fn main() {
    println!("=== postie hardware & throughput benchmark ===");

    // 1. HTTP/1.1 header scanning & parsing
    let hdr_2k = build_sample_http1_headers(2 * 1024);
    let hdr_16k = build_sample_http1_headers(16 * 1024);
    bench_throughput(
        "http1_find_header_end (2 KiB)",
        hdr_2k.len(),
        20_000,
        || {
            black_box(find_header_end(black_box(&hdr_2k)));
        },
    );
    bench_throughput(
        "http1_find_header_end (16 KiB)",
        hdr_16k.len(),
        5_000,
        || {
            black_box(find_header_end(black_box(&hdr_16k)));
        },
    );
    bench_throughput(
        "http1_parse_response_head (2 KiB)",
        hdr_2k.len(),
        5_000,
        || {
            black_box(parse_response_head(black_box(&hdr_2k)).expect("parse sample HTTP/1.1 head"));
        },
    );

    // 2. Chunked decoding (small chunks vs 16 KiB chunks)
    let chunked_small = build_chunked_stream(128, 128 * 1024);
    let chunked_large = build_chunked_stream(16 * 1024, 4 * 1024 * 1024);
    bench_throughput(
        "chunked_decode (128B x 128 KiB)",
        chunked_small.len(),
        200,
        || {
            let mut dec = ChunkDecoder::new();
            let mut sink = std::io::sink();
            black_box(
                dec.decode(black_box(&chunked_small), &mut sink)
                    .expect("decode small chunks"),
            );
        },
    );
    bench_throughput(
        "chunked_decode (16KiB x 4 MiB)",
        chunked_large.len(),
        40,
        || {
            let mut dec = ChunkDecoder::new();
            let mut sink = std::io::sink();
            black_box(
                dec.decode(black_box(&chunked_large), &mut sink)
                    .expect("decode large chunks"),
            );
        },
    );

    // 3. HPACK Huffman decode + request header encode
    let hpack_block = build_hpack_huffman_block();
    bench_throughput(
        "hpack_decode_huffman_block",
        hpack_block.len(),
        10_000,
        || {
            let mut dec = hpack::Decoder::default();
            black_box(
                dec.decode_block(black_box(&hpack_block))
                    .expect("decode HPACK block"),
            );
        },
    );
    let req_hdrs = [
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "api.example.com"),
        (":path", "/v2/items?limit=100&offset=0"),
        ("user-agent", "postie/0.2.0"),
        ("accept", "application/json"),
        ("accept-encoding", "gzip, deflate, br, zstd"),
        ("cache-control", "no-cache"),
        (
            "authorization",
            "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
        ),
        ("x-request-id", "0194b1e0-8a7c-7000-8000-000000000001"),
    ];
    let mut enc_out = Vec::with_capacity(512);
    bench_throughput("hpack_encode_request_headers", 256, 20_000, || {
        enc_out.clear();
        hpack::encode_request_headers(&mut enc_out, black_box(&req_hdrs));
        black_box(enc_out.len());
    });

    // 4. Base64 decode (220 KiB PEM CA bundle with newlines)
    let raw_cert = vec![0xABu8; 165 * 1024];
    let b64_plain = base64::encode(&raw_cert);
    let mut pem_b64 = Vec::with_capacity(b64_plain.len() + b64_plain.len() / 64 + 8);
    for line in b64_plain.as_bytes().chunks(64) {
        pem_b64.extend_from_slice(line);
        pem_b64.push(b'\n');
    }
    bench_throughput("base64_decode_pem (220 KiB)", pem_b64.len(), 200, || {
        black_box(base64::decode(black_box(&pem_b64)).expect("decode PEM base64"));
    });

    // 5. Compressed HTTP body decode (4 MiB realistic semi-structured JSON ~5-8:1 ratio)
    let mut json_payload = Vec::with_capacity(4 * 1024 * 1024);
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut id = 1u64;
    while json_payload.len() < 4 * 1024 * 1024 {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let h1 = state;
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let h2 = state;
        let rec = format!(
            "{{\"id\":{id},\"token\":\"{h1:016x}{h2:016x}\",\"status\":\"ok\",\"score\":{},\"tags\":[\"http2\",\"rust\",\"simd\"]}},\n",
            h1 % 10_000
        );
        json_payload.extend_from_slice(rec.as_bytes());
        id += 1;
    }
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(&json_payload)
        .expect("compress gzip bench payload");
    let gz_wire = gz.finish().expect("finish gzip bench payload");

    let mut raw_def = DeflateEncoder::new(Vec::new(), Compression::default());
    raw_def
        .write_all(&json_payload)
        .expect("compress raw deflate bench payload");
    let raw_def_wire = raw_def.finish().expect("finish raw deflate bench payload");

    let mut z_enc = HttpEncoder::new(HttpEncoding::Zstd, HttpCompressionPreset::WebDynamic)
        .expect("init zstd bench encoder");
    let mut z_wire = bytes::BytesMut::new();
    z_enc
        .push_chunk(&json_payload, &mut z_wire)
        .expect("compress zstd bench payload");
    z_enc
        .finish(&mut z_wire)
        .expect("finish zstd bench payload");

    let gz_hdr = vec!["gzip".to_string()];
    let def_hdr = vec!["deflate".to_string()];
    let zstd_hdr = vec!["zstd".to_string()];
    bench_throughput("body_decode_gzip (4 MiB)", json_payload.len(), 10, || {
        let mut sink = std::io::sink();
        let mut dec = BodyDecoder::new(&mut sink, &gz_hdr, true, None, default_decode_limits())
            .expect("init gzip body decoder");
        for ch in gz_wire.chunks(16 * 1024) {
            dec.write_bytes(ch).expect("decode gzip chunk");
        }
        dec.finish().expect("finish gzip decode");
    });
    bench_throughput(
        "body_decode_raw_deflate (4 MiB)",
        json_payload.len(),
        10,
        || {
            let mut sink = std::io::sink();
            let mut dec =
                BodyDecoder::new(&mut sink, &def_hdr, true, None, default_decode_limits())
                    .expect("init raw deflate body decoder");
            for ch in raw_def_wire.chunks(16 * 1024) {
                dec.write_bytes(ch).expect("decode raw deflate chunk");
            }
            dec.finish().expect("finish raw deflate decode");
        },
    );
    bench_throughput("body_decode_zstd (4 MiB)", json_payload.len(), 10, || {
        let mut sink = std::io::sink();
        let mut dec = BodyDecoder::new(&mut sink, &zstd_hdr, true, None, default_decode_limits())
            .expect("init zstd body decoder");
        for ch in z_wire.chunks(16 * 1024) {
            dec.write_bytes(ch).expect("decode zstd chunk");
        }
        dec.finish().expect("finish zstd decode");
    });

    // 6. HTTP/2 loopback 16 MiB transfer
    bench_h2_loopback(16 * 1024 * 1024, false);
    bench_h2_loopback(16 * 1024 * 1024, true);
}

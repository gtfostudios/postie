//! Runtime-dispatched SIMD byte scanning and ASCII case-folding kernels
//! (`AVX2`, `SSE2`, `aarch64` `NEON`, and zero-unsafe 64-bit `SWAR`).

use crate::caps::cpu_caps;

/// Scans `bytes[start..]` for the next `<` (`0x3C`) byte, returning `bytes.len()` if absent.
#[inline]
#[must_use]
pub fn scan_next_lt(bytes: &[u8], start: usize) -> usize {
    scan_byte(bytes, b'<', start)
}

/// Scans `bytes[start..]` for `needle`, returning `bytes.len()` when absent.
#[inline]
#[must_use]
pub fn scan_byte(bytes: &[u8], needle: u8, start: usize) -> usize {
    if start >= bytes.len() {
        return bytes.len();
    }
    #[cfg(target_arch = "x86_64")]
    {
        if cpu_caps().avx2 {
            // SAFETY: Cached runtime CPUID verified `avx2`; bounds checked via slice lengths.
            return unsafe { x86_impl::scan_byte_avx2(bytes, needle, start) };
        }
        // SAFETY: `sse2` is baseline on all `x86_64` targets.
        unsafe { x86_impl::scan_byte_sse2(bytes, needle, start) }
    }
    #[cfg(target_arch = "aarch64")]
    {
        let _ = cpu_caps();
        // SAFETY: `neon` is baseline on `aarch64`.
        return unsafe { arm_impl::scan_byte_neon(bytes, needle, start) };
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = cpu_caps();
        scan_byte_swar(bytes, needle, start)
    }
}

/// Scans `bytes[start..]` for the earliest occurrence of either `a` or `b`, returning `bytes.len()` if neither exists.
#[inline]
#[must_use]
pub fn scan_any2(bytes: &[u8], a: u8, b: u8, start: usize) -> usize {
    if start >= bytes.len() {
        return bytes.len();
    }
    #[cfg(target_arch = "x86_64")]
    {
        if cpu_caps().avx2 {
            // SAFETY: Cached runtime CPUID verified `avx2`.
            return unsafe { x86_impl::scan_any2_avx2(bytes, a, b, start) };
        }
        // SAFETY: `sse2` is baseline on `x86_64`.
        unsafe { x86_impl::scan_any2_sse2(bytes, a, b, start) }
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: `neon` is baseline on `aarch64`.
        return unsafe { arm_impl::scan_any2_neon(bytes, a, b, start) };
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        scan_any2_scalar(bytes, a, b, start)
    }
}

/// Portable scalar fallback for [`scan_any2`].
#[inline]
#[must_use]
pub fn scan_any2_scalar(bytes: &[u8], a: u8, b: u8, start: usize) -> usize {
    let mut i = start;
    while i < bytes.len() {
        let ch = bytes[i];
        if ch == a || ch == b {
            return i;
        }
        i += 1;
    }
    bytes.len()
}

/// Portable 64-bit SWAR single-byte scanner (`0` unsafe).
#[inline]
#[must_use]
pub fn scan_byte_swar(bytes: &[u8], needle: u8, start: usize) -> usize {
    const LO_MAGIC: u64 = 0x0101_0101_0101_0101;
    const HI_MAGIC: u64 = 0x8080_8080_8080_8080;
    let broadcast = u64::from(needle) * LO_MAGIC;

    let mut i = start;
    while i + 8 <= bytes.len() {
        let mut chunk = [0u8; 8];
        chunk.copy_from_slice(&bytes[i..i + 8]);
        let word = u64::from_le_bytes(chunk) ^ broadcast;
        let has_zero = (word.wrapping_sub(LO_MAGIC)) & (!word) & HI_MAGIC;
        if has_zero != 0 {
            return i + (has_zero.trailing_zeros() / 8) as usize;
        }
        i += 8;
    }
    while i < bytes.len() {
        if bytes[i] == needle {
            return i;
        }
        i += 1;
    }
    bytes.len()
}

/// Converts ASCII uppercase bytes (`A..=Z`) in `buf` to lowercase (`a..=z`) in-place
/// using runtime-dispatched SIMD (leaves UTF-8 multi-byte sequences completely untouched).
#[inline]
pub fn ascii_to_lowercase_in_place(buf: &mut [u8]) {
    #[cfg(target_arch = "x86_64")]
    {
        if cpu_caps().avx2 {
            // SAFETY: Cached runtime CPUID verified `avx2`.
            unsafe { x86_impl::ascii_lower_avx2(buf) };
            return;
        }
        // SAFETY: `sse2` is baseline on `x86_64`.
        unsafe { x86_impl::ascii_lower_sse2(buf) };
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: `neon` is baseline on `aarch64`.
        unsafe { arm_impl::ascii_lower_neon(buf) };
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        buf.make_ascii_lowercase();
    }
}

/// Finds the first occurrence of `needle` inside `haystack` using Mula's 2-byte
/// (first + last byte) SIMD pre-filter (`AVX2`, `SSE2`, `aarch64` `NEON`, or portable fallback).
#[inline]
#[must_use]
pub fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let nlen = needle.len();
    if nlen == 0 {
        return Some(0);
    }
    if nlen > haystack.len() {
        return None;
    }
    if nlen == 1 {
        let pos = scan_byte(haystack, needle[0], 0);
        return (pos < haystack.len()).then_some(pos);
    }
    #[cfg(target_arch = "x86_64")]
    {
        if cpu_caps().avx2 && haystack.len() >= nlen + 32 {
            // SAFETY: Cached runtime CPUID verified `avx2`; bounds checked inside.
            return unsafe { x86_impl::find_subslice_avx2(haystack, needle) };
        }
        if haystack.len() >= nlen + 16 {
            // SAFETY: `sse2` is baseline on `x86_64`; bounds checked inside.
            return unsafe { x86_impl::find_subslice_sse2(haystack, needle) };
        }
        find_subslice_scalar(haystack, needle)
    }
    #[cfg(target_arch = "aarch64")]
    {
        if haystack.len() >= nlen + 16 {
            // SAFETY: `neon` is baseline on `aarch64`; bounds checked inside.
            return unsafe { arm_impl::find_subslice_neon(haystack, needle) };
        }
        find_subslice_scalar(haystack, needle)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        find_subslice_scalar(haystack, needle)
    }
}

/// Portable scalar fallback for [`find_subslice`] using fast first-byte anchor scan.
#[inline]
#[must_use]
pub fn find_subslice_scalar(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let nlen = needle.len();
    if nlen == 0 {
        return Some(0);
    }
    if nlen > haystack.len() {
        return None;
    }
    let first = needle[0];
    let last = needle[nlen - 1];
    let max_start = haystack.len() - nlen;
    let mut i = 0usize;
    while i <= max_start {
        let pos = scan_byte_swar(&haystack[..=max_start], first, i);
        if pos > max_start {
            return None;
        }
        if haystack[pos + nlen - 1] == last && haystack[pos..pos + nlen] == *needle {
            return Some(pos);
        }
        i = pos + 1;
    }
    None
}

/// Scans `data` for the HTTP header/body boundary (`\r\n\r\n` or `\n\n`), returning
/// `(end_of_headers, start_of_body)` using runtime-dispatched SIMD [`scan_byte`].
#[inline]
#[must_use]
pub fn find_header_split(data: &[u8]) -> Option<(usize, usize)> {
    let mut i = 0usize;
    while i < data.len() {
        let nl = scan_byte(data, b'\n', i);
        if nl + 1 >= data.len() {
            return None;
        }
        if data[nl + 1] == b'\n' {
            return Some((nl, nl + 2));
        }
        if nl >= 1
            && data[nl - 1] == b'\r'
            && nl + 2 < data.len()
            && data[nl + 1] == b'\r'
            && data[nl + 2] == b'\n'
        {
            return Some((nl - 1, nl + 3));
        }
        i = nl + 1;
    }
    None
}

/// Returns `true` if `bytes` contains forbidden HTTP control bytes (`\r`, `\n`, `\0`),
/// or (when `forbid_upper` is true) any ASCII uppercase byte (`A..=Z`), in one SIMD pass.
#[inline]
#[must_use]
pub fn has_http_invalid_bytes(bytes: &[u8], forbid_upper: bool) -> bool {
    if bytes.is_empty() {
        return false;
    }
    #[cfg(target_arch = "x86_64")]
    {
        if cpu_caps().avx2 && bytes.len() >= 32 {
            // SAFETY: Cached CPUID verified `avx2`; bounds checked inside.
            return unsafe { x86_impl::has_http_invalid_avx2(bytes, forbid_upper) };
        }
        if bytes.len() >= 16 {
            // SAFETY: `sse2` is baseline on `x86_64`; bounds checked inside.
            return unsafe { x86_impl::has_http_invalid_sse2(bytes, forbid_upper) };
        }
        has_http_invalid_bytes_scalar(bytes, forbid_upper)
    }
    #[cfg(target_arch = "aarch64")]
    {
        if bytes.len() >= 16 {
            // SAFETY: `neon` is baseline on `aarch64`; bounds checked inside.
            return unsafe { arm_impl::has_http_invalid_neon(bytes, forbid_upper) };
        }
        has_http_invalid_bytes_scalar(bytes, forbid_upper)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        has_http_invalid_bytes_scalar(bytes, forbid_upper)
    }
}

/// Portable scalar fallback for [`has_http_invalid_bytes`] (`0` unsafe).
#[inline]
#[must_use]
pub fn has_http_invalid_bytes_scalar(bytes: &[u8], forbid_upper: bool) -> bool {
    if forbid_upper {
        bytes
            .iter()
            .any(|&b| matches!(b, b'\r' | b'\n' | b'\0') || b.is_ascii_uppercase())
    } else {
        bytes.iter().any(|&b| matches!(b, b'\r' | b'\n' | b'\0'))
    }
}

/// Computes a 256-bin byte histogram (`[u16; 256]`) and the exact sum of squared bin counts
/// `sum(c_i^2)` for slices up to `65,535` bytes using 4-way unrolled histograms (eliminating
/// store-to-load forwarding stalls) and SIMD merge + multiply-accumulate.
#[inline]
#[must_use]
pub fn byte_hist_4way_sum_sq(data: &[u8]) -> ([u16; 256], u32) {
    debug_assert!(data.len() <= u16::MAX as usize);
    let mut c0 = [0u16; 256];
    let mut c1 = [0u16; 256];
    let mut c2 = [0u16; 256];
    let mut c3 = [0u16; 256];

    let (chunks, rem) = data.as_chunks::<4>();
    for ch in chunks {
        c0[ch[0] as usize] += 1;
        c1[ch[1] as usize] += 1;
        c2[ch[2] as usize] += 1;
        c3[ch[3] as usize] += 1;
    }
    for &b in rem {
        c0[b as usize] += 1;
    }

    #[cfg(target_arch = "x86_64")]
    {
        if cpu_caps().avx2 {
            // SAFETY: Cached CPUID verified `avx2`; all arrays have fixed length 256.
            return unsafe { x86_impl::merge_hist_sum_sq_avx2(&c0, &c1, &c2, &c3) };
        }
        // SAFETY: `sse2` is baseline on `x86_64`.
        unsafe { x86_impl::merge_hist_sum_sq_sse2(&c0, &c1, &c2, &c3) }
    }
    #[cfg(target_arch = "aarch64")]
    {
        // SAFETY: `neon` is baseline on `aarch64`.
        return unsafe { arm_impl::merge_hist_sum_sq_neon(&c0, &c1, &c2, &c3) };
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        merge_hist_sum_sq_scalar(&c0, &c1, &c2, &c3)
    }
}

#[inline]
#[must_use]
pub fn merge_hist_sum_sq_scalar(
    c0: &[u16; 256],
    c1: &[u16; 256],
    c2: &[u16; 256],
    c3: &[u16; 256],
) -> ([u16; 256], u32) {
    let mut out = [0u16; 256];
    let mut sum_sq = 0u32;
    for i in 0..256 {
        let v = c0[i] + c1[i] + c2[i] + c3[i];
        out[i] = v;
        let vu = u32::from(v);
        sum_sq = sum_sq.wrapping_add(vu * vu);
    }
    (out, sum_sq)
}

/// Encodes `src` as uppercase hexadecimal into `dst` (`dst.len() == src.len() * 2`)
/// using runtime-dispatched `AVX2` / `SSSE3` / `NEON` nibble shuffle LUTs (zero `SIGILL`).
///
/// # Panics
/// Panics if `dst.len() != src.len() * 2`.
#[inline]
pub fn hex_encode_upper(src: &[u8], dst: &mut [u8]) {
    assert_eq!(dst.len(), src.len() * 2);
    hex_encode_dispatch(src, dst, true);
}

/// Encodes `src` as lowercase hexadecimal into `dst` (`dst.len() == src.len() * 2`)
/// using runtime-dispatched `AVX2` / `SSSE3` / `NEON` nibble shuffle LUTs (zero `SIGILL`).
///
/// # Panics
/// Panics if `dst.len() != src.len() * 2`.
#[inline]
pub fn hex_encode_lower(src: &[u8], dst: &mut [u8]) {
    assert_eq!(dst.len(), src.len() * 2);
    hex_encode_dispatch(src, dst, false);
}

#[inline]
fn hex_encode_dispatch(src: &[u8], dst: &mut [u8], upper: bool) {
    #[cfg(target_arch = "x86_64")]
    {
        let caps = cpu_caps();
        if caps.avx2 && src.len() >= 16 {
            // SAFETY: Cached CPUID verified `avx2`; `dst.len() == src.len() * 2` asserted above.
            unsafe { x86_impl::hex_encode_avx2(src, dst, upper) };
            return;
        }
        if caps.ssse3 && src.len() >= 8 {
            // SAFETY: Cached CPUID verified `ssse3`; `dst.len() == src.len() * 2` asserted above.
            unsafe { x86_impl::hex_encode_ssse3(src, dst, upper) };
            return;
        }
        hex_encode_scalar(src, dst, upper);
    }
    #[cfg(target_arch = "aarch64")]
    {
        if src.len() >= 16 {
            // SAFETY: `neon` is baseline on `aarch64`; `dst.len() == src.len() * 2` asserted above.
            unsafe { arm_impl::hex_encode_neon(src, dst, upper) };
            return;
        }
        hex_encode_scalar(src, dst, upper);
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        hex_encode_scalar(src, dst, upper);
    }
}

/// Portable scalar hex encoder (`0` unsafe).
pub fn hex_encode_scalar(src: &[u8], dst: &mut [u8], upper: bool) {
    const UPPER: &[u8; 16] = b"0123456789ABCDEF";
    const LOWER: &[u8; 16] = b"0123456789abcdef";
    let lut = if upper { UPPER } else { LOWER };
    for (i, &b) in src.iter().enumerate() {
        dst[i * 2] = lut[(b >> 4) as usize];
        dst[i * 2 + 1] = lut[(b & 0x0f) as usize];
    }
}

/// Encodes `src` as standard RFC 4648 Base64 with `=` padding into `dst`, returning bytes written.
/// Uses runtime-dispatched `AVX2` (24B->32B), `SSSE3` (12B->16B), or `NEON` (48B->64B) kernels.
///
/// # Panics
/// Panics if `dst.len() < src.len().div_ceil(3) * 4`.
#[inline]
pub fn base64_encode_bytes(src: &[u8], dst: &mut [u8]) -> usize {
    let needed = src.len().div_ceil(3) * 4;
    assert!(dst.len() >= needed);
    if src.is_empty() {
        return 0;
    }
    #[cfg(target_arch = "x86_64")]
    {
        let caps = cpu_caps();
        if caps.avx2 && src.len() >= 28 {
            // SAFETY: Cached CPUID verified `avx2`; output capacity asserted above.
            return unsafe { x86_impl::base64_encode_avx2(src, dst) };
        }
        if caps.ssse3 && src.len() >= 16 {
            // SAFETY: Cached CPUID verified `ssse3`; output capacity asserted above.
            return unsafe { x86_impl::base64_encode_ssse3(src, dst) };
        }
        base64_encode_scalar(src, dst)
    }
    #[cfg(target_arch = "aarch64")]
    {
        if src.len() >= 48 {
            // SAFETY: `neon` is baseline on `aarch64`; output capacity asserted above.
            return unsafe { arm_impl::base64_encode_neon(src, dst) };
        }
        base64_encode_scalar(src, dst)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        base64_encode_scalar(src, dst)
    }
}

/// Portable scalar RFC 4648 Base64 encoder (`0` unsafe), returning bytes written.
pub fn base64_encode_scalar(src: &[u8], dst: &mut [u8]) -> usize {
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let (chunks, rem) = src.as_chunks::<3>();
    let mut o = 0usize;
    for &[b0, b1, b2] in chunks {
        let t = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        dst[o] = B64[((t >> 18) & 0x3f) as usize];
        dst[o + 1] = B64[((t >> 12) & 0x3f) as usize];
        dst[o + 2] = B64[((t >> 6) & 0x3f) as usize];
        dst[o + 3] = B64[(t & 0x3f) as usize];
        o += 4;
    }
    if !rem.is_empty() {
        let b0 = u32::from(rem[0]);
        let b1 = if rem.len() > 1 { u32::from(rem[1]) } else { 0 };
        let t = (b0 << 16) | (b1 << 8);
        dst[o] = B64[((t >> 18) & 0x3f) as usize];
        dst[o + 1] = B64[((t >> 12) & 0x3f) as usize];
        dst[o + 2] = if rem.len() > 1 {
            B64[((t >> 6) & 0x3f) as usize]
        } else {
            b'='
        };
        dst[o + 3] = b'=';
        o += 4;
    }
    o
}

/// Decodes a prefix of clean (unpadded, whitespace-free) RFC 4648 Base64 bytes from `src` into `dst`
/// using runtime-dispatched `AVX2` (32B->24B), `SSSE3` (16B->12B), or `NEON` (64B->48B) SIMD.
///
/// Returns `(src_consumed, dst_written)` where `src_consumed` is a multiple of 4 and stops
/// cleanly before any non-Base64 byte (`=`, whitespace, or invalid byte) so callers handle
/// padding/whitespace/errors without copying the full input buffer.
///
/// # Panics
/// Panics if `dst.len() < (src.len() / 4) * 3`.
#[inline]
#[must_use]
pub fn base64_decode_clean_prefix(src: &[u8], dst: &mut [u8]) -> (usize, usize) {
    assert!(dst.len() >= (src.len() / 4) * 3);
    #[cfg(target_arch = "x86_64")]
    {
        let caps = cpu_caps();
        if caps.avx2 && src.len() >= 32 {
            // SAFETY: Cached CPUID verified `avx2`; output capacity asserted above.
            return unsafe { x86_impl::base64_decode_avx2(src, dst) };
        }
        if caps.ssse3 && src.len() >= 16 {
            // SAFETY: Cached CPUID verified `ssse3`; output capacity asserted above.
            return unsafe { x86_impl::base64_decode_ssse3(src, dst) };
        }
        base64_decode_clean_prefix_scalar(src, dst)
    }
    #[cfg(target_arch = "aarch64")]
    {
        if src.len() >= 64 {
            // SAFETY: `neon` is baseline on `aarch64`; output capacity asserted above.
            return unsafe { arm_impl::base64_decode_neon(src, dst) };
        }
        base64_decode_clean_prefix_scalar(src, dst)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        base64_decode_clean_prefix_scalar(src, dst)
    }
}

/// 256-entry RFC 4648 Base64 decode LUT (`0xFF` = invalid / padding / whitespace).
const B64_DEC_LUT: [u8; 256] = {
    let mut lut = [0xFFu8; 256];
    let mut i = 0usize;
    while i < 26 {
        lut[(b'A' as usize) + i] = i as u8;
        lut[(b'a' as usize) + i] = (i + 26) as u8;
        i += 1;
    }
    let mut d = 0usize;
    while d < 10 {
        lut[(b'0' as usize) + d] = (d + 52) as u8;
        d += 1;
    }
    lut[b'+' as usize] = 62;
    lut[b'/' as usize] = 63;
    lut
};

/// Portable scalar fallback for [`base64_decode_clean_prefix`] (`0` unsafe).
#[inline]
#[must_use]
pub fn base64_decode_clean_prefix_scalar(src: &[u8], dst: &mut [u8]) -> (usize, usize) {
    let mut si = 0usize;
    let mut di = 0usize;
    while si + 4 <= src.len() {
        let v0 = B64_DEC_LUT[src[si] as usize];
        let v1 = B64_DEC_LUT[src[si + 1] as usize];
        let v2 = B64_DEC_LUT[src[si + 2] as usize];
        let v3 = B64_DEC_LUT[src[si + 3] as usize];
        if (v0 | v1 | v2 | v3) & 0x80 != 0 {
            break;
        }
        let triple =
            (u32::from(v0) << 18) | (u32::from(v1) << 12) | (u32::from(v2) << 6) | u32::from(v3);
        dst[di] = (triple >> 16) as u8;
        dst[di + 1] = (triple >> 8) as u8;
        dst[di + 2] = triple as u8;
        si += 4;
        di += 3;
    }
    (si, di)
}

#[cfg(target_arch = "x86_64")]
mod x86_impl {
    use core::arch::x86_64::*;

    // SAFETY: Caller verified `avx2` via `cpu_caps()`.
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn scan_byte_avx2(bytes: &[u8], needle: u8, start: usize) -> usize {
        let v_needle = _mm256_set1_epi8(needle as i8);
        let ptr = bytes.as_ptr();
        let len = bytes.len();
        let mut i = start;
        while i + 32 <= len {
            // SAFETY: Loop guard `i + 32 <= len` ensures 32-byte unaligned load is in-bounds.
            let chunk = unsafe { _mm256_loadu_si256(ptr.add(i).cast::<__m256i>()) };
            let eq = _mm256_cmpeq_epi8(chunk, v_needle);
            let mask = _mm256_movemask_epi8(eq) as u32;
            if mask != 0 {
                return i + mask.trailing_zeros() as usize;
            }
            i += 32;
        }
        // SAFETY: `sse2` is baseline on `x86_64`.
        unsafe { scan_byte_sse2(bytes, needle, i) }
    }

    // SAFETY: `sse2` is baseline on `x86_64`.
    #[target_feature(enable = "sse2")]
    pub(super) unsafe fn scan_byte_sse2(bytes: &[u8], needle: u8, start: usize) -> usize {
        let v_needle = _mm_set1_epi8(needle as i8);
        let ptr = bytes.as_ptr();
        let len = bytes.len();
        let mut i = start;
        while i + 16 <= len {
            // SAFETY: Loop guard `i + 16 <= len` ensures 16-byte unaligned load is in-bounds.
            let chunk = unsafe { _mm_loadu_si128(ptr.add(i).cast::<__m128i>()) };
            let eq = _mm_cmpeq_epi8(chunk, v_needle);
            let mask = _mm_movemask_epi8(eq) as u32;
            if mask != 0 {
                return i + mask.trailing_zeros() as usize;
            }
            i += 16;
        }
        while i < len {
            if bytes[i] == needle {
                return i;
            }
            i += 1;
        }
        len
    }

    // SAFETY: Caller verified `avx2` via `cpu_caps()`.
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn scan_any2_avx2(bytes: &[u8], a: u8, b: u8, start: usize) -> usize {
        let va = _mm256_set1_epi8(a as i8);
        let vb = _mm256_set1_epi8(b as i8);
        let ptr = bytes.as_ptr();
        let len = bytes.len();
        let mut i = start;
        while i + 32 <= len {
            // SAFETY: Loop guard `i + 32 <= len` ensures 32-byte unaligned load is in-bounds.
            let chunk = unsafe { _mm256_loadu_si256(ptr.add(i).cast::<__m256i>()) };
            let eq = _mm256_or_si256(_mm256_cmpeq_epi8(chunk, va), _mm256_cmpeq_epi8(chunk, vb));
            let mask = _mm256_movemask_epi8(eq) as u32;
            if mask != 0 {
                return i + mask.trailing_zeros() as usize;
            }
            i += 32;
        }
        // SAFETY: `sse2` is baseline on `x86_64`.
        unsafe { scan_any2_sse2(bytes, a, b, i) }
    }

    // SAFETY: `sse2` is baseline on `x86_64`.
    #[target_feature(enable = "sse2")]
    pub(super) unsafe fn scan_any2_sse2(bytes: &[u8], a: u8, b: u8, start: usize) -> usize {
        let va = _mm_set1_epi8(a as i8);
        let vb = _mm_set1_epi8(b as i8);
        let ptr = bytes.as_ptr();
        let len = bytes.len();
        let mut i = start;
        while i + 16 <= len {
            // SAFETY: Loop guard `i + 16 <= len` ensures 16-byte unaligned load is in-bounds.
            let chunk = unsafe { _mm_loadu_si128(ptr.add(i).cast::<__m128i>()) };
            let eq = _mm_or_si128(_mm_cmpeq_epi8(chunk, va), _mm_cmpeq_epi8(chunk, vb));
            let mask = _mm_movemask_epi8(eq) as u32;
            if mask != 0 {
                return i + mask.trailing_zeros() as usize;
            }
            i += 16;
        }
        super::scan_any2_scalar(bytes, a, b, i)
    }

    // SAFETY: Caller verified `avx2` via `cpu_caps()`.
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn ascii_lower_avx2(buf: &mut [u8]) {
        // Signed range test: `A` (65) ..= `Z` (90) -> `(b > 64) && (b < 91)` in signed i8!
        let lo = _mm256_set1_epi8(64);
        let hi = _mm256_set1_epi8(91);
        let bit = _mm256_set1_epi8(0x20);
        let ptr = buf.as_mut_ptr();
        let len = buf.len();
        let mut i = 0usize;
        while i + 32 <= len {
            // SAFETY: Loop guard `i + 32 <= len` keeps 32-byte unaligned load/store in-bounds.
            unsafe {
                let v = _mm256_loadu_si256(ptr.add(i).cast::<__m256i>());
                let is_upper = _mm256_and_si256(_mm256_cmpgt_epi8(v, lo), _mm256_cmpgt_epi8(hi, v));
                let lowered = _mm256_or_si256(v, _mm256_and_si256(is_upper, bit));
                _mm256_storeu_si256(ptr.add(i).cast::<__m256i>(), lowered);
            }
            i += 32;
        }
        // SAFETY: `sse2` is baseline on `x86_64`.
        unsafe { ascii_lower_sse2(&mut buf[i..]) };
    }

    // SAFETY: `sse2` is baseline on `x86_64`.
    #[target_feature(enable = "sse2")]
    pub(super) unsafe fn ascii_lower_sse2(buf: &mut [u8]) {
        let lo = _mm_set1_epi8(64);
        let hi = _mm_set1_epi8(91);
        let bit = _mm_set1_epi8(0x20);
        let ptr = buf.as_mut_ptr();
        let len = buf.len();
        let mut i = 0usize;
        while i + 16 <= len {
            // SAFETY: Loop guard `i + 16 <= len` keeps 16-byte unaligned load/store in-bounds.
            unsafe {
                let v = _mm_loadu_si128(ptr.add(i).cast::<__m128i>());
                let is_upper = _mm_and_si128(_mm_cmpgt_epi8(v, lo), _mm_cmpgt_epi8(hi, v));
                let lowered = _mm_or_si128(v, _mm_and_si128(is_upper, bit));
                _mm_storeu_si128(ptr.add(i).cast::<__m128i>(), lowered);
            }
            i += 16;
        }
        buf[i..].make_ascii_lowercase();
    }

    // SAFETY: Caller verified `avx2` via `cpu_caps()` and `2 <= needle.len() <= haystack.len()`.
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn find_subslice_avx2(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        let nlen = needle.len();
        let last_off = nlen - 1;
        let v_first = _mm256_set1_epi8(needle[0] as i8);
        let v_last = _mm256_set1_epi8(needle[last_off] as i8);
        let ptr = haystack.as_ptr();
        let limit = haystack.len() - nlen + 1;
        let mut i = 0usize;
        while i + 32 <= limit {
            // SAFETY: `i + 32 <= haystack.len() - last_off` guarantees both 32-byte loads are in-bounds.
            let b_first = unsafe { _mm256_loadu_si256(ptr.add(i).cast::<__m256i>()) };
            // SAFETY: `i + last_off + 32 <= haystack.len()` by `limit = haystack.len() - nlen + 1`.
            let b_last = unsafe { _mm256_loadu_si256(ptr.add(i + last_off).cast::<__m256i>()) };
            let eq = _mm256_and_si256(
                _mm256_cmpeq_epi8(b_first, v_first),
                _mm256_cmpeq_epi8(b_last, v_last),
            );
            let mut mask = _mm256_movemask_epi8(eq) as u32;
            while mask != 0 {
                let bit = mask.trailing_zeros() as usize;
                let pos = i + bit;
                if nlen <= 2 || haystack[pos + 1..pos + last_off] == needle[1..last_off] {
                    return Some(pos);
                }
                mask &= mask - 1;
            }
            i += 32;
        }
        if i < limit {
            // SAFETY: `sse2` is baseline on `x86_64`.
            if let Some(rel) = unsafe { find_subslice_sse2(&haystack[i..], needle) } {
                return Some(i + rel);
            }
        }
        None
    }

    // SAFETY: `sse2` is baseline on `x86_64` and `needle.len() >= 2`.
    #[target_feature(enable = "sse2")]
    pub(super) unsafe fn find_subslice_sse2(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        let nlen = needle.len();
        if nlen > haystack.len() {
            return None;
        }
        let last_off = nlen - 1;
        let v_first = _mm_set1_epi8(needle[0] as i8);
        let v_last = _mm_set1_epi8(needle[last_off] as i8);
        let ptr = haystack.as_ptr();
        let limit = haystack.len() - nlen + 1;
        let mut i = 0usize;
        while i + 16 <= limit {
            // SAFETY: `i + 16 <= haystack.len() - last_off` guarantees both 16-byte loads are in-bounds.
            let b_first = unsafe { _mm_loadu_si128(ptr.add(i).cast::<__m128i>()) };
            // SAFETY: `i + last_off + 16 <= haystack.len()` by `limit = haystack.len() - nlen + 1`.
            let b_last = unsafe { _mm_loadu_si128(ptr.add(i + last_off).cast::<__m128i>()) };
            let eq = _mm_and_si128(
                _mm_cmpeq_epi8(b_first, v_first),
                _mm_cmpeq_epi8(b_last, v_last),
            );
            let mut mask = _mm_movemask_epi8(eq) as u32;
            while mask != 0 {
                let bit = mask.trailing_zeros() as usize;
                let pos = i + bit;
                if nlen <= 2 || haystack[pos + 1..pos + last_off] == needle[1..last_off] {
                    return Some(pos);
                }
                mask &= mask - 1;
            }
            i += 16;
        }
        while i < limit {
            if haystack[i] == needle[0]
                && haystack[i + last_off] == needle[last_off]
                && haystack[i..i + nlen] == *needle
            {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    // SAFETY: Caller verified `avx2` via `cpu_caps()`; all histogram arrays are 256 `u16`s (16 x 32B).
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn merge_hist_sum_sq_avx2(
        c0: &[u16; 256],
        c1: &[u16; 256],
        c2: &[u16; 256],
        c3: &[u16; 256],
    ) -> ([u16; 256], u32) {
        let mut out = [0u16; 256];
        let mut acc = _mm256_setzero_si256();
        let zero = _mm256_setzero_si256();
        let p0 = c0.as_ptr().cast::<__m256i>();
        let p1 = c1.as_ptr().cast::<__m256i>();
        let p2 = c2.as_ptr().cast::<__m256i>();
        let p3 = c3.as_ptr().cast::<__m256i>();
        let po = out.as_mut_ptr().cast::<__m256i>();
        for i in 0..16 {
            // SAFETY: Each `[u16; 256]` spans 512 bytes = 16 `__m256i` vectors; `i < 16` is in-bounds.
            unsafe {
                let s01 =
                    _mm256_add_epi16(_mm256_loadu_si256(p0.add(i)), _mm256_loadu_si256(p1.add(i)));
                let s23 =
                    _mm256_add_epi16(_mm256_loadu_si256(p2.add(i)), _mm256_loadu_si256(p3.add(i)));
                let v = _mm256_add_epi16(s01, s23);
                _mm256_storeu_si256(po.add(i), v);
                let lo = _mm256_unpacklo_epi16(v, zero);
                let hi = _mm256_unpackhi_epi16(v, zero);
                acc = _mm256_add_epi32(
                    acc,
                    _mm256_add_epi32(_mm256_mullo_epi32(lo, lo), _mm256_mullo_epi32(hi, hi)),
                );
            }
        }
        let mut lanes = [0u32; 8];
        // SAFETY: `[u32; 8]` is exactly 32 bytes for an unaligned `__m256i` store.
        unsafe { _mm256_storeu_si256(lanes.as_mut_ptr().cast::<__m256i>(), acc) };
        let sum_sq = lanes.iter().copied().fold(0u32, u32::wrapping_add);
        (out, sum_sq)
    }

    // SAFETY: `sse2` is baseline on `x86_64`; all histogram arrays are 256 `u16`s (32 x 16B).
    #[target_feature(enable = "sse2")]
    pub(super) unsafe fn merge_hist_sum_sq_sse2(
        c0: &[u16; 256],
        c1: &[u16; 256],
        c2: &[u16; 256],
        c3: &[u16; 256],
    ) -> ([u16; 256], u32) {
        let mut out = [0u16; 256];
        let p0 = c0.as_ptr().cast::<__m128i>();
        let p1 = c1.as_ptr().cast::<__m128i>();
        let p2 = c2.as_ptr().cast::<__m128i>();
        let p3 = c3.as_ptr().cast::<__m128i>();
        let po = out.as_mut_ptr().cast::<__m128i>();
        for i in 0..32 {
            // SAFETY: Each `[u16; 256]` spans 512 bytes = 32 `__m128i` vectors; `i < 32` is in-bounds.
            unsafe {
                let s01 = _mm_add_epi16(_mm_loadu_si128(p0.add(i)), _mm_loadu_si128(p1.add(i)));
                let s23 = _mm_add_epi16(_mm_loadu_si128(p2.add(i)), _mm_loadu_si128(p3.add(i)));
                _mm_storeu_si128(po.add(i), _mm_add_epi16(s01, s23));
            }
        }
        let mut sum_sq = 0u32;
        for &v in &out {
            let vu = u32::from(v);
            sum_sq = sum_sq.wrapping_add(vu * vu);
        }
        (out, sum_sq)
    }

    // SAFETY: Caller verified `avx2` via `cpu_caps()` and `dst.len() == src.len() * 2`.
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn hex_encode_avx2(src: &[u8], dst: &mut [u8], upper: bool) {
        let lut_bytes: &[u8; 16] = if upper {
            b"0123456789ABCDEF"
        } else {
            b"0123456789abcdef"
        };
        // SAFETY: `lut_bytes` is a 16-byte array matching `_mm_loadu_si128`.
        let lut128 = unsafe { _mm_loadu_si128(lut_bytes.as_ptr().cast::<__m128i>()) };
        let lut = _mm256_broadcastsi128_si256(lut128);
        let mask_0f = _mm_set1_epi8(0x0f);
        let sptr = src.as_ptr();
        let dptr = dst.as_mut_ptr();
        let mut i = 0usize;
        while i + 16 <= src.len() {
            // SAFETY: `i + 16 <= src.len()` and `dst.len() == src.len() * 2` keep 16B load and 32B store in-bounds.
            unsafe {
                let v = _mm_loadu_si128(sptr.add(i).cast::<__m128i>());
                let hi = _mm_and_si128(_mm_srli_epi16(v, 4), mask_0f);
                let lo = _mm_and_si128(v, mask_0f);
                let inter_lo = _mm_unpacklo_epi8(hi, lo);
                let inter_hi = _mm_unpackhi_epi8(hi, lo);
                let packed = _mm256_set_m128i(inter_hi, inter_lo);
                let encoded = _mm256_shuffle_epi8(lut, packed);
                _mm256_storeu_si256(dptr.add(i * 2).cast::<__m256i>(), encoded);
            }
            i += 16;
        }
        if i < src.len() {
            super::hex_encode_scalar(&src[i..], &mut dst[i * 2..], upper);
        }
    }

    // SAFETY: Caller verified `ssse3` via `cpu_caps()` and `dst.len() == src.len() * 2`.
    #[target_feature(enable = "ssse3")]
    pub(super) unsafe fn hex_encode_ssse3(src: &[u8], dst: &mut [u8], upper: bool) {
        let lut_bytes: &[u8; 16] = if upper {
            b"0123456789ABCDEF"
        } else {
            b"0123456789abcdef"
        };
        // SAFETY: `lut_bytes` is a 16-byte array matching `_mm_loadu_si128`.
        let lut = unsafe { _mm_loadu_si128(lut_bytes.as_ptr().cast::<__m128i>()) };
        let mask_0f = _mm_set1_epi8(0x0f);
        let sptr = src.as_ptr();
        let dptr = dst.as_mut_ptr();
        let mut i = 0usize;
        while i + 16 <= src.len() {
            // SAFETY: `i + 16 <= src.len()` and `dst.len() == src.len() * 2` keep 16B load and 32B stores in-bounds.
            unsafe {
                let v = _mm_loadu_si128(sptr.add(i).cast::<__m128i>());
                let hi = _mm_and_si128(_mm_srli_epi16(v, 4), mask_0f);
                let lo = _mm_and_si128(v, mask_0f);
                let enc_lo = _mm_shuffle_epi8(lut, _mm_unpacklo_epi8(hi, lo));
                let enc_hi = _mm_shuffle_epi8(lut, _mm_unpackhi_epi8(hi, lo));
                _mm_storeu_si128(dptr.add(i * 2).cast::<__m128i>(), enc_lo);
                _mm_storeu_si128(dptr.add(i * 2 + 16).cast::<__m128i>(), enc_hi);
            }
            i += 16;
        }
        while i + 8 <= src.len() {
            // SAFETY: `i + 8 <= src.len()` and `dst.len() == src.len() * 2` keep 8B load and 16B store in-bounds.
            unsafe {
                let v = _mm_loadl_epi64(sptr.add(i).cast::<__m128i>());
                let hi = _mm_and_si128(_mm_srli_epi16(v, 4), mask_0f);
                let lo = _mm_and_si128(v, mask_0f);
                let enc = _mm_shuffle_epi8(lut, _mm_unpacklo_epi8(hi, lo));
                _mm_storeu_si128(dptr.add(i * 2).cast::<__m128i>(), enc);
            }
            i += 8;
        }
        if i < src.len() {
            super::hex_encode_scalar(&src[i..], &mut dst[i * 2..], upper);
        }
    }

    // SAFETY: Caller verified `avx2` via `cpu_caps()` and output buffer capacity.
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn base64_encode_avx2(src: &[u8], dst: &mut [u8]) -> usize {
        // Muła/Lemire 24B -> 32B AVX2 Base64 encoder (reads 28B per step to stay in-bounds).
        let shuf128 = _mm_setr_epi8(1, 0, 2, 1, 4, 3, 5, 4, 7, 6, 8, 7, 10, 9, 11, 10);
        let shuf = _mm256_broadcastsi128_si256(shuf128);
        let mask_0 = _mm256_set1_epi32(0x0fc0_fc00);
        let mul_0 = _mm256_set1_epi32(0x0400_0040);
        let mask_1 = _mm256_set1_epi32(0x003f_03f0);
        let mul_1 = _mm256_set1_epi32(0x0100_0010);
        let v51 = _mm256_set1_epi8(51);
        let v26 = _mm256_set1_epi8(26);
        let v13 = _mm256_set1_epi8(13);
        let lut128 = _mm_setr_epi8(
            71, -4, -4, -4, -4, -4, -4, -4, -4, -4, -4, -19, -16, 65, 0, 0,
        );
        let lut = _mm256_broadcastsi128_si256(lut128);

        let sptr = src.as_ptr();
        let dptr = dst.as_mut_ptr();
        let mut i = 0usize;
        let mut o = 0usize;
        while i + 28 <= src.len() {
            // SAFETY: `i + 28 <= src.len()` covers both 16B loads (`i..i+28`), and `dst.len() >= div_ceil(src.len(), 3) * 4` covers 32B store at `o`.
            unsafe {
                let lo = _mm_loadu_si128(sptr.add(i).cast::<__m128i>());
                let hi = _mm_loadu_si128(sptr.add(i + 12).cast::<__m128i>());
                let v = _mm256_shuffle_epi8(_mm256_set_m128i(hi, lo), shuf);
                let t0 = _mm256_and_si256(v, mask_0);
                let t1 = _mm256_mulhi_epu16(t0, mul_0);
                let t2 = _mm256_and_si256(v, mask_1);
                let t3 = _mm256_mullo_epi16(t2, mul_1);
                let indices = _mm256_or_si256(t1, t3);

                let sub = _mm256_subs_epu8(indices, v51);
                let less = _mm256_cmpgt_epi8(v26, indices);
                let key = _mm256_or_si256(sub, _mm256_and_si256(less, v13));
                let offsets = _mm256_shuffle_epi8(lut, key);
                let out = _mm256_add_epi8(indices, offsets);
                _mm256_storeu_si256(dptr.add(o).cast::<__m256i>(), out);
            }
            i += 24;
            o += 32;
        }
        o + super::base64_encode_scalar(&src[i..], &mut dst[o..])
    }

    // SAFETY: Caller verified `ssse3` via `cpu_caps()` and output buffer capacity.
    #[target_feature(enable = "ssse3")]
    pub(super) unsafe fn base64_encode_ssse3(src: &[u8], dst: &mut [u8]) -> usize {
        let shuf = _mm_setr_epi8(1, 0, 2, 1, 4, 3, 5, 4, 7, 6, 8, 7, 10, 9, 11, 10);
        let mask_0 = _mm_set1_epi32(0x0fc0_fc00);
        let mul_0 = _mm_set1_epi32(0x0400_0040);
        let mask_1 = _mm_set1_epi32(0x003f_03f0);
        let mul_1 = _mm_set1_epi32(0x0100_0010);
        let v51 = _mm_set1_epi8(51);
        let v26 = _mm_set1_epi8(26);
        let v13 = _mm_set1_epi8(13);
        let lut = _mm_setr_epi8(
            71, -4, -4, -4, -4, -4, -4, -4, -4, -4, -4, -19, -16, 65, 0, 0,
        );

        let sptr = src.as_ptr();
        let dptr = dst.as_mut_ptr();
        let mut i = 0usize;
        let mut o = 0usize;
        while i + 16 <= src.len() {
            // SAFETY: `i + 16 <= src.len()` keeps 16B load in-bounds; `dst` capacity covers 16B store at `o`.
            unsafe {
                let v = _mm_shuffle_epi8(_mm_loadu_si128(sptr.add(i).cast::<__m128i>()), shuf);
                let t0 = _mm_and_si128(v, mask_0);
                let t1 = _mm_mulhi_epu16(t0, mul_0);
                let t2 = _mm_and_si128(v, mask_1);
                let t3 = _mm_mullo_epi16(t2, mul_1);
                let indices = _mm_or_si128(t1, t3);

                let sub = _mm_subs_epu8(indices, v51);
                let less = _mm_cmpgt_epi8(v26, indices);
                let key = _mm_or_si128(sub, _mm_and_si128(less, v13));
                let offsets = _mm_shuffle_epi8(lut, key);
                let out = _mm_add_epi8(indices, offsets);
                _mm_storeu_si128(dptr.add(o).cast::<__m128i>(), out);
            }
            i += 12;
            o += 16;
        }
        o + super::base64_encode_scalar(&src[i..], &mut dst[o..])
    }

    // SAFETY: Caller verified `avx2` via `cpu_caps()`.
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn has_http_invalid_avx2(bytes: &[u8], forbid_upper: bool) -> bool {
        let v_cr = _mm256_set1_epi8(b'\r' as i8);
        let v_lf = _mm256_set1_epi8(b'\n' as i8);
        let v_nul = _mm256_setzero_si256();
        let v_a = _mm256_set1_epi8(b'A' as i8);
        let v_flip = _mm256_set1_epi8(-128i8);
        let v_26_signed = _mm256_set1_epi8((26u8.wrapping_sub(128)) as i8);
        let ptr = bytes.as_ptr();
        let mut i = 0usize;
        while i + 32 <= bytes.len() {
            // SAFETY: Loop guard `i + 32 <= bytes.len()` keeps 32-byte unaligned load in-bounds.
            let v = unsafe { _mm256_loadu_si256(ptr.add(i).cast::<__m256i>()) };
            let mut bad = _mm256_or_si256(
                _mm256_cmpeq_epi8(v, v_cr),
                _mm256_or_si256(_mm256_cmpeq_epi8(v, v_lf), _mm256_cmpeq_epi8(v, v_nul)),
            );
            if forbid_upper {
                let sub_a = _mm256_sub_epi8(v, v_a);
                let is_upper = _mm256_cmpgt_epi8(v_26_signed, _mm256_sub_epi8(sub_a, v_flip));
                bad = _mm256_or_si256(bad, is_upper);
            }
            if _mm256_movemask_epi8(bad) != 0 {
                return true;
            }
            i += 32;
        }
        // SAFETY: `sse2` is baseline on `x86_64`.
        unsafe { has_http_invalid_sse2(&bytes[i..], forbid_upper) }
    }

    // SAFETY: `sse2` is baseline on `x86_64`.
    #[target_feature(enable = "sse2")]
    pub(super) unsafe fn has_http_invalid_sse2(bytes: &[u8], forbid_upper: bool) -> bool {
        let v_cr = _mm_set1_epi8(b'\r' as i8);
        let v_lf = _mm_set1_epi8(b'\n' as i8);
        let v_nul = _mm_setzero_si128();
        let v_a = _mm_set1_epi8(b'A' as i8);
        let v_flip = _mm_set1_epi8(-128i8);
        let v_26_signed = _mm_set1_epi8((26u8.wrapping_sub(128)) as i8);
        let ptr = bytes.as_ptr();
        let mut i = 0usize;
        while i + 16 <= bytes.len() {
            // SAFETY: Loop guard `i + 16 <= bytes.len()` keeps 16-byte unaligned load in-bounds.
            let v = unsafe { _mm_loadu_si128(ptr.add(i).cast::<__m128i>()) };
            let mut bad = _mm_or_si128(
                _mm_cmpeq_epi8(v, v_cr),
                _mm_or_si128(_mm_cmpeq_epi8(v, v_lf), _mm_cmpeq_epi8(v, v_nul)),
            );
            if forbid_upper {
                let sub_a = _mm_sub_epi8(v, v_a);
                let is_upper = _mm_cmpgt_epi8(v_26_signed, _mm_sub_epi8(sub_a, v_flip));
                bad = _mm_or_si128(bad, is_upper);
            }
            if _mm_movemask_epi8(bad) != 0 {
                return true;
            }
            i += 16;
        }
        super::has_http_invalid_bytes_scalar(&bytes[i..], forbid_upper)
    }

    // SAFETY: Caller verified `avx2` via `cpu_caps()` and output buffer capacity.
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn base64_decode_avx2(src: &[u8], dst: &mut [u8]) -> (usize, usize) {
        let lut_lo = _mm256_broadcastsi128_si256(_mm_setr_epi8(
            0x15, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x13, 0x1a, 0x1b, 0x1b,
            0x1b, 0x1a,
        ));
        let lut_hi = _mm256_broadcastsi128_si256(_mm_setr_epi8(
            0x10, 0x10, 0x01, 0x02, 0x04, 0x08, 0x04, 0x08, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
            0x10, 0x10,
        ));
        let lut_roll = _mm256_broadcastsi128_si256(_mm_setr_epi8(
            0, 16, 19, 4, -65, -65, -71, -71, 0, 0, 0, 0, 0, 0, 0, 0,
        ));
        let pack_shuf = _mm256_broadcastsi128_si256(_mm_setr_epi8(
            2, 1, 0, 6, 5, 4, 10, 9, 8, 14, 13, 12, -1, -1, -1, -1,
        ));
        let mask_0f = _mm256_set1_epi8(0x0f);
        let v_slash = _mm256_set1_epi8(b'/' as i8);
        let mul_64 = _mm256_set1_epi32(0x0140_0140);
        let mul_4096 = _mm256_set1_epi32(0x0001_1000);

        let sptr = src.as_ptr();
        let dptr = dst.as_mut_ptr();
        let mut si = 0usize;
        let mut di = 0usize;
        // Require 28 bytes of headroom in `dst` so two 16B stores at `di` and `di + 12` stay in-bounds.
        while si + 32 <= src.len() && di + 28 <= dst.len() {
            // SAFETY: Loop guard `si + 32 <= src.len()` and `di + 28 <= dst.len()` keeps 32B load and both 16B stores in-bounds.
            unsafe {
                let v = _mm256_loadu_si256(sptr.add(si).cast::<__m256i>());
                let hi_nib = _mm256_and_si256(_mm256_srli_epi32(v, 4), mask_0f);
                let lo_nib = _mm256_and_si256(v, mask_0f);
                let err = _mm256_and_si256(
                    _mm256_shuffle_epi8(lut_lo, lo_nib),
                    _mm256_shuffle_epi8(lut_hi, hi_nib),
                );
                if _mm256_testz_si256(err, err) == 0 {
                    break;
                }
                let eq_2f = _mm256_cmpeq_epi8(v, v_slash);
                let roll = _mm256_shuffle_epi8(lut_roll, _mm256_add_epi8(hi_nib, eq_2f));
                let idx = _mm256_add_epi8(v, roll);
                let merged = _mm256_maddubs_epi16(idx, mul_64);
                let packed = _mm256_madd_epi16(merged, mul_4096);
                let out = _mm256_shuffle_epi8(packed, pack_shuf);
                let lo128 = _mm256_castsi256_si128(out);
                let hi128 = _mm256_extracti128_si256(out, 1);
                _mm_storeu_si128(dptr.add(di).cast::<__m128i>(), lo128);
                _mm_storeu_si128(dptr.add(di + 12).cast::<__m128i>(), hi128);
            }
            si += 32;
            di += 24;
        }
        // SAFETY: `avx2` implies `ssse3`; remaining slices preserve decoded output capacity.
        let (ts, td) = unsafe { base64_decode_ssse3(&src[si..], &mut dst[di..]) };
        (si + ts, di + td)
    }

    // SAFETY: Caller verified `ssse3` via `cpu_caps()` and output buffer capacity.
    #[target_feature(enable = "ssse3")]
    pub(super) unsafe fn base64_decode_ssse3(src: &[u8], dst: &mut [u8]) -> (usize, usize) {
        let lut_lo = _mm_setr_epi8(
            0x15, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x13, 0x1a, 0x1b, 0x1b,
            0x1b, 0x1a,
        );
        let lut_hi = _mm_setr_epi8(
            0x10, 0x10, 0x01, 0x02, 0x04, 0x08, 0x04, 0x08, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
            0x10, 0x10,
        );
        let lut_roll = _mm_setr_epi8(0, 16, 19, 4, -65, -65, -71, -71, 0, 0, 0, 0, 0, 0, 0, 0);
        let pack_shuf = _mm_setr_epi8(2, 1, 0, 6, 5, 4, 10, 9, 8, 14, 13, 12, -1, -1, -1, -1);
        let mask_0f = _mm_set1_epi8(0x0f);
        let v_slash = _mm_set1_epi8(b'/' as i8);
        let mul_64 = _mm_set1_epi32(0x0140_0140);
        let mul_4096 = _mm_set1_epi32(0x0001_1000);
        let zero = _mm_setzero_si128();

        let sptr = src.as_ptr();
        let dptr = dst.as_mut_ptr();
        let mut si = 0usize;
        let mut di = 0usize;
        while si + 16 <= src.len() && di + 16 <= dst.len() {
            // SAFETY: Loop guard `si + 16 <= src.len()` and `di + 16 <= dst.len()` keeps 16B load and store in-bounds.
            unsafe {
                let v = _mm_loadu_si128(sptr.add(si).cast::<__m128i>());
                let hi_nib = _mm_and_si128(_mm_srli_epi32(v, 4), mask_0f);
                let lo_nib = _mm_and_si128(v, mask_0f);
                let err = _mm_and_si128(
                    _mm_shuffle_epi8(lut_lo, lo_nib),
                    _mm_shuffle_epi8(lut_hi, hi_nib),
                );
                if _mm_movemask_epi8(_mm_cmpeq_epi8(err, zero)) != 0xffff {
                    break;
                }
                let eq_2f = _mm_cmpeq_epi8(v, v_slash);
                let roll = _mm_shuffle_epi8(lut_roll, _mm_add_epi8(hi_nib, eq_2f));
                let idx = _mm_add_epi8(v, roll);
                let merged = _mm_maddubs_epi16(idx, mul_64);
                let packed = _mm_madd_epi16(merged, mul_4096);
                let out = _mm_shuffle_epi8(packed, pack_shuf);
                _mm_storeu_si128(dptr.add(di).cast::<__m128i>(), out);
            }
            si += 16;
            di += 12;
        }
        let (ts, td) = super::base64_decode_clean_prefix_scalar(&src[si..], &mut dst[di..]);
        (si + ts, di + td)
    }
}

#[cfg(target_arch = "aarch64")]
mod arm_impl {
    use core::arch::aarch64::*;

    // SAFETY: `neon` is baseline on `aarch64`.
    #[target_feature(enable = "neon")]
    pub(super) unsafe fn scan_byte_neon(bytes: &[u8], needle: u8, start: usize) -> usize {
        let v_needle = vdupq_n_u8(needle);
        let ptr = bytes.as_ptr();
        let len = bytes.len();
        let mut i = start;
        while i + 16 <= len {
            // SAFETY: Loop guard `i + 16 <= len` ensures 16-byte load is in-bounds.
            let chunk = unsafe { vld1q_u8(ptr.add(i)) };
            let cmp = vceqq_u8(chunk, v_needle);
            let narrow = vshrn_n_u16::<4>(vreinterpretq_u16_u8(cmp));
            let mask = vget_lane_u64::<0>(vreinterpret_u64_u8(narrow));
            if mask != 0 {
                return i + (mask.trailing_zeros() >> 2) as usize;
            }
            i += 16;
        }
        while i < len {
            if bytes[i] == needle {
                return i;
            }
            i += 1;
        }
        len
    }

    // SAFETY: `neon` is baseline on `aarch64`.
    #[target_feature(enable = "neon")]
    pub(super) unsafe fn scan_any2_neon(bytes: &[u8], a: u8, b: u8, start: usize) -> usize {
        let va = vdupq_n_u8(a);
        let vb = vdupq_n_u8(b);
        let ptr = bytes.as_ptr();
        let len = bytes.len();
        let mut i = start;
        while i + 16 <= len {
            // SAFETY: Loop guard `i + 16 <= len` ensures 16-byte load is in-bounds.
            let chunk = unsafe { vld1q_u8(ptr.add(i)) };
            let cmp = vorrq_u8(vceqq_u8(chunk, va), vceqq_u8(chunk, vb));
            let narrow = vshrn_n_u16::<4>(vreinterpretq_u16_u8(cmp));
            let mask = vget_lane_u64::<0>(vreinterpret_u64_u8(narrow));
            if mask != 0 {
                return i + (mask.trailing_zeros() >> 2) as usize;
            }
            i += 16;
        }
        super::scan_any2_scalar(bytes, a, b, i)
    }

    // SAFETY: `neon` is baseline on `aarch64`.
    #[target_feature(enable = "neon")]
    pub(super) unsafe fn ascii_lower_neon(buf: &mut [u8]) {
        let v_a = vdupq_n_u8(b'A');
        let v_z = vdupq_n_u8(b'Z');
        let v_bit = vdupq_n_u8(0x20);
        let ptr = buf.as_mut_ptr();
        let len = buf.len();
        let mut i = 0usize;
        while i + 16 <= len {
            // SAFETY: Loop guard `i + 16 <= len` keeps 16-byte load/store in-bounds.
            unsafe {
                let v = vld1q_u8(ptr.add(i));
                let is_upper = vandq_u8(vcgeq_u8(v, v_a), vcleq_u8(v, v_z));
                let lowered = vorrq_u8(v, vandq_u8(is_upper, v_bit));
                vst1q_u8(ptr.add(i), lowered);
            }
            i += 16;
        }
        buf[i..].make_ascii_lowercase();
    }

    // SAFETY: `neon` is baseline on `aarch64` and `2 <= needle.len() <= haystack.len()`.
    #[target_feature(enable = "neon")]
    pub(super) unsafe fn find_subslice_neon(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        let nlen = needle.len();
        let last_off = nlen - 1;
        let v_first = vdupq_n_u8(needle[0]);
        let v_last = vdupq_n_u8(needle[last_off]);
        let ptr = haystack.as_ptr();
        let limit = haystack.len() - nlen + 1;
        let mut i = 0usize;
        while i + 16 <= limit {
            // SAFETY: `i + 16 <= haystack.len() - last_off` guarantees both 16-byte loads are in-bounds.
            let b_first = unsafe { vld1q_u8(ptr.add(i)) };
            // SAFETY: `i + last_off + 16 <= haystack.len()` by `limit = haystack.len() - nlen + 1`.
            let b_last = unsafe { vld1q_u8(ptr.add(i + last_off)) };
            let cmp = vandq_u8(vceqq_u8(b_first, v_first), vceqq_u8(b_last, v_last));
            let narrow = vshrn_n_u16::<4>(vreinterpretq_u16_u8(cmp));
            let mut mask = vget_lane_u64::<0>(vreinterpret_u64_u8(narrow));
            while mask != 0 {
                let bit = (mask.trailing_zeros() >> 2) as usize;
                let pos = i + bit;
                if nlen <= 2 || haystack[pos + 1..pos + last_off] == needle[1..last_off] {
                    return Some(pos);
                }
                mask &= !(0xFu64 << (bit * 4));
            }
            i += 16;
        }
        while i < limit {
            if haystack[i] == needle[0]
                && haystack[i + last_off] == needle[last_off]
                && haystack[i..i + nlen] == *needle
            {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    // SAFETY: `neon` is baseline on `aarch64`; all histogram arrays are 256 `u16`s (32 x 16B).
    #[target_feature(enable = "neon")]
    pub(super) unsafe fn merge_hist_sum_sq_neon(
        c0: &[u16; 256],
        c1: &[u16; 256],
        c2: &[u16; 256],
        c3: &[u16; 256],
    ) -> ([u16; 256], u32) {
        let mut out = [0u16; 256];
        let mut acc = vdupq_n_u32(0);
        let p0 = c0.as_ptr();
        let p1 = c1.as_ptr();
        let p2 = c2.as_ptr();
        let p3 = c3.as_ptr();
        let po = out.as_mut_ptr();
        let mut i = 0usize;
        while i < 256 {
            // SAFETY: Loop advances by 8 across 256 `u16` elements, so `i + 8 <= 256` is always in-bounds.
            unsafe {
                let s01 = vaddq_u16(vld1q_u16(p0.add(i)), vld1q_u16(p1.add(i)));
                let s23 = vaddq_u16(vld1q_u16(p2.add(i)), vld1q_u16(p3.add(i)));
                let v = vaddq_u16(s01, s23);
                vst1q_u16(po.add(i), v);
                let lo = vget_low_u16(v);
                let hi = vget_high_u16(v);
                acc = vmlal_u16(acc, lo, lo);
                acc = vmlal_u16(acc, hi, hi);
            }
            i += 8;
        }
        (out, vaddvq_u32(acc))
    }

    // SAFETY: `neon` is baseline on `aarch64`; caller asserted `dst.len() == src.len() * 2`.
    #[target_feature(enable = "neon")]
    pub(super) unsafe fn hex_encode_neon(src: &[u8], dst: &mut [u8], upper: bool) {
        let lut_bytes: &[u8; 16] = if upper {
            b"0123456789ABCDEF"
        } else {
            b"0123456789abcdef"
        };
        // SAFETY: `lut_bytes` is a 16-byte array matching `vld1q_u8`.
        let lut = unsafe { vld1q_u8(lut_bytes.as_ptr()) };
        let mask_0f = vdupq_n_u8(0x0f);
        let sptr = src.as_ptr();
        let dptr = dst.as_mut_ptr();
        let mut i = 0usize;
        while i + 16 <= src.len() {
            // SAFETY: `i + 16 <= src.len()` and `dst.len() == src.len() * 2` keep 16B load and 32B store in-bounds.
            unsafe {
                let v = vld1q_u8(sptr.add(i));
                let hi = vqtbl1q_u8(lut, vshrq_n_u8::<4>(v));
                let lo = vqtbl1q_u8(lut, vandq_u8(v, mask_0f));
                vst2q_u8(dptr.add(i * 2), uint8x16x2_t(hi, lo));
            }
            i += 16;
        }
        if i < src.len() {
            super::hex_encode_scalar(&src[i..], &mut dst[i * 2..], upper);
        }
    }

    // SAFETY: `neon` is baseline on `aarch64`; caller asserted output buffer capacity.
    #[target_feature(enable = "neon")]
    pub(super) unsafe fn base64_encode_neon(src: &[u8], dst: &mut [u8]) -> usize {
        const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        // SAFETY: `B64` is a fixed 64-byte static array (4 x 16B loads).
        let tbl = unsafe {
            uint8x16x4_t(
                vld1q_u8(B64.as_ptr()),
                vld1q_u8(B64.as_ptr().add(16)),
                vld1q_u8(B64.as_ptr().add(32)),
                vld1q_u8(B64.as_ptr().add(48)),
            )
        };
        let mask_3f = vdupq_n_u8(0x3f);
        let sptr = src.as_ptr();
        let dptr = dst.as_mut_ptr();
        let mut i = 0usize;
        let mut o = 0usize;
        while i + 48 <= src.len() {
            // SAFETY: `i + 48 <= src.len()` keeps 48B `vld3q_u8` in-bounds; `dst` capacity covers 64B `vst4q_u8`.
            unsafe {
                let v = vld3q_u8(sptr.add(i));
                let idx0 = vshrq_n_u8::<2>(v.0);
                let idx1 = vandq_u8(
                    vorrq_u8(vshlq_n_u8::<4>(v.0), vshrq_n_u8::<4>(v.1)),
                    mask_3f,
                );
                let idx2 = vandq_u8(
                    vorrq_u8(vshlq_n_u8::<2>(v.1), vshrq_n_u8::<6>(v.2)),
                    mask_3f,
                );
                let idx3 = vandq_u8(v.2, mask_3f);
                let out = uint8x16x4_t(
                    vqtbl4q_u8(tbl, idx0),
                    vqtbl4q_u8(tbl, idx1),
                    vqtbl4q_u8(tbl, idx2),
                    vqtbl4q_u8(tbl, idx3),
                );
                vst4q_u8(dptr.add(o), out);
            }
            i += 48;
            o += 64;
        }
        o + super::base64_encode_scalar(&src[i..], &mut dst[o..])
    }

    // SAFETY: `neon` is baseline on `aarch64`.
    #[target_feature(enable = "neon")]
    pub(super) unsafe fn has_http_invalid_neon(bytes: &[u8], forbid_upper: bool) -> bool {
        let v_cr = vdupq_n_u8(b'\r');
        let v_lf = vdupq_n_u8(b'\n');
        let v_nul = vdupq_n_u8(0);
        let v_a = vdupq_n_u8(b'A');
        let v_z = vdupq_n_u8(b'Z');
        let ptr = bytes.as_ptr();
        let mut i = 0usize;
        while i + 16 <= bytes.len() {
            // SAFETY: Loop guard `i + 16 <= bytes.len()` keeps 16-byte load in-bounds.
            let v = unsafe { vld1q_u8(ptr.add(i)) };
            let mut bad = vorrq_u8(
                vceqq_u8(v, v_cr),
                vorrq_u8(vceqq_u8(v, v_lf), vceqq_u8(v, v_nul)),
            );
            if forbid_upper {
                let is_upper = vandq_u8(vcgeq_u8(v, v_a), vcleq_u8(v, v_z));
                bad = vorrq_u8(bad, is_upper);
            }
            if vmaxvq_u8(bad) != 0 {
                return true;
            }
            i += 16;
        }
        super::has_http_invalid_bytes_scalar(&bytes[i..], forbid_upper)
    }

    // SAFETY: `neon` is baseline on `aarch64`; caller asserted output capacity.
    #[target_feature(enable = "neon")]
    pub(super) unsafe fn base64_decode_neon(src: &[u8], dst: &mut [u8]) -> (usize, usize) {
        let lut_lo_arr: [u8; 16] = [
            0x15, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x13, 0x1a, 0x1b, 0x1b,
            0x1b, 0x1a,
        ];
        let lut_hi_arr: [u8; 16] = [
            0x10, 0x10, 0x01, 0x02, 0x04, 0x08, 0x04, 0x08, 0x10, 0x10, 0x10, 0x10, 0x10, 0x10,
            0x10, 0x10,
        ];
        let lut_roll_arr: [u8; 16] = [
            0,
            16,
            19,
            4,
            (-65i8) as u8,
            (-65i8) as u8,
            (-71i8) as u8,
            (-71i8) as u8,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        // SAFETY: `lut_lo_arr` is a fixed 16-byte array matching `vld1q_u8`.
        let lut_lo = unsafe { vld1q_u8(lut_lo_arr.as_ptr()) };
        // SAFETY: `lut_hi_arr` is a fixed 16-byte array matching `vld1q_u8`.
        let lut_hi = unsafe { vld1q_u8(lut_hi_arr.as_ptr()) };
        // SAFETY: `lut_roll_arr` is a fixed 16-byte array matching `vld1q_u8`.
        let lut_roll = unsafe { vld1q_u8(lut_roll_arr.as_ptr()) };
        let mask_0f = vdupq_n_u8(0x0f);
        let v_slash = vdupq_n_u8(b'/');

        let sptr = src.as_ptr();
        let dptr = dst.as_mut_ptr();
        let mut si = 0usize;
        let mut di = 0usize;
        while si + 64 <= src.len() {
            // SAFETY: `si + 64 <= src.len()` keeps 64B `vld4q_u8` in-bounds; caller asserted `dst.len() >= (src.len() / 4) * 3` covering 48B `vst3q_u8`.
            unsafe {
                let lanes = vld4q_u8(sptr.add(si));
                let mut err = vdupq_n_u8(0);
                let mut idx = [vdupq_n_u8(0); 4];
                let raw = [lanes.0, lanes.1, lanes.2, lanes.3];
                for k in 0..4 {
                    let v = raw[k];
                    let hi_nib = vshrq_n_u8::<4>(v);
                    let lo_nib = vandq_u8(v, mask_0f);
                    let e = vandq_u8(vqtbl1q_u8(lut_lo, lo_nib), vqtbl1q_u8(lut_hi, hi_nib));
                    err = vorrq_u8(err, e);
                    let eq_2f = vceqq_u8(v, v_slash);
                    let roll = vqtbl1q_u8(lut_roll, vaddq_u8(hi_nib, eq_2f));
                    idx[k] = vaddq_u8(v, roll);
                }
                if vmaxvq_u8(err) != 0 {
                    break;
                }
                let b0 = vorrq_u8(vshlq_n_u8::<2>(idx[0]), vshrq_n_u8::<4>(idx[1]));
                let b1 = vorrq_u8(vshlq_n_u8::<4>(idx[1]), vshrq_n_u8::<2>(idx[2]));
                let b2 = vorrq_u8(vshlq_n_u8::<6>(idx[2]), idx[3]);
                vst3q_u8(dptr.add(di), uint8x16x3_t(b0, b1, b2));
            }
            si += 64;
            di += 48;
        }
        let (ts, td) = super::base64_decode_clean_prefix_scalar(&src[si..], &mut dst[di..]);
        (si + ts, di + td)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_scanners_match_scalar_across_alignments() {
        let mut buf = vec![b'x'; 211];
        for &pos in &[0usize, 1, 7, 15, 16, 31, 32, 63, 64, 129, 210] {
            buf.fill(b'x');
            buf[pos] = b'<';
            for start in 0..=pos {
                assert_eq!(scan_next_lt(&buf, start), pos);
                assert_eq!(scan_byte_swar(&buf, b'<', start), pos);
                assert_eq!(scan_any2(&buf, b'"', b'<', start), pos);
            }
            assert_eq!(scan_next_lt(&buf, pos + 1), buf.len());
            assert_eq!(scan_any2(&buf, b'"', b'<', pos + 1), buf.len());
        }
    }

    #[test]
    fn ascii_lowercase_preserves_utf8_and_matches_std() {
        let mut simd =
            "HTTP/2 Content-Type: TEXT/HTML; CHARSET=UTF-8 — Café 12345 [ABCDEFGHIJKLMNOPQRSTUVWXYZ]!"
                .as_bytes()
                .to_vec();
        let mut expected = simd.clone();
        ascii_to_lowercase_in_place(&mut simd);
        expected.make_ascii_lowercase();
        assert_eq!(simd, expected);
    }

    #[test]
    fn find_subslice_matches_scalar_across_lengths_and_offsets() {
        let mut hay = vec![b'a'; 197];
        hay[13] = b'x';
        hay[77..83].copy_from_slice(b"needle");
        hay[191..197].copy_from_slice(b"tail!!");
        for needle in [
            &b""[..],
            &b"x"[..],
            &b"ne"[..],
            &b"needle"[..],
            &b"tail!!"[..],
            &b"missing"[..],
            &b"aaaaaa"[..],
        ] {
            assert_eq!(
                find_subslice(&hay, needle),
                find_subslice_scalar(&hay, needle),
                "mismatch for needle={needle:?}"
            );
        }
    }

    #[test]
    fn byte_hist_4way_sum_sq_matches_scalar() {
        let data: Vec<u8> = (0..8192)
            .map(|i| ((i * 31 + (i >> 4)) & 0xff) as u8)
            .collect();
        let (hist, sum_sq) = byte_hist_4way_sum_sq(&data);
        let mut expected = [0u16; 256];
        for &b in &data {
            expected[b as usize] += 1;
        }
        let exp_sq: u32 = expected.iter().map(|&c| u32::from(c) * u32::from(c)).sum();
        assert_eq!(hist, expected);
        assert_eq!(sum_sq, exp_sq);
    }

    #[test]
    fn hex_and_base64_simd_match_scalar_across_lengths() {
        for len in 0..=260 {
            let data: Vec<u8> = (0..len).map(|i| ((i * 73 + 19) & 0xff) as u8).collect();
            let mut h_up_simd = vec![0u8; len * 2];
            let mut h_up_sc = vec![0u8; len * 2];
            hex_encode_upper(&data, &mut h_up_simd);
            hex_encode_scalar(&data, &mut h_up_sc, true);
            assert_eq!(h_up_simd, h_up_sc, "hex upper mismatch at len={len}");

            let mut h_lo_simd = vec![0u8; len * 2];
            let mut h_lo_sc = vec![0u8; len * 2];
            hex_encode_lower(&data, &mut h_lo_simd);
            hex_encode_scalar(&data, &mut h_lo_sc, false);
            assert_eq!(h_lo_simd, h_lo_sc, "hex lower mismatch at len={len}");

            let b64_len = len.div_ceil(3) * 4;
            let mut b64_simd = vec![0u8; b64_len];
            let mut b64_sc = vec![0u8; b64_len];
            let n_simd = base64_encode_bytes(&data, &mut b64_simd);
            let n_sc = base64_encode_scalar(&data, &mut b64_sc);
            assert_eq!(n_simd, n_sc, "b64 len mismatch at len={len}");
            assert_eq!(b64_simd, b64_sc, "b64 content mismatch at len={len}");
        }
    }

    #[test]
    fn http_header_split_and_invalid_bytes_match_scalar() {
        let req = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nbody";
        assert_eq!(find_header_split(req), Some((41, 45)));
        let lf = b"HTTP/1.1 200 OK\nX-A: 1\n\nbody";
        assert_eq!(find_header_split(lf), Some((22, 24)));
        assert_eq!(find_header_split(b"incomplete\r\n"), None);

        for len in 0..=96 {
            let clean = vec![b'a'; len];
            assert!(!has_http_invalid_bytes(&clean, true));
            assert!(!has_http_invalid_bytes(&clean, false));
            for &bad_byte in b"\r\n\0AMZ" {
                for pos in [0, len / 2, len.saturating_sub(1)] {
                    if pos >= len {
                        continue;
                    }
                    let mut buf = clean.clone();
                    buf[pos] = bad_byte;
                    for forbid_upper in [false, true] {
                        assert_eq!(
                            has_http_invalid_bytes(&buf, forbid_upper),
                            has_http_invalid_bytes_scalar(&buf, forbid_upper),
                            "mismatch len={len} pos={pos} bad={bad_byte:#x} upper={forbid_upper}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn base64_decode_clean_prefix_exhaustive_bytes_and_roundtrip() {
        for triples in 0..=100 {
            let raw: Vec<u8> = (0..triples * 3)
                .map(|i| ((i * 53 + 7) & 0xff) as u8)
                .collect();
            let mut enc = vec![0u8; triples * 4];
            let n = base64_encode_bytes(&raw, &mut enc);
            assert_eq!(n, triples * 4);
            let mut dec = vec![0u8; triples * 3];
            let (si, di) = base64_decode_clean_prefix(&enc, &mut dec);
            assert_eq!(
                si,
                enc.len(),
                "failed full clean decode at triples={triples}"
            );
            assert_eq!(di, raw.len());
            assert_eq!(dec, raw);
        }

        let base = [b'A'; 64];
        for b in 0u8..=255u8 {
            let is_valid = b.is_ascii_alphanumeric() || b == b'+' || b == b'/';
            for pos in [0usize, 1, 15, 16, 31, 32, 47, 63] {
                let mut input = base;
                input[pos] = b;
                let mut out_simd = [0u8; 48];
                let mut out_sc = [0u8; 48];
                let (si_simd, di_simd) = base64_decode_clean_prefix(&input, &mut out_simd);
                let (si_sc, di_sc) = base64_decode_clean_prefix_scalar(&input, &mut out_sc);
                assert_eq!(
                    (si_simd, di_simd),
                    (si_sc, di_sc),
                    "decode prefix len mismatch for byte={b:#x} valid={is_valid} pos={pos}"
                );
                assert_eq!(&out_simd[..di_simd], &out_sc[..di_sc]);
            }
        }
    }
}

//! # `postie-hw` — Quarantined Runtime-Dispatched CPU SIMD Leaf Crate
//!
//! Isolates all `unsafe` SIMD intrinsics (`AVX2`, `SSSE3`, `SSE2`, `aarch64` `NEON`, portable
//! 64-bit `SWAR`) behind safe slice APIs with cached `OnceLock<CpuCaps>` runtime dispatch so
//! `postie` keeps `#![forbid(unsafe_code)]` and runs with zero `SIGILL` on baseline silicon.

pub mod bytes;
pub mod caps;

pub use bytes::{
    ascii_to_lowercase_in_place, base64_decode_clean_prefix, base64_decode_clean_prefix_scalar,
    base64_encode_bytes, base64_encode_scalar, find_header_split, find_subslice,
    find_subslice_scalar, has_http_invalid_bytes, has_http_invalid_bytes_scalar, hex_encode_lower,
    hex_encode_scalar, hex_encode_upper, scan_any2, scan_byte, scan_byte_swar,
};
pub use caps::{cpu_caps, CpuCaps, CpuTier};

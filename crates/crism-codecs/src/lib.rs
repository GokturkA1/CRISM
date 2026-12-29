#![forbid(unsafe_code)]
//! Pure-Rust compression and delta codecs for `crism` (M1).
//!
//! Specification: `specs_26H2/02_compression_codecs.md`.
//! - [`xpress_plain`] (`0x0003`): decode + encode
//! - [`xpress_huff`] (`0x0104`): decode + encode
//! - [`lzx`] (Codec ID `2`, CAB & WIM framing): decode + encode
//! - [`lzms`] (Codec ID `3`, ESD solid codec): decode + encode
//! - [`delta`] (`PA30` / `PA31`): header + `RIFT` + `compositeFormat` parser (decode-only)

pub mod delta;
pub mod lzms;
pub mod lzx;
pub mod xpress_huff;
pub mod xpress_plain;

/// Returns the crate version string.
#[must_use]
pub const fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

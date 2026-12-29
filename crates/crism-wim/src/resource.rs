//! WIM resource descriptors (`RESHDR_DISK_SHORT`, 24 B), chunked block
//! compression tables, SHA-1 helpers, and codec dispatch.

use crism_codecs::{lzms, lzx, xpress_huff};
use crism_types::{CrismError, Result};
use sha1::{Digest, Sha1};

use crate::header::WimCompression;

/// Size of `RESHDR_DISK_SHORT` on disk.
pub const RESHDR_SIZE: usize = 24;
/// Mask for the 56-bit stored size inside `FlagsAndSize`.
pub const RESHDR_SIZE_MASK: u64 = 0x00FF_FFFF_FFFF_FFFF;

/// Free/deleted resource record.
pub const RES_FLAG_FREE: u8 = 0x01;
/// Image metadata stream resource.
pub const RES_FLAG_METADATA: u8 = 0x02;
/// Compressed chunked resource.
pub const RES_FLAG_COMPRESSED: u8 = 0x04;
/// Spanned resource referencing another part.
pub const RES_FLAG_SPANNED: u8 = 0x08;
/// Solid ESD chunk region resource.
pub const RES_FLAG_SOLID: u8 = 0x10;
/// Invalid upper flag bits (`bFlags & 0xC0 != 0`).
pub const RES_FLAG_INVALID_MASK: u8 = 0xC0;

/// Parsed 24-byte `RESHDR_DISK_SHORT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ResHdr {
    /// Stored (possibly compressed) byte length (56-bit).
    pub size: u64,
    /// Resource flag byte (upper 8 bits of `FlagsAndSize`).
    pub flags: u8,
    /// File offset where the resource starts.
    pub offset: u64,
    /// Uncompressed (original) byte length.
    pub original_size: u64,
}

impl ResHdr {
    /// All-zero empty resource descriptor.
    pub const ZERO: Self = Self {
        size: 0,
        flags: 0,
        offset: 0,
        original_size: 0,
    };

    /// Returns `true` when all descriptor fields are zero.
    #[must_use]
    pub const fn is_zero(self) -> bool {
        self.size == 0 && self.flags == 0 && self.offset == 0 && self.original_size == 0
    }

    /// Returns `true` when the `METADATA` bit is set.
    #[must_use]
    pub const fn is_metadata(self) -> bool {
        (self.flags & RES_FLAG_METADATA) != 0
    }

    /// Returns `true` when the `COMPRESSED` bit is set.
    #[must_use]
    pub const fn is_compressed(self) -> bool {
        (self.flags & RES_FLAG_COMPRESSED) != 0
    }

    /// Returns `true` when the `SOLID` bit is set.
    #[must_use]
    pub const fn is_solid(self) -> bool {
        (self.flags & RES_FLAG_SOLID) != 0
    }

    /// Returns `true` when invalid upper flag bits (`0xC0`) are set.
    #[must_use]
    pub const fn has_invalid_flags(self) -> bool {
        (self.flags & RES_FLAG_INVALID_MASK) != 0
    }

    /// Parses a 24-byte `RESHDR_DISK_SHORT`.
    pub fn from_bytes(buf: &[u8]) -> Result<Self> {
        if buf.len() < RESHDR_SIZE {
            return Err(CrismError::invalid_data(
                "RESHDR_DISK_SHORT",
                format!("truncated descriptor: {} < {RESHDR_SIZE}", buf.len()),
            ));
        }
        let flags_and_size = u64::from_le_bytes([
            buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
        ]);
        let size = flags_and_size & RESHDR_SIZE_MASK;
        let flags = (flags_and_size >> 56) as u8;
        let offset = u64::from_le_bytes([
            buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15],
        ]);
        let original_size = u64::from_le_bytes([
            buf[16], buf[17], buf[18], buf[19], buf[20], buf[21], buf[22], buf[23],
        ]);
        Ok(Self {
            size,
            flags,
            offset,
            original_size,
        })
    }

    /// Serializes this descriptor into exactly 24 bytes.
    #[must_use]
    pub fn to_bytes(self) -> [u8; RESHDR_SIZE] {
        let mut out = [0u8; RESHDR_SIZE];
        let flags_and_size = (self.size & RESHDR_SIZE_MASK) | (u64::from(self.flags) << 56);
        out[0..8].copy_from_slice(&flags_and_size.to_le_bytes());
        out[8..16].copy_from_slice(&self.offset.to_le_bytes());
        out[16..24].copy_from_slice(&self.original_size.to_le_bytes());
        out
    }

    /// Applies the 6 overflow-free bounds checks from `01 §2.3` against `file_len`.
    pub fn validate_bounds(self, file_len: u64, label: &str) -> Result<()> {
        if self.size > file_len {
            return Err(CrismError::invalid_data(
                label,
                format!("size {} exceeds file length {file_len}", self.size),
            ));
        }
        if self.offset > file_len {
            return Err(CrismError::invalid_data(
                label,
                format!("offset {} exceeds file length {file_len}", self.offset),
            ));
        }
        if self.original_size > file_len {
            return Err(CrismError::invalid_data(
                label,
                format!(
                    "original_size {} exceeds file length {file_len}",
                    self.original_size
                ),
            ));
        }
        let end_stored = self
            .offset
            .checked_add(self.size)
            .ok_or_else(|| CrismError::invalid_data(label, "offset + size overflow"))?;
        if end_stored > file_len {
            return Err(CrismError::invalid_data(
                label,
                format!("offset + size ({end_stored}) exceeds file length {file_len}"),
            ));
        }
        let end_orig = self
            .offset
            .checked_add(self.original_size)
            .ok_or_else(|| CrismError::invalid_data(label, "offset + original_size overflow"))?;
        if end_orig > file_len {
            return Err(CrismError::invalid_data(
                label,
                format!("offset + original_size ({end_orig}) exceeds file length {file_len}"),
            ));
        }
        Ok(())
    }
}

/// Computes the 20-byte SHA-1 digest of `data`.
#[must_use]
pub fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut hasher = Sha1::new();
    hasher.update(data);
    let digest = hasher.finalize();
    let mut out = [0u8; 20];
    out.copy_from_slice(&digest);
    out
}

/// Decompresses a single classic (non-solid) WIM resource payload.
pub fn decompress_resource(
    raw_stored: &[u8],
    hdr: ResHdr,
    compression: WimCompression,
    chunk_size: u32,
) -> Result<Vec<u8>> {
    if hdr.original_size == 0 {
        return Ok(Vec::new());
    }
    let orig_len = usize::try_from(hdr.original_size)
        .map_err(|_| CrismError::invalid_data("resource", "original_size exceeds usize"))?;

    if !hdr.is_compressed() || compression == WimCompression::None {
        if raw_stored.len() != orig_len {
            return Err(CrismError::invalid_data(
                "resource",
                format!(
                    "uncompressed size mismatch: stored {} != original {orig_len}",
                    raw_stored.len()
                ),
            ));
        }
        return Ok(raw_stored.to_vec());
    }

    if chunk_size == 0 {
        return Err(CrismError::bad_format(
            "resource",
            "compressed resource has chunk_size == 0",
        ));
    }
    let cs = chunk_size as u64;
    let num_chunks_u64 = hdr
        .original_size
        .checked_add(cs - 1)
        .ok_or_else(|| CrismError::invalid_data("resource", "chunk count overflow"))?
        / cs;
    let num_chunks = usize::try_from(num_chunks_u64)
        .map_err(|_| CrismError::invalid_data("resource", "chunk count exceeds usize"))?;

    let is_u64_table = hdr.original_size > u64::from(u32::MAX);
    let entry_width = if is_u64_table { 8usize } else { 4usize };
    let table_entries = num_chunks.saturating_sub(1);
    let table_bytes = table_entries
        .checked_mul(entry_width)
        .ok_or_else(|| CrismError::invalid_data("resource", "chunk table size overflow"))?;

    if table_bytes > raw_stored.len() {
        return Err(CrismError::invalid_data(
            "resource",
            format!(
                "chunk table ({table_bytes} B) exceeds stored resource ({} B)",
                raw_stored.len()
            ),
        ));
    }

    let data_area = &raw_stored[table_bytes..];
    let mut offsets = Vec::with_capacity(num_chunks + 1);
    offsets.push(0usize);
    for i in 0..table_entries {
        let pos = i * entry_width;
        let off = if is_u64_table {
            let v = u64::from_le_bytes([
                raw_stored[pos],
                raw_stored[pos + 1],
                raw_stored[pos + 2],
                raw_stored[pos + 3],
                raw_stored[pos + 4],
                raw_stored[pos + 5],
                raw_stored[pos + 6],
                raw_stored[pos + 7],
            ]);
            usize::try_from(v)
                .map_err(|_| CrismError::invalid_data("resource", "chunk offset exceeds usize"))?
        } else {
            u32::from_le_bytes([
                raw_stored[pos],
                raw_stored[pos + 1],
                raw_stored[pos + 2],
                raw_stored[pos + 3],
            ]) as usize
        };
        offsets.push(off);
    }
    offsets.push(data_area.len());

    let mut out = Vec::with_capacity(orig_len);
    for i in 0..num_chunks {
        let start = offsets[i];
        let end = offsets[i + 1];
        if start > end || end > data_area.len() {
            return Err(CrismError::invalid_data(
                "resource",
                format!("corrupt chunk offset range [{start}..{end}) at chunk {i}"),
            ));
        }
        let expected_chunk = (orig_len - out.len()).min(chunk_size as usize);
        let chunk_bytes = &data_area[start..end];
        if chunk_bytes.len() == expected_chunk {
            out.extend_from_slice(chunk_bytes);
        } else {
            let decoded = decompress_chunk(chunk_bytes, expected_chunk, compression, chunk_size)?;
            out.extend_from_slice(&decoded);
        }
    }

    if out.len() != orig_len {
        return Err(CrismError::invalid_data(
            "resource",
            format!("decompressed size {} != original {orig_len}", out.len()),
        ));
    }

    Ok(out)
}

/// Compresses a single classic (non-solid) WIM resource payload.
///
/// Returns `(stored_bytes, is_compressed)`. Falls back to uncompressed storage when
/// the chunked output does not shrink the resource.
pub fn compress_resource(
    uncompressed: &[u8],
    compression: WimCompression,
    chunk_size: u32,
) -> Result<(Vec<u8>, bool)> {
    if uncompressed.is_empty() || compression == WimCompression::None || chunk_size == 0 {
        return Ok((uncompressed.to_vec(), false));
    }

    let cs = chunk_size as usize;
    let num_chunks = uncompressed.len().div_ceil(cs);
    let is_u64_table = (uncompressed.len() as u64) > u64::from(u32::MAX);
    let entry_width = if is_u64_table { 8usize } else { 4usize };
    let table_entries = num_chunks.saturating_sub(1);
    let table_bytes = table_entries
        .checked_mul(entry_width)
        .ok_or_else(|| CrismError::invalid_data("resource", "chunk table overflow"))?;

    let mut payload = Vec::with_capacity(uncompressed.len());
    let mut rel_offsets = Vec::with_capacity(table_entries);

    for (idx, chunk) in uncompressed.chunks(cs).enumerate() {
        if idx > 0 {
            rel_offsets.push(payload.len() as u64);
        }
        let compressed = compress_chunk(chunk, compression, chunk_size)?;
        if compressed.len() < chunk.len() {
            payload.extend_from_slice(&compressed);
        } else {
            payload.extend_from_slice(chunk);
        }
    }

    let total_stored = table_bytes.saturating_add(payload.len());
    if total_stored >= uncompressed.len() {
        return Ok((uncompressed.to_vec(), false));
    }

    let mut out = Vec::with_capacity(total_stored);
    for off in rel_offsets {
        if is_u64_table {
            out.extend_from_slice(&off.to_le_bytes());
        } else {
            let off32 = u32::try_from(off)
                .map_err(|_| CrismError::invalid_data("resource", "u32 chunk offset overflow"))?;
            out.extend_from_slice(&off32.to_le_bytes());
        }
    }
    out.extend_from_slice(&payload);
    Ok((out, true))
}

/// Decompresses a single codec chunk.
pub fn decompress_chunk(
    src: &[u8],
    expected_len: usize,
    compression: WimCompression,
    chunk_size: u32,
) -> Result<Vec<u8>> {
    match compression {
        WimCompression::None => Ok(src.to_vec()),
        // Verified against live Windows 11 26H2 (`ERRATA_26H2.md #13`):
        // DISM /Compress:fast (dwFlags=0x20082) uses XPRESS Huffman (0x0104),
        // NOT XPRESS Plain (0x0003). `crism-codecs::xpress_plain` remains for FFU.
        WimCompression::Xpress | WimCompression::XpressHuff => {
            xpress_huff::decompress(src, expected_len)
        }
        WimCompression::Lzx => {
            let win = (chunk_size as usize).clamp(0x1000, 0x10000);
            let win = if win.is_power_of_two() {
                win
            } else {
                lzx::WIM_WINDOW_SIZE
            };
            lzx::decompress(src, expected_len, win, lzx::LzxFraming::Wim)
        }
        WimCompression::Lzms => lzms::decompress(src, expected_len),
    }
}

/// Compresses a single codec chunk.
pub fn compress_chunk(src: &[u8], compression: WimCompression, chunk_size: u32) -> Result<Vec<u8>> {
    match compression {
        WimCompression::None => Ok(src.to_vec()),
        // Emit DISM-compatible XPRESS Huffman (0x0104) for WIM `fast` compression (#13).
        WimCompression::Xpress | WimCompression::XpressHuff => xpress_huff::compress(src),
        WimCompression::Lzx => {
            let win = (chunk_size as usize).clamp(0x1000, 0x10000);
            let win = if win.is_power_of_two() {
                win
            } else {
                lzx::WIM_WINDOW_SIZE
            };
            lzx::compress(
                src,
                lzx::LzxOptions {
                    framing: lzx::LzxFraming::Wim,
                    window_size: win,
                    enable_e8: true,
                },
            )
        }
        WimCompression::Lzms => lzms::compress(src),
    }
}

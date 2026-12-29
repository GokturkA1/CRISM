//! Solid ESD chunk region (`ALT_CHUNK_HEADER`, 16 bytes) reader, writer,
//! and bounded-memory LRU chunk cache.

use std::collections::{HashMap, VecDeque};

use crism_types::{CrismError, Result};

use crate::header::WimCompression;
use crate::resource::{compress_chunk, decompress_chunk};

/// Size of `ALT_CHUNK_HEADER` on disk (`0x10` = 16 bytes).
pub const ALT_CHUNK_HEADER_SIZE: usize = 16;
/// Default solid chunk LRU cache budget (`256 MiB`).
pub const DEFAULT_SOLID_CACHE_BYTES: usize = 256 * 1024 * 1024;
/// Solid LZMS compression format code.
pub const SOLID_FORMAT_LZMS: u32 = 3;

/// Parsed 16-byte `ALT_CHUNK_HEADER` at the start of a solid ESD resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AltChunkHeader {
    /// Total uncompressed byte length of the solid region (`+0x00`).
    pub uncompressed_size: u64,
    /// Fixed chunk size in bytes (`+0x08`, must be non-zero).
    pub chunk_size: u32,
    /// Compression format ID (`+0x0C`, `3` = LZMS).
    pub compression_format: u32,
}

impl AltChunkHeader {
    /// Parses and validates an `ALT_CHUNK_HEADER` against `region_len`.
    pub fn parse(region_bytes: &[u8]) -> Result<(Self, Vec<u32>, usize)> {
        if region_bytes.len() < ALT_CHUNK_HEADER_SIZE {
            return Err(CrismError::invalid_data(
                "ALT_CHUNK_HEADER",
                format!(
                    "solid region too short: {} < {ALT_CHUNK_HEADER_SIZE}",
                    region_bytes.len()
                ),
            ));
        }

        let uncompressed_size = u64::from_le_bytes([
            region_bytes[0],
            region_bytes[1],
            region_bytes[2],
            region_bytes[3],
            region_bytes[4],
            region_bytes[5],
            region_bytes[6],
            region_bytes[7],
        ]);
        let chunk_size = u32::from_le_bytes([
            region_bytes[8],
            region_bytes[9],
            region_bytes[10],
            region_bytes[11],
        ]);
        let compression_format = u32::from_le_bytes([
            region_bytes[12],
            region_bytes[13],
            region_bytes[14],
            region_bytes[15],
        ]);

        if chunk_size == 0 {
            return Err(CrismError::invalid_data(
                "ALT_CHUNK_HEADER",
                "ChunkSize cannot be 0",
            ));
        }

        let cs = u64::from(chunk_size);
        let num_chunks_u64 = uncompressed_size
            .checked_add(cs - 1)
            .ok_or_else(|| CrismError::invalid_data("ALT_CHUNK_HEADER", "chunk count overflow"))?
            / cs;

        // Verified overflow rules (`01 §7.2`): num_chunks * 8 < 2^32.
        let _check_8 = u32::try_from(num_chunks_u64)
            .ok()
            .and_then(|n| n.checked_mul(8))
            .ok_or_else(|| {
                CrismError::invalid_data(
                    "ALT_CHUNK_HEADER",
                    "num_chunks * 8 overflows u32 (0x80070216)",
                )
            })?;

        let num_chunks = num_chunks_u64 as usize;
        let table_bytes = num_chunks
            .checked_mul(4)
            .ok_or_else(|| CrismError::invalid_data("ALT_CHUNK_HEADER", "table bytes overflow"))?;
        let data_start = ALT_CHUNK_HEADER_SIZE
            .checked_add(table_bytes)
            .ok_or_else(|| CrismError::invalid_data("ALT_CHUNK_HEADER", "data_start overflow"))?;
        if data_start > region_bytes.len() {
            return Err(CrismError::invalid_data(
                "ALT_CHUNK_HEADER",
                format!(
                    "chunk size table ({table_bytes} B) exceeds region ({} B)",
                    region_bytes.len().saturating_sub(ALT_CHUNK_HEADER_SIZE)
                ),
            ));
        }

        let mut chunk_sizes = Vec::with_capacity(num_chunks);
        for i in 0..num_chunks {
            let off = ALT_CHUNK_HEADER_SIZE + i * 4;
            let sz = u32::from_le_bytes([
                region_bytes[off],
                region_bytes[off + 1],
                region_bytes[off + 2],
                region_bytes[off + 3],
            ]);
            chunk_sizes.push(sz);
        }

        Ok((
            Self {
                uncompressed_size,
                chunk_size,
                compression_format,
            },
            chunk_sizes,
            data_start,
        ))
    }
}

/// Bounded-byte LRU cache for decompressed solid ESD chunks.
#[derive(Debug)]
struct ChunkLruCache {
    max_bytes: usize,
    used_bytes: usize,
    order: VecDeque<usize>,
    entries: HashMap<usize, Vec<u8>>,
}

impl ChunkLruCache {
    fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            used_bytes: 0,
            order: VecDeque::new(),
            entries: HashMap::new(),
        }
    }

    fn get(&mut self, key: usize) -> Option<&[u8]> {
        if self.entries.contains_key(&key) {
            self.order.retain(|&k| k != key);
            self.order.push_back(key);
            self.entries.get(&key).map(Vec::as_slice)
        } else {
            None
        }
    }

    fn insert(&mut self, key: usize, data: Vec<u8>) {
        if data.len() > self.max_bytes {
            return;
        }
        if let Some(old) = self.entries.remove(&key) {
            self.used_bytes = self.used_bytes.saturating_sub(old.len());
            self.order.retain(|&k| k != key);
        }
        while self.used_bytes.saturating_add(data.len()) > self.max_bytes {
            let Some(evict) = self.order.pop_front() else {
                break;
            };
            if let Some(old) = self.entries.remove(&evict) {
                self.used_bytes = self.used_bytes.saturating_sub(old.len());
            }
        }
        self.used_bytes = self.used_bytes.saturating_add(data.len());
        self.order.push_back(key);
        self.entries.insert(key, data);
    }
}

/// Random-access reader over a single solid ESD chunk region with LRU chunk caching.
#[derive(Debug)]
pub struct SolidRegionReader {
    /// Parsed solid header.
    pub header: AltChunkHeader,
    chunk_offsets: Vec<(usize, usize)>,
    raw_region: Vec<u8>,
    cache: ChunkLruCache,
}

impl SolidRegionReader {
    /// Constructs a new reader over `raw_region` with a bounded LRU cache budget.
    pub fn new(raw_region: Vec<u8>, cache_budget_bytes: usize) -> Result<Self> {
        let (header, sizes, data_start) = AltChunkHeader::parse(&raw_region)?;
        let mut cursor = data_start;
        let mut chunk_offsets = Vec::with_capacity(sizes.len());
        for (idx, sz) in sizes.into_iter().enumerate() {
            let end = cursor
                .checked_add(sz as usize)
                .ok_or_else(|| CrismError::invalid_data("solid_region", "chunk offset overflow"))?;
            if end > raw_region.len() {
                return Err(CrismError::invalid_data(
                    "solid_region",
                    format!(
                        "chunk {idx} range [{cursor}..{end}) exceeds region size {}",
                        raw_region.len()
                    ),
                ));
            }
            chunk_offsets.push((cursor, end));
            cursor = end;
        }
        Ok(Self {
            header,
            chunk_offsets,
            raw_region,
            cache: ChunkLruCache::new(cache_budget_bytes),
        })
    }

    /// Reads `len` logical uncompressed bytes starting at `offset` (seamlessly spanning chunks).
    pub fn read_range(&mut self, offset: u64, len: u64) -> Result<Vec<u8>> {
        let end = offset
            .checked_add(len)
            .ok_or_else(|| CrismError::invalid_data("solid_region", "read range overflow"))?;
        if end > self.header.uncompressed_size {
            return Err(CrismError::invalid_data(
                "solid_region",
                format!(
                    "read range [{offset}..{end}) exceeds uncompressed size {}",
                    self.header.uncompressed_size
                ),
            ));
        }

        let total_len = usize::try_from(len)
            .map_err(|_| CrismError::invalid_data("solid_region", "read len exceeds usize"))?;
        let mut out = Vec::with_capacity(total_len);
        let cs = u64::from(self.header.chunk_size);
        let mut cur = offset;
        let mut rem = len;

        while rem > 0 {
            let chunk_idx = (cur / cs) as usize;
            let in_chunk = (cur % cs) as usize;
            let chunk_data = self.decode_chunk(chunk_idx)?;
            let avail = chunk_data.len().saturating_sub(in_chunk);
            let take = avail.min(rem as usize);
            if take == 0 {
                return Err(CrismError::invalid_data(
                    "solid_region",
                    format!("unexpected empty solid chunk {chunk_idx}"),
                ));
            }
            out.extend_from_slice(&chunk_data[in_chunk..in_chunk + take]);
            cur = cur.saturating_add(take as u64);
            rem = rem.saturating_sub(take as u64);
        }

        Ok(out)
    }

    fn decode_chunk(&mut self, idx: usize) -> Result<&[u8]> {
        if self.cache.entries.contains_key(&idx) {
            return self.cache.get(idx).ok_or_else(|| {
                CrismError::invalid_data("solid_region", "solid LRU cache lookup failed")
            });
        }

        let &(start, end) = self.chunk_offsets.get(idx).ok_or_else(|| {
            CrismError::invalid_data("solid_region", format!("chunk index {idx} out of bounds"))
        })?;
        let cs = u64::from(self.header.chunk_size);
        let logical_start = (idx as u64).saturating_mul(cs);
        let expected_len = self
            .header
            .uncompressed_size
            .saturating_sub(logical_start)
            .min(cs) as usize;

        let comp_bytes = &self.raw_region[start..end];
        let decoded = if comp_bytes.len() == expected_len {
            comp_bytes.to_vec()
        } else {
            let codec = match self.header.compression_format {
                0 => WimCompression::None,
                1 => WimCompression::Xpress,
                2 => WimCompression::Lzx,
                3 => WimCompression::Lzms,
                7 => WimCompression::XpressHuff,
                other => {
                    return Err(CrismError::unsupported_compression(format!(
                        "unsupported solid chunk format {other}"
                    )));
                }
            };
            decompress_chunk(comp_bytes, expected_len, codec, self.header.chunk_size)?
        };

        self.cache.insert(idx, decoded);
        self.cache.get(idx).ok_or_else(|| {
            CrismError::invalid_data("solid_region", "chunk exceeds LRU cache budget")
        })
    }
}

/// Encodes a contiguous logical byte stream into a solid ESD chunk region using `LZMS`.
pub fn encode_solid_region(uncompressed: &[u8], chunk_size: u32) -> Result<Vec<u8>> {
    if chunk_size == 0 {
        return Err(CrismError::invalid_data(
            "ALT_CHUNK_HEADER",
            "solid chunk_size cannot be 0",
        ));
    }

    let cs = chunk_size as usize;
    let num_chunks = if uncompressed.is_empty() {
        0usize
    } else {
        uncompressed.len().div_ceil(cs)
    };

    let mut sizes = Vec::with_capacity(num_chunks);
    let mut payloads = Vec::with_capacity(num_chunks);
    for chunk in uncompressed.chunks(cs) {
        let compressed = compress_chunk(chunk, WimCompression::Lzms, chunk_size)?;
        let stored = if compressed.len() < chunk.len() {
            compressed
        } else {
            chunk.to_vec()
        };
        let sz = u32::try_from(stored.len())
            .map_err(|_| CrismError::invalid_data("solid_region", "chunk size exceeds u32"))?;
        sizes.push(sz);
        payloads.push(stored);
    }

    let total_payload: usize = payloads.iter().map(Vec::len).sum();
    let mut out = Vec::with_capacity(ALT_CHUNK_HEADER_SIZE + num_chunks * 4 + total_payload);
    out.extend_from_slice(&(uncompressed.len() as u64).to_le_bytes());
    out.extend_from_slice(&chunk_size.to_le_bytes());
    out.extend_from_slice(&SOLID_FORMAT_LZMS.to_le_bytes());
    for sz in sizes {
        out.extend_from_slice(&sz.to_le_bytes());
    }
    for p in payloads {
        out.extend_from_slice(&p);
    }
    Ok(out)
}

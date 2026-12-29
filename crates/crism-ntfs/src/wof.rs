//! WOF / WIMBoot / CompactOS constants, `:WofCompressedData` chunk table codec,
//! and atomic `WimOverlay.dat` (`"WoCf"`) persistence (`03 §2`).

use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

use crism_codecs::{lzx, xpress_huff};
use crism_types::{CrismError, Result};

// Verified WOF FSCTL codes (`03 §2.1`).
/// Binds WOF external backing metadata to a file.
pub const FSCTL_SET_EXTERNAL_BACKING: u32 = 0x0009_030C;
/// Queries WOF external backing metadata for a file.
pub const FSCTL_GET_EXTERNAL_BACKING: u32 = 0x0009_0310;
/// Hydrates a file and removes WOF external backing.
pub const FSCTL_DELETE_EXTERNAL_BACKING: u32 = 0x0009_0314;
/// Enumerates WOF-backed files on a volume.
pub const FSCTL_ENUM_EXTERNAL_BACKING: u32 = 0x0009_0318;
/// Queries the WOF provider version (`(Version=1, Provider=2)`).
pub const FSCTL_GET_WOF_VERSION: u32 = 0x0009_0368;
/// Registers a WIM overlay source on a volume.
pub const FSCTL_ADD_OVERLAY: u32 = 0x0009_8330;
/// Removes a WIM overlay source from a volume.
pub const FSCTL_REMOVE_OVERLAY: u32 = 0x0009_8334;
/// Updates the backing file path of a registered WIM overlay.
pub const FSCTL_UPDATE_OVERLAY: u32 = 0x0009_8338;

/// `ERROR_COMPRESSION_NOT_BENEFICIAL` (non-fatal skip during CompactOS apply).
pub const ERROR_COMPRESSION_NOT_BENEFICIAL: u32 = 0x8007_0158;
/// Alternate NTSTATUS equivalent for non-beneficial compression.
pub const STATUS_COMPRESSION_NOT_BENEFICIAL: u32 = 0xC000_046F;

/// `WOF_PROVIDER_WIM` provider ID.
pub const WOF_PROVIDER_WIM: u32 = 1;
/// `WOF_PROVIDER_FILE` (CompactOS) provider ID.
pub const WOF_PROVIDER_FILE: u32 = 2;

/// `WimOverlay.dat` magic (`"WoCf"` LE).
pub const WIM_OVERLAY_MAGIC: u32 = 0x6643_6F57;
/// `WimOverlay.dat` format version.
pub const WIM_OVERLAY_VERSION: u32 = 1;
/// Minimum valid `WimOverlay.dat` size (header only).
pub const WIM_OVERLAY_MIN_SIZE: usize = 24;
/// Maximum valid `WimOverlay.dat` size (`2 MiB`).
pub const WIM_OVERLAY_MAX_SIZE: usize = 2 * 1024 * 1024;
/// Minimum entry stride in `WimOverlay.dat`.
pub const WIM_OVERLAY_MIN_ENTRY_SIZE: u32 = 0x28;
/// Maximum entry count in `WimOverlay.dat`.
pub const WIM_OVERLAY_MAX_ENTRIES: u32 = 0x100;

/// CompactOS (`WOF_PROVIDER_FILE`) compression algorithms (`03 §2.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum WofAlgorithm {
    /// `XPRESS4K` (`0`, 4 KiB chunk — default balanced mode).
    Xpress4k = 0,
    /// `LZX` (`1`, 32 KiB chunk — highest ratio).
    Lzx = 1,
    /// `XPRESS8K` (`2`, 8 KiB chunk).
    Xpress8k = 2,
    /// `XPRESS16K` (`3`, 16 KiB chunk).
    Xpress16k = 3,
}

impl WofAlgorithm {
    /// Parses a numeric `FILE_PROVIDER_COMPRESSION_*` identifier.
    pub fn from_u32(val: u32) -> Result<Self> {
        match val {
            0 => Ok(Self::Xpress4k),
            1 => Ok(Self::Lzx),
            2 => Ok(Self::Xpress8k),
            3 => Ok(Self::Xpress16k),
            other => Err(CrismError::unsupported_compression(format!(
                "unknown WOF algorithm id {other}"
            ))),
        }
    }

    /// Returns the chunk size in bytes for this algorithm.
    #[must_use]
    pub const fn chunk_size(self) -> usize {
        match self {
            Self::Xpress4k => 0x1000,
            Self::Xpress8k => 0x2000,
            Self::Xpress16k => 0x4000,
            Self::Lzx => 0x8000,
        }
    }
}

/// Encodes `uncompressed` into the `:WofCompressedData` stream format (`03 §2.3`).
///
/// - When `num_chunks == 1`, no offset table precedes the single compressed/raw chunk.
/// - When `uncompressed.len() <= u32::MAX`, `num_chunks - 1` `u32 LE` relative offsets are written.
/// - When `uncompressed.len() > u32::MAX`, `num_chunks - 1` `u64 LE` relative offsets are written.
/// - If the resulting stream is not smaller than `uncompressed`, returns `Ok(None)`
///   (matching `ERROR_COMPRESSION_NOT_BENEFICIAL`).
pub fn encode_wof_compressed_data(
    uncompressed: &[u8],
    algorithm: WofAlgorithm,
) -> Result<Option<Vec<u8>>> {
    if uncompressed.is_empty() {
        return Ok(None);
    }

    let cs = algorithm.chunk_size();
    let num_chunks = uncompressed.len().div_ceil(cs);
    let is_u64 = (uncompressed.len() as u64) > u64::from(u32::MAX);
    let table_entries = num_chunks.saturating_sub(1);
    let entry_width = if is_u64 { 8usize } else { 4usize };
    let table_bytes = table_entries
        .checked_mul(entry_width)
        .ok_or_else(|| CrismError::invalid_data("wof", "chunk table size overflow"))?;

    let mut payload = Vec::with_capacity(uncompressed.len());
    let mut offsets = Vec::with_capacity(table_entries);

    for (idx, chunk) in uncompressed.chunks(cs).enumerate() {
        if idx > 0 {
            offsets.push(payload.len() as u64);
        }
        let comp = match algorithm {
            WofAlgorithm::Xpress4k | WofAlgorithm::Xpress8k | WofAlgorithm::Xpress16k => {
                xpress_huff::compress(chunk)?
            }
            WofAlgorithm::Lzx => lzx::compress(chunk, lzx::LzxOptions::wim())?,
        };
        if comp.len() < chunk.len() {
            payload.extend_from_slice(&comp);
        } else {
            payload.extend_from_slice(chunk);
        }
    }

    let total = table_bytes.saturating_add(payload.len());
    if total >= uncompressed.len() {
        return Ok(None);
    }

    let mut out = Vec::with_capacity(total);
    if num_chunks > 1 {
        for off in offsets {
            if is_u64 {
                out.extend_from_slice(&off.to_le_bytes());
            } else {
                out.extend_from_slice(&(off as u32).to_le_bytes());
            }
        }
    }
    out.extend_from_slice(&payload);
    Ok(Some(out))
}

/// Decodes a `:WofCompressedData` stream back into exactly `uncompressed_size` bytes,
/// enforcing monotonic offsets and `chunk_stored_len <= chunk_size`.
pub fn decode_wof_compressed_data(
    stream: &[u8],
    uncompressed_size: u64,
    algorithm: WofAlgorithm,
) -> Result<Vec<u8>> {
    if uncompressed_size == 0 {
        return Ok(Vec::new());
    }
    let orig_len = usize::try_from(uncompressed_size)
        .map_err(|_| CrismError::invalid_data("wof", "uncompressed_size exceeds usize"))?;
    let cs = algorithm.chunk_size();
    let cs_u64 = cs as u64;
    let num_chunks_u64 = uncompressed_size
        .checked_add(cs_u64 - 1)
        .ok_or_else(|| CrismError::invalid_data("wof", "chunk count overflow"))?
        / cs_u64;
    let num_chunks = usize::try_from(num_chunks_u64)
        .map_err(|_| CrismError::invalid_data("wof", "chunk count exceeds usize"))?;

    let is_u64 = uncompressed_size > u64::from(u32::MAX);
    let entry_width = if is_u64 { 8usize } else { 4usize };
    let table_entries = num_chunks.saturating_sub(1);
    let table_bytes = table_entries
        .checked_mul(entry_width)
        .ok_or_else(|| CrismError::invalid_data("wof", "table size overflow"))?;

    if table_bytes > stream.len() {
        return Err(CrismError::invalid_data(
            "wof",
            "chunk offset table exceeds stream length",
        ));
    }

    let data_area = &stream[table_bytes..];
    let mut offsets = Vec::with_capacity(num_chunks + 1);
    offsets.push(0usize);
    for i in 0..table_entries {
        let p = i * entry_width;
        let off = if is_u64 {
            let v = u64::from_le_bytes([
                stream[p],
                stream[p + 1],
                stream[p + 2],
                stream[p + 3],
                stream[p + 4],
                stream[p + 5],
                stream[p + 6],
                stream[p + 7],
            ]);
            usize::try_from(v)
                .map_err(|_| CrismError::invalid_data("wof", "u64 chunk offset overflow"))?
        } else {
            u32::from_le_bytes([stream[p], stream[p + 1], stream[p + 2], stream[p + 3]]) as usize
        };
        let prev = *offsets.last().unwrap_or(&0);
        if off < prev || off > data_area.len() {
            return Err(CrismError::invalid_data(
                "wof",
                format!("non-monotonic or out-of-bounds WOF chunk offset {off} (prev {prev})"),
            ));
        }
        offsets.push(off);
    }
    offsets.push(data_area.len());

    let mut out = Vec::with_capacity(orig_len);
    for i in 0..num_chunks {
        let start = offsets[i];
        let end = offsets[i + 1];
        if end < start {
            return Err(CrismError::invalid_data(
                "wof",
                "non-monotonic final WOF chunk offset",
            ));
        }
        let stored_len = end - start;
        if stored_len > cs {
            return Err(CrismError::invalid_data(
                "wof",
                format!("WOF chunk {i} size {stored_len} exceeds chunk_size {cs} (0xC000A2A7)"),
            ));
        }
        let expected_chunk = (orig_len - out.len()).min(cs);
        let chunk_bytes = &data_area[start..end];
        if chunk_bytes.len() == expected_chunk {
            out.extend_from_slice(chunk_bytes);
        } else {
            let decoded = match algorithm {
                WofAlgorithm::Xpress4k | WofAlgorithm::Xpress8k | WofAlgorithm::Xpress16k => {
                    xpress_huff::decompress(chunk_bytes, expected_chunk)?
                }
                WofAlgorithm::Lzx => {
                    lzx::decompress(chunk_bytes, expected_chunk, cs, lzx::LzxFraming::Wim)?
                }
            };
            out.extend_from_slice(&decoded);
        }
    }

    Ok(out)
}

/// Entry inside `WimOverlay.dat` (`"WoCf"`, `03 §2.2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WimOverlayEntry {
    /// 64-bit overlay data source identifier.
    pub data_source_id: u64,
    /// Raw opaque entry metadata blob (minimum `0x0C` bytes).
    pub data: Vec<u8>,
}

/// Parsed `WimOverlay.dat` (`"WoCf"`) table.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WimOverlayTable {
    /// Overlay entries (`<= 256`).
    pub entries: Vec<WimOverlayEntry>,
}

impl WimOverlayTable {
    /// Parses and validates a `WimOverlay.dat` buffer (`24..=2 MiB`).
    ///
    /// Note: applies the corrected bounds invariant `DataOffset + DataLength <= file_len`
    /// and `DataLength >= 0x0C` (avoiding the inverted inequality typo in `03 §2.2`).
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < WIM_OVERLAY_MIN_SIZE || bytes.len() > WIM_OVERLAY_MAX_SIZE {
            return Err(CrismError::invalid_data(
                "WimOverlay.dat",
                format!(
                    "file size {} outside valid range {WIM_OVERLAY_MIN_SIZE}..={WIM_OVERLAY_MAX_SIZE}",
                    bytes.len()
                ),
            ));
        }

        let magic = read_u32_le(bytes, 0x00);
        if magic != WIM_OVERLAY_MAGIC {
            return Err(CrismError::bad_format(
                "WimOverlay.dat",
                format!("invalid magic 0x{magic:08X} (expected 'WoCf')"),
            ));
        }
        let version = read_u32_le(bytes, 0x04);
        if version != WIM_OVERLAY_VERSION {
            return Err(CrismError::bad_format(
                "WimOverlay.dat",
                format!("unsupported version {version} (expected {WIM_OVERLAY_VERSION})"),
            ));
        }
        let entry_size = read_u32_le(bytes, 0x08);
        if entry_size < WIM_OVERLAY_MIN_ENTRY_SIZE {
            return Err(CrismError::invalid_data(
                "WimOverlay.dat",
                format!("EntrySize 0x{entry_size:X} < 0x{WIM_OVERLAY_MIN_ENTRY_SIZE:X}"),
            ));
        }
        let entry_count = read_u32_le(bytes, 0x0C);
        if entry_count > WIM_OVERLAY_MAX_ENTRIES {
            return Err(CrismError::invalid_data(
                "WimOverlay.dat",
                format!("EntryCount {entry_count} > {WIM_OVERLAY_MAX_ENTRIES}"),
            ));
        }

        let table_bytes = (entry_count as usize)
            .checked_mul(entry_size as usize)
            .ok_or_else(|| CrismError::invalid_data("WimOverlay.dat", "entry table overflow"))?;
        let table_end = WIM_OVERLAY_MIN_SIZE
            .checked_add(table_bytes)
            .ok_or_else(|| CrismError::invalid_data("WimOverlay.dat", "table end overflow"))?;
        if table_end > bytes.len() {
            return Err(CrismError::invalid_data(
                "WimOverlay.dat",
                "entry table exceeds file length",
            ));
        }

        let mut entries = Vec::with_capacity(entry_count as usize);
        for i in 0..(entry_count as usize) {
            let off = WIM_OVERLAY_MIN_SIZE + i * (entry_size as usize);
            let data_source_id = u64::from_le_bytes([
                bytes[off],
                bytes[off + 1],
                bytes[off + 2],
                bytes[off + 3],
                bytes[off + 4],
                bytes[off + 5],
                bytes[off + 6],
                bytes[off + 7],
            ]);
            let data_offset = read_u32_le(bytes, off + 0x08) as usize;
            let data_length = read_u32_le(bytes, off + 0x0C) as usize;
            if data_length < 0x0C {
                return Err(CrismError::invalid_data(
                    "WimOverlay.dat",
                    format!("entry {i} DataLength 0x{data_length:X} < 0x0C"),
                ));
            }
            let blob_end = data_offset.checked_add(data_length).ok_or_else(|| {
                CrismError::invalid_data("WimOverlay.dat", "blob offset overflow")
            })?;
            if blob_end > bytes.len() {
                return Err(CrismError::invalid_data(
                    "WimOverlay.dat",
                    format!(
                        "entry {i} blob [{data_offset}..{blob_end}) exceeds file length {}",
                        bytes.len()
                    ),
                ));
            }
            entries.push(WimOverlayEntry {
                data_source_id,
                data: bytes[data_offset..blob_end].to_vec(),
            });
        }

        Ok(Self { entries })
    }

    /// Serializes this overlay table to the canonical `"WoCf"` v1 binary layout.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        if self.entries.len() > WIM_OVERLAY_MAX_ENTRIES as usize {
            return Err(CrismError::invalid_data(
                "WimOverlay.dat",
                format!(
                    "entry count {} exceeds {WIM_OVERLAY_MAX_ENTRIES}",
                    self.entries.len()
                ),
            ));
        }

        let entry_size = WIM_OVERLAY_MIN_ENTRY_SIZE as usize;
        let header_and_table = WIM_OVERLAY_MIN_SIZE + self.entries.len() * entry_size;
        let mut blob_area = Vec::new();
        let mut out = vec![0u8; header_and_table];

        out[0x00..0x04].copy_from_slice(&WIM_OVERLAY_MAGIC.to_le_bytes());
        out[0x04..0x08].copy_from_slice(&WIM_OVERLAY_VERSION.to_le_bytes());
        out[0x08..0x0C].copy_from_slice(&WIM_OVERLAY_MIN_ENTRY_SIZE.to_le_bytes());
        out[0x0C..0x10].copy_from_slice(&(self.entries.len() as u32).to_le_bytes());

        for (i, entry) in self.entries.iter().enumerate() {
            if entry.data.len() < 0x0C {
                return Err(CrismError::invalid_data(
                    "WimOverlay.dat",
                    format!("entry {i} DataLength {} < 0x0C", entry.data.len()),
                ));
            }
            let data_offset = (header_and_table + blob_area.len()) as u32;
            let data_length = entry.data.len() as u32;
            blob_area.extend_from_slice(&entry.data);

            let off = WIM_OVERLAY_MIN_SIZE + i * entry_size;
            out[off..off + 8].copy_from_slice(&entry.data_source_id.to_le_bytes());
            out[off + 0x08..off + 0x0C].copy_from_slice(&data_offset.to_le_bytes());
            out[off + 0x0C..off + 0x10].copy_from_slice(&data_length.to_le_bytes());
        }

        out.extend_from_slice(&blob_area);
        if out.len() > WIM_OVERLAY_MAX_SIZE {
            return Err(CrismError::invalid_data(
                "WimOverlay.dat",
                format!("serialized table {} exceeds 2 MiB", out.len()),
            ));
        }
        Ok(out)
    }
}

/// Manages atomic `.new` → `.dat` → `.backup` persistence of `WimOverlay.dat`.
#[derive(Debug, Clone)]
pub struct WimOverlayStore;

impl WimOverlayStore {
    /// Atomically persists `table` under `dir` using the verified sequence:
    /// write/flush/sync `WimOverlay.new` → replace `WimOverlay.dat` → update `WimOverlay.backup`.
    pub fn write_atomic(dir: &Path, table: &WimOverlayTable) -> Result<()> {
        fs::create_dir_all(dir)?;
        let bytes = table.to_bytes()?;
        let new_path = dir.join("WimOverlay.new");
        let dat_path = dir.join("WimOverlay.dat");
        let bak_path = dir.join("WimOverlay.backup");

        {
            let mut f = File::create(&new_path)?;
            f.write_all(&bytes)?;
            f.flush()?;
            f.sync_all()?;
        }

        fs::rename(&new_path, &dat_path)?;
        {
            let mut bak = File::create(&bak_path)?;
            bak.write_all(&bytes)?;
            bak.flush()?;
            bak.sync_all()?;
        }
        Ok(())
    }

    /// Loads `WimOverlay.dat` from `dir`.
    pub fn read(dir: &Path) -> Result<WimOverlayTable> {
        let dat_path = dir.join("WimOverlay.dat");
        if !dat_path.exists() {
            return Err(CrismError::file_not_found(dat_path.display()));
        }
        let bytes = fs::read(&dat_path)?;
        WimOverlayTable::parse(&bytes)
    }
}

/// Pure-Rust serializer for `FSCTL_ADD_OVERLAY` input payload (`ntfs-windows` feature).
///
/// **Note (`[DOĞRULANMADI]`):** `03 §2.1` records `FileNameOffset = 0x10` (relative to
/// offset `+0x08`, yielding `0x18` from buffer start). Real Win32 `DeviceIoControl`
/// bridging is deferred to avoid `unsafe` FFI in `crism-ntfs`.
#[cfg(feature = "ntfs-windows")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddOverlayInput {
    /// 1-based WIM image index.
    pub image_index: u32,
    /// Normalized final path string (`UTF-16LE` encoded on serialization).
    pub file_name: String,
}

#[cfg(feature = "ntfs-windows")]
impl AddOverlayInput {
    /// Serializes this struct into the `FSCTL_ADD_OVERLAY` input buffer layout.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let utf16: Vec<u16> = self.file_name.encode_utf16().collect();
        let name_len = (utf16.len() * 2) as u32;
        let mut out = Vec::with_capacity(0x18 + utf16.len() * 2);
        out.extend_from_slice(&1u32.to_le_bytes()); // WofVersion = 1
        out.extend_from_slice(&WOF_PROVIDER_WIM.to_le_bytes()); // Provider = 1
        out.extend_from_slice(&0u32.to_le_bytes()); // Flags = 0
        out.extend_from_slice(&self.image_index.to_le_bytes());
        out.extend_from_slice(&0x10u32.to_le_bytes()); // FileNameOffset (relative base)
        out.extend_from_slice(&name_len.to_le_bytes());
        for cu in utf16 {
            out.extend_from_slice(&cu.to_le_bytes());
        }
        out
    }
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

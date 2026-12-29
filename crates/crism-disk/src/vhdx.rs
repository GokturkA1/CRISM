//! VHDX (v2) reader, writer, CRC-32C validator, differencing merger, and
//! recovery log replayer.
//!
//! Reference: `specs_26H2/04_ffu_vhd.md` §2.2.
//! All multi-byte fields are **Little-Endian (LE)** and 1 MiB aligned.

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use crism_types::{BlockDevice, CrismError, Guid, Result};

use crate::crc32c::{crc32c, crc32c_with_zeroed_range};

/// File Type Identifier signature (`"vhdxfile"`).
pub const VHDX_FILE_SIG: &[u8; 8] = b"vhdxfile";
/// Header signature (`"head"` = `0x6461_6568`).
pub const VHDX_HEAD_SIG: u32 = 0x6461_6568;
/// Region table signature (`"regi"` = `0x6967_6572`).
pub const VHDX_REGI_SIG: u32 = 0x6967_6572;
/// Metadata table signature (`"metadata"`).
pub const VHDX_META_SIG: &[u8; 8] = b"metadata";
/// Log entry signature (`"loge"` = `0x6567_6F6C`).
pub const VHDX_LOGE_SIG: u32 = 0x6567_6F6C;
/// Log zero descriptor signature (`"zero"` = `0x6F72_657A`).
pub const VHDX_ZERO_SIG: u32 = 0x6F72_657A;
/// Log data descriptor signature (`"desc"` = `0x6373_6564`).
pub const VHDX_DESC_SIG: u32 = 0x6373_6564;
/// Log data sector signature (`"data"` = `0x6174_6164`).
pub const VHDX_DATA_SIG: u32 = 0x6174_6164;

/// Fixed offset of Header 1 (`64 KiB`).
pub const VHDX_HEADER1_OFFSET: usize = 0x1_0000;
/// Fixed offset of Header 2 (`128 KiB`).
pub const VHDX_HEADER2_OFFSET: usize = 0x2_0000;
/// Size of each VHDX header slot (`4 KiB`).
pub const VHDX_HEADER_SIZE: usize = 0x1000;

/// Fixed offset of Region Table 1 (`192 KiB`).
pub const VHDX_REGION1_OFFSET: usize = 0x3_0000;
/// Fixed offset of Region Table 2 (`256 KiB`).
pub const VHDX_REGION2_OFFSET: usize = 0x4_0000;
/// Size of each region table (`64 KiB`).
pub const VHDX_REGION_SIZE: usize = 0x1_0000;

/// Default log offset (`1 MiB`) and length (`1 MiB`).
pub const VHDX_DEFAULT_LOG_OFFSET: u64 = 0x10_0000;
/// Default log length (`1 MiB`).
pub const VHDX_DEFAULT_LOG_LENGTH: u32 = 0x10_0000;
/// Default metadata region offset (`2 MiB`) and length (`1 MiB`).
pub const VHDX_DEFAULT_META_OFFSET: u64 = 0x20_0000;
/// Default metadata region length (`1 MiB`).
pub const VHDX_DEFAULT_META_LENGTH: u32 = 0x10_0000;
/// Default BAT region offset (`3 MiB`).
pub const VHDX_DEFAULT_BAT_OFFSET: u64 = 0x30_0000;
/// Default first payload allocation offset (`4 MiB`).
pub const VHDX_DEFAULT_PAYLOAD_OFFSET: u64 = 0x40_0000;
/// 1 MiB alignment unit.
pub const ONE_MIB: u64 = 0x10_0000;

/// BAT region GUID (`2DC27766-F623-4200-9D64-115E9BFD4A08`).
pub const GUID_REGION_BAT: Guid = Guid::from_bytes_le([
    0x66, 0x77, 0xC2, 0x2D, 0x23, 0xF6, 0x00, 0x42, 0x9D, 0x64, 0x11, 0x5E, 0x9B, 0xFD, 0x4A, 0x08,
]);
/// Metadata region GUID (`8B7CA206-4790-4B9A-B8FE-575F050F886E`).
pub const GUID_REGION_META: Guid = Guid::from_bytes_le([
    0x06, 0xA2, 0x7C, 0x8B, 0x90, 0x47, 0x9A, 0x4B, 0xB8, 0xFE, 0x57, 0x5F, 0x05, 0x0F, 0x88, 0x6E,
]);

/// Metadata item: File Parameters (`CAA16737-FA36-4D43-B3B6-33F0AA44E76B`).
pub const GUID_META_FILE_PARAMS: Guid = Guid::from_bytes_le([
    0x37, 0x67, 0xA1, 0xCA, 0x36, 0xFA, 0x43, 0x4D, 0xB3, 0xB6, 0x33, 0xF0, 0xAA, 0x44, 0xE7, 0x6B,
]);
/// Metadata item: Virtual Disk Size (`2FA54224-CD1B-4876-B211-5DBED83BF4B8`).
pub const GUID_META_DISK_SIZE: Guid = Guid::from_bytes_le([
    0x24, 0x42, 0xA5, 0x2F, 0x1B, 0xCD, 0x76, 0x48, 0xB2, 0x11, 0x5D, 0xBE, 0xD8, 0x3B, 0xF4, 0xB8,
]);
/// Metadata item: Page 83 Data (`BECA12AB-B2E6-4523-93EF-C309E000C746`).
pub const GUID_META_PAGE83: Guid = Guid::from_bytes_le([
    0xAB, 0x12, 0xCA, 0xBE, 0xE6, 0xB2, 0x23, 0x45, 0x93, 0xEF, 0xC3, 0x09, 0xE0, 0x00, 0xC7, 0x46,
]);
/// Metadata item: Logical Sector Size (`8141BF1D-A96F-4709-BA47-F233A8FAAB5F`).
pub const GUID_META_LOGICAL_SECTOR: Guid = Guid::from_bytes_le([
    0x1D, 0xBF, 0x41, 0x81, 0x6F, 0xA9, 0x09, 0x47, 0xBA, 0x47, 0xF2, 0x33, 0xA8, 0xFA, 0xAB, 0x5F,
]);
/// Metadata item: Physical Sector Size (`CDA348C7-445D-4471-9CC9-E9885251C556`).
pub const GUID_META_PHYSICAL_SECTOR: Guid = Guid::from_bytes_le([
    0xC7, 0x48, 0xA3, 0xCD, 0x5D, 0x44, 0x71, 0x44, 0x9C, 0xC9, 0xE9, 0x88, 0x52, 0x51, 0xC5, 0x56,
]);
/// Metadata item: Parent Locator (`A8D35F2D-B30B-454D-ABF7-D3D84834AB0C`).
pub const GUID_META_PARENT_LOCATOR: Guid = Guid::from_bytes_le([
    0x2D, 0x5F, 0xD3, 0xA8, 0x0B, 0xB3, 0x4D, 0x45, 0xAB, 0xF7, 0xD3, 0xD8, 0x48, 0x34, 0xAB, 0x0C,
]);

/// BAT state: block not present (`0`).
pub const BAT_STATE_NOT_PRESENT: u64 = 0;
/// BAT state: block contains all zeroes (`2`).
pub const BAT_STATE_ZERO: u64 = 2;
/// BAT state: block unmapped (`3`).
pub const BAT_STATE_UNMAPPED: u64 = 3;
/// BAT state: payload fully present (`6`).
pub const BAT_STATE_FULLY_PRESENT: u64 = 6;
/// BAT state: payload partially present (differencing disk, `7`).
pub const BAT_STATE_PARTIALLY_PRESENT: u64 = 7;

/// Parsed 4 KiB VHDX header slot (`0x10000` or `0x20000`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VhdxHeader {
    /// Monotonically increasing sequence number.
    pub sequence_number: u64,
    /// File write GUID.
    pub file_write_guid: Guid,
    /// Data write GUID.
    pub data_write_guid: Guid,
    /// Active log GUID (`Guid::NIL` means clean log).
    pub log_guid: Guid,
    /// Log format version (`0`).
    pub log_version: u16,
    /// VHDX format version (`1`).
    pub version: u16,
    /// Log ring-buffer byte length (multiple of 1 MiB).
    pub log_length: u32,
    /// File offset of the log ring buffer.
    pub log_offset: u64,
}

impl VhdxHeader {
    /// Parses and CRC-32C validates one 4 KiB header slot.
    pub fn parse(slot: &[u8]) -> Result<Self> {
        if slot.len() < VHDX_HEADER_SIZE {
            return Err(CrismError::bad_format("VHDX", "header slot truncated"));
        }
        let s = &slot[..VHDX_HEADER_SIZE];
        if read_u32_le(s, 0x00)? != VHDX_HEAD_SIG {
            return Err(CrismError::bad_format("VHDX", "invalid header signature"));
        }
        let stored_crc = read_u32_le(s, 0x04)?;
        let computed_crc = crc32c_with_zeroed_range(s, 0x04, 4);
        if stored_crc != computed_crc {
            return Err(CrismError::invalid_data(
                "VHDX",
                format!(
                    "CorruptVirtualDisk: header CRC-32C mismatch (0x{stored_crc:08X} != 0x{computed_crc:08X})"
                ),
            ));
        }
        let version = read_u16_le(s, 0x42)?;
        if version != 1 {
            return Err(CrismError::bad_format(
                "VHDX",
                format!("unsupported VHDX version {version}"),
            ));
        }
        Ok(Self {
            sequence_number: read_u64_le(s, 0x08)?,
            file_write_guid: read_guid(s, 0x10)?,
            data_write_guid: read_guid(s, 0x20)?,
            log_guid: read_guid(s, 0x30)?,
            log_version: read_u16_le(s, 0x40)?,
            version,
            log_length: read_u32_le(s, 0x44)?,
            log_offset: read_u64_le(s, 0x48)?,
        })
    }

    /// Serializes this header into a 4 KiB slot with CRC-32C computed over `[0..0x1000)`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = vec![0u8; VHDX_HEADER_SIZE];
        out[0x00..0x04].copy_from_slice(&VHDX_HEAD_SIG.to_le_bytes());
        out[0x08..0x10].copy_from_slice(&self.sequence_number.to_le_bytes());
        out[0x10..0x20].copy_from_slice(self.file_write_guid.as_bytes());
        out[0x20..0x30].copy_from_slice(self.data_write_guid.as_bytes());
        out[0x30..0x40].copy_from_slice(self.log_guid.as_bytes());
        out[0x40..0x42].copy_from_slice(&self.log_version.to_le_bytes());
        out[0x42..0x44].copy_from_slice(&self.version.to_le_bytes());
        out[0x44..0x48].copy_from_slice(&self.log_length.to_le_bytes());
        out[0x48..0x50].copy_from_slice(&self.log_offset.to_le_bytes());
        let crc = crc32c(&out);
        out[0x04..0x08].copy_from_slice(&crc.to_le_bytes());
        out
    }
}

/// Region table entry (`32` bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VhdxRegionEntry {
    /// Region identifier GUID.
    pub guid: Guid,
    /// File offset (1 MiB aligned).
    pub file_offset: u64,
    /// Region byte length (1 MiB aligned).
    pub length: u32,
    /// Whether the region is mandatory.
    pub required: bool,
}

/// Parsed VHDX metadata region fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VhdxMetadata {
    /// Payload block size in bytes (`1..=256 MiB`, power of two).
    pub block_size: u32,
    /// `LeaveBlocksAllocated` flag (`true` for Fixed VHDX).
    pub leave_blocks_allocated: bool,
    /// `HasParent` flag (`true` for Differencing VHDX).
    pub has_parent: bool,
    /// Virtual disk size in bytes.
    pub virtual_disk_size: u64,
    /// Logical sector size (`512` or `4096`).
    pub logical_sector_size: u32,
    /// Physical sector size (`512` or `4096`).
    pub physical_sector_size: u32,
    /// Page 83 disk identifier GUID.
    pub page83_guid: Guid,
    /// Optional parent locator path (UTF-8 encoded from metadata locator entry).
    pub parent_path: Option<String>,
}

/// Log replay helper (`04 §2.2`, verified in `ERRATA_26H2.md #8a & #8b`).
///
/// - `"zero"` descriptor (32 B):
///   `+0x00` `"zero"`, `+0x04` `Reserved = 0`, `+0x08` `ZeroLength: u64`,
///   `+0x10` `FileOffset: u64`, `+0x18` `SequenceNumber: u64`.
/// - `"desc"` descriptor (32 B):
///   `+0x00` `"desc"`, `+0x04` `TrailingBytes: u32`, `+0x08` `LeadingBytes: u64`,
///   `+0x10` `FileOffset: u64`, `+0x18` `SequenceNumber: u64`.
/// - `"data"` sector (4096 B, MS-VHDX v2.0):
///   `+0x000..+0x003` `"data"`, `+0x004..+0x007` `SequenceHigh: u32 LE`,
///   `+0x008..+0xFFB` `Data` (`4084` B), `+0xFFC..+0xFFF` `SequenceLow: u32 LE`.
#[derive(Debug, Default, Clone, Copy)]
pub struct VhdxLogReplayer;

impl VhdxLogReplayer {
    /// Builds a valid CRC-32C-protected log entry containing `"zero"` and/or
    /// `"desc"`/`"data"` operations (useful for tests and recovery writers).
    pub fn build_log_entry(
        log_guid: Guid,
        sequence_number: u64,
        tail: u32,
        flushed_file_offset: u64,
        last_file_offset: u64,
        ops: &[VhdxLogOp],
    ) -> Result<Vec<u8>> {
        let mut data_sectors = Vec::new();
        let mut desc_bytes = Vec::with_capacity(ops.len() * 32);

        for op in ops {
            match op {
                VhdxLogOp::Zero {
                    file_offset,
                    length,
                } => {
                    desc_bytes.extend_from_slice(&VHDX_ZERO_SIG.to_le_bytes());
                    desc_bytes.extend_from_slice(&0u32.to_le_bytes());
                    desc_bytes.extend_from_slice(&length.to_le_bytes());
                    desc_bytes.extend_from_slice(&file_offset.to_le_bytes());
                    desc_bytes.extend_from_slice(&sequence_number.to_le_bytes());
                }
                VhdxLogOp::Data {
                    file_offset,
                    sector_4k,
                } => {
                    let leading = u64::from_le_bytes([
                        sector_4k[0],
                        sector_4k[1],
                        sector_4k[2],
                        sector_4k[3],
                        sector_4k[4],
                        sector_4k[5],
                        sector_4k[6],
                        sector_4k[7],
                    ]);
                    let trailing = u32::from_le_bytes([
                        sector_4k[4092],
                        sector_4k[4093],
                        sector_4k[4094],
                        sector_4k[4095],
                    ]);
                    desc_bytes.extend_from_slice(&VHDX_DESC_SIG.to_le_bytes());
                    desc_bytes.extend_from_slice(&trailing.to_le_bytes());
                    desc_bytes.extend_from_slice(&leading.to_le_bytes());
                    desc_bytes.extend_from_slice(&file_offset.to_le_bytes());
                    desc_bytes.extend_from_slice(&sequence_number.to_le_bytes());

                    let mut data_sec = vec![0u8; 4096];
                    data_sec[0x00..0x04].copy_from_slice(&VHDX_DATA_SIG.to_le_bytes());
                    let seq_hi = (sequence_number >> 32) as u32;
                    let seq_lo = (sequence_number & 0xFFFF_FFFF) as u32;
                    data_sec[0x04..0x08].copy_from_slice(&seq_hi.to_le_bytes());
                    data_sec[0x08..0xFFC].copy_from_slice(&sector_4k[8..4092]);
                    data_sec[0xFFC..0x1000].copy_from_slice(&seq_lo.to_le_bytes());
                    data_sectors.push(data_sec);
                }
            }
        }

        let header_and_descs = 64 + desc_bytes.len();
        let header_sector_len = align_up(header_and_descs, 4096)?;
        let entry_len = header_sector_len
            .checked_add(data_sectors.len() * 4096)
            .ok_or_else(|| CrismError::invalid_data("VHDX", "log entry length overflow"))?;
        let mut entry = vec![0u8; entry_len];

        entry[0x00..0x04].copy_from_slice(&VHDX_LOGE_SIG.to_le_bytes());
        entry[0x08..0x0C].copy_from_slice(&(entry_len as u32).to_le_bytes());
        entry[0x0C..0x10].copy_from_slice(&tail.to_le_bytes());
        entry[0x10..0x18].copy_from_slice(&sequence_number.to_le_bytes());
        entry[0x18..0x1C].copy_from_slice(&(ops.len() as u32).to_le_bytes());
        entry[0x20..0x30].copy_from_slice(log_guid.as_bytes());
        entry[0x30..0x38].copy_from_slice(&flushed_file_offset.to_le_bytes());
        entry[0x38..0x40].copy_from_slice(&last_file_offset.to_le_bytes());
        entry[0x40..0x40 + desc_bytes.len()].copy_from_slice(&desc_bytes);

        let mut cursor = header_sector_len;
        for sec in &data_sectors {
            entry[cursor..cursor + 4096].copy_from_slice(sec);
            cursor += 4096;
        }

        let crc = crc32c(&entry);
        entry[0x04..0x08].copy_from_slice(&crc.to_le_bytes());
        Ok(entry)
    }

    /// Scans valid sequential log entries matching `log_guid` and applies their
    /// `"zero"` and `"desc"`/`"data"` operations to `image_data`. Returns the
    /// number of replayed entries.
    pub fn replay_into(
        image_data: &mut Vec<u8>,
        log_offset: usize,
        log_length: usize,
        log_guid: Guid,
    ) -> Result<usize> {
        let log_end = log_offset
            .checked_add(log_length)
            .ok_or_else(|| CrismError::invalid_data("VHDX", "log range overflow"))?;
        if log_end > image_data.len() {
            return Err(CrismError::invalid_data(
                "VHDX",
                "log region exceeds file length",
            ));
        }

        let mut cursor = log_offset;
        let mut last_seq: Option<u64> = None;
        let mut replayed = 0usize;

        while cursor + 4096 <= log_end {
            let sig = read_u32_le(image_data, cursor)?;
            if sig != VHDX_LOGE_SIG {
                break;
            }
            let entry_len = read_u32_le(image_data, cursor + 0x08)? as usize;
            if entry_len < 4096 || entry_len % 4096 != 0 || cursor + entry_len > log_end {
                break;
            }
            let stored_crc = read_u32_le(image_data, cursor + 0x04)?;
            let computed_crc =
                crc32c_with_zeroed_range(&image_data[cursor..cursor + entry_len], 0x04, 4);
            if stored_crc != computed_crc {
                break;
            }
            let entry_guid = read_guid(image_data, cursor + 0x20)?;
            if entry_guid != log_guid {
                break;
            }
            let seq = read_u64_le(image_data, cursor + 0x10)?;
            if let Some(prev) = last_seq {
                if seq != prev.saturating_add(1) {
                    break;
                }
            }
            let desc_count = read_u32_le(image_data, cursor + 0x18)? as usize;
            let header_sector_len = align_up(64 + desc_count * 32, 4096)?;
            if header_sector_len > entry_len {
                break;
            }

            let mut data_cursor = cursor + header_sector_len;
            let mut pending_writes: Vec<(usize, Vec<u8>)> = Vec::new();
            let mut entry_ok = true;

            for i in 0..desc_count {
                let d_off = cursor + 64 + i * 32;
                let d_sig = read_u32_le(image_data, d_off)?;
                match d_sig {
                    VHDX_ZERO_SIG => {
                        let zero_len = read_u64_le(image_data, d_off + 0x08)?;
                        let file_offset = read_u64_le(image_data, d_off + 0x10)?;
                        let d_seq = read_u64_le(image_data, d_off + 0x18)?;
                        if d_seq != seq {
                            entry_ok = false;
                            break;
                        }
                        let off_u = usize::try_from(file_offset).map_err(|_| {
                            CrismError::invalid_data("VHDX", "zero offset overflow")
                        })?;
                        let len_u = usize::try_from(zero_len).map_err(|_| {
                            CrismError::invalid_data("VHDX", "zero length overflow")
                        })?;
                        pending_writes.push((off_u, vec![0u8; len_u]));
                    }
                    VHDX_DESC_SIG => {
                        let trailing = read_u32_le(image_data, d_off + 0x04)?;
                        let leading = read_u64_le(image_data, d_off + 0x08)?;
                        let file_offset = read_u64_le(image_data, d_off + 0x10)?;
                        let d_seq = read_u64_le(image_data, d_off + 0x18)?;
                        if d_seq != seq || data_cursor + 4096 > cursor + entry_len {
                            entry_ok = false;
                            break;
                        }
                        let data_sig = read_u32_le(image_data, data_cursor)?;
                        if data_sig != VHDX_DATA_SIG {
                            entry_ok = false;
                            break;
                        }
                        let seq_hi = read_u32_le(image_data, data_cursor + 0x04)?;
                        let seq_lo = read_u32_le(image_data, data_cursor + 0xFFC)?;
                        let combined_seq = (u64::from(seq_hi) << 32) | u64::from(seq_lo);
                        if combined_seq != seq {
                            entry_ok = false;
                            break;
                        }
                        let mut full = vec![0u8; 4096];
                        full[0..8].copy_from_slice(&leading.to_le_bytes());
                        full[8..4092]
                            .copy_from_slice(&image_data[data_cursor + 0x08..data_cursor + 0xFFC]);
                        full[4092..4096].copy_from_slice(&trailing.to_le_bytes());
                        let off_u = usize::try_from(file_offset).map_err(|_| {
                            CrismError::invalid_data("VHDX", "data offset overflow")
                        })?;
                        pending_writes.push((off_u, full));
                        data_cursor += 4096;
                    }
                    _ => {
                        entry_ok = false;
                        break;
                    }
                }
            }

            if !entry_ok {
                break;
            }

            for (off, bytes) in pending_writes {
                let end = off
                    .checked_add(bytes.len())
                    .ok_or_else(|| CrismError::invalid_data("VHDX", "replay write overflow"))?;
                if end > image_data.len() {
                    image_data.resize(end, 0);
                }
                image_data[off..end].copy_from_slice(&bytes);
            }

            last_seq = Some(seq);
            replayed += 1;
            cursor += entry_len;
        }

        Ok(replayed)
    }
}

/// High-level operation written into a VHDX log entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VhdxLogOp {
    /// Zero-fill `[file_offset .. file_offset + length)`.
    Zero {
        /// Target file offset.
        file_offset: u64,
        /// Byte count to zero.
        length: u64,
    },
    /// Write a reconstructed 4096-byte sector at `file_offset`.
    Data {
        /// Target file offset.
        file_offset: u64,
        /// Full 4096-byte sector content.
        sector_4k: Box<[u8; 4096]>,
    },
}

/// VHDX (v2) virtual disk supporting Fixed, Dynamic, Differencing, and log replay.
#[derive(Debug, Clone)]
pub struct VhdxImage {
    /// Backing file path (if opened/saved to disk).
    pub path: Option<PathBuf>,
    /// Raw file bytes.
    data: Vec<u8>,
    /// Active validated header (highest valid `SequenceNumber`).
    pub active_header: VhdxHeader,
    /// Slot index (`0` = `0x10000`, `1` = `0x20000`) of `active_header`.
    active_header_slot: usize,
    /// Parsed region table entries.
    pub regions: Vec<VhdxRegionEntry>,
    /// Parsed metadata region.
    pub metadata: VhdxMetadata,
    /// BAT region file offset.
    bat_offset: usize,
    /// Number of payload blocks covered by the BAT.
    payload_blocks_count: usize,
    /// Number of payload blocks per sector-bitmap chunk.
    chunk_ratio: usize,
    /// Optional opened parent VHDX (Differencing disks).
    pub parent: Option<Box<VhdxImage>>,
    /// Warnings generated on open (e.g., dirty log observed read-only).
    pub warnings: Vec<String>,
}

impl VhdxImage {
    /// Creates a pre-allocated Fixed VHDX image.
    pub fn create_fixed(virtual_size: u64, block_size: u32, page83: Guid) -> Result<Self> {
        Self::create_internal(virtual_size, block_size, 512, page83, true, None, None)
    }

    /// Creates a dynamically expanding VHDX image.
    pub fn create_dynamic(virtual_size: u64, block_size: u32, page83: Guid) -> Result<Self> {
        Self::create_internal(virtual_size, block_size, 512, page83, false, None, None)
    }

    /// Creates a differencing VHDX image referencing `parent`.
    pub fn create_differencing(
        parent: VhdxImage,
        parent_path: impl AsRef<Path>,
        block_size: u32,
        page83: Guid,
    ) -> Result<Self> {
        let vsize = parent.metadata.virtual_disk_size;
        let lsec = parent.metadata.logical_sector_size;
        let ppath = parent_path.as_ref().to_string_lossy().into_owned();
        Self::create_internal(
            vsize,
            block_size,
            lsec,
            page83,
            false,
            Some(ppath),
            Some(Box::new(parent)),
        )
    }

    fn create_internal(
        virtual_size: u64,
        block_size: u32,
        logical_sector_size: u32,
        page83: Guid,
        fixed: bool,
        parent_path: Option<String>,
        parent: Option<Box<VhdxImage>>,
    ) -> Result<Self> {
        if virtual_size == 0 || virtual_size % u64::from(logical_sector_size) != 0 {
            return Err(CrismError::invalid_argument(
                "VHDX virtual size must be a non-zero multiple of logical sector size",
            ));
        }
        if block_size < ONE_MIB as u32
            || block_size > 256 * ONE_MIB as u32
            || !block_size.is_power_of_two()
        {
            return Err(CrismError::invalid_argument(
                "VHDX block_size must be a power of two in 1 MiB..=256 MiB",
            ));
        }
        let payload_blocks = virtual_size.div_ceil(u64::from(block_size));
        let chunk_ratio = ((1u64 << 23) * u64::from(logical_sector_size)) / u64::from(block_size);
        let total_bat_entries = payload_blocks + payload_blocks.div_ceil(chunk_ratio);
        let bat_len = align_up_u64(total_bat_entries * 8, ONE_MIB)?;

        let payload_start = VHDX_DEFAULT_BAT_OFFSET + bat_len;
        let total_file_len = if fixed {
            payload_start + payload_blocks * u64::from(block_size)
        } else {
            payload_start
        };

        let mut data = vec![0u8; total_file_len as usize];
        // File Type Identifier at 0x00000.
        data[0..8].copy_from_slice(VHDX_FILE_SIG);
        let creator: Vec<u16> = "crism".encode_utf16().collect();
        for (i, &u) in creator.iter().enumerate() {
            data[8 + i * 2..10 + i * 2].copy_from_slice(&u.to_le_bytes());
        }

        // Dual headers.
        let h1 = VhdxHeader {
            sequence_number: 1,
            file_write_guid: page83,
            data_write_guid: page83,
            log_guid: Guid::NIL,
            log_version: 0,
            version: 1,
            log_length: VHDX_DEFAULT_LOG_LENGTH,
            log_offset: VHDX_DEFAULT_LOG_OFFSET,
        };
        let mut h2 = h1.clone();
        h2.sequence_number = 2;
        data[VHDX_HEADER1_OFFSET..VHDX_HEADER1_OFFSET + VHDX_HEADER_SIZE]
            .copy_from_slice(&h1.to_bytes());
        data[VHDX_HEADER2_OFFSET..VHDX_HEADER2_OFFSET + VHDX_HEADER_SIZE]
            .copy_from_slice(&h2.to_bytes());

        // Dual region tables.
        let regions = vec![
            VhdxRegionEntry {
                guid: GUID_REGION_BAT,
                file_offset: VHDX_DEFAULT_BAT_OFFSET,
                length: bat_len as u32,
                required: true,
            },
            VhdxRegionEntry {
                guid: GUID_REGION_META,
                file_offset: VHDX_DEFAULT_META_OFFSET,
                length: VHDX_DEFAULT_META_LENGTH,
                required: true,
            },
        ];
        let regi_bytes = encode_region_table(&regions);
        data[VHDX_REGION1_OFFSET..VHDX_REGION1_OFFSET + VHDX_REGION_SIZE]
            .copy_from_slice(&regi_bytes);
        data[VHDX_REGION2_OFFSET..VHDX_REGION2_OFFSET + VHDX_REGION_SIZE]
            .copy_from_slice(&regi_bytes);

        // Metadata region.
        let meta = VhdxMetadata {
            block_size,
            leave_blocks_allocated: fixed,
            has_parent: parent_path.is_some(),
            virtual_disk_size: virtual_size,
            logical_sector_size,
            physical_sector_size: logical_sector_size,
            page83_guid: page83,
            parent_path,
        };
        let meta_bytes = encode_metadata_region(&meta);
        let meta_off = VHDX_DEFAULT_META_OFFSET as usize;
        data[meta_off..meta_off + meta_bytes.len()].copy_from_slice(&meta_bytes);

        // Initialize BAT entries for Fixed disks as FULLY_PRESENT.
        if fixed {
            let bat_off = VHDX_DEFAULT_BAT_OFFSET as usize;
            for blk in 0..payload_blocks {
                let bat_idx = (blk + (blk / chunk_ratio)) as usize;
                let file_off = payload_start + blk * u64::from(block_size);
                let entry = (file_off & !0xF_FFFF) | BAT_STATE_FULLY_PRESENT;
                data[bat_off + bat_idx * 8..bat_off + bat_idx * 8 + 8]
                    .copy_from_slice(&entry.to_le_bytes());
            }
        }

        Ok(Self {
            path: None,
            data,
            active_header: h2,
            active_header_slot: 1,
            regions,
            metadata: meta,
            bat_offset: VHDX_DEFAULT_BAT_OFFSET as usize,
            payload_blocks_count: payload_blocks as usize,
            chunk_ratio: chunk_ratio as usize,
            parent,
            warnings: Vec::new(),
        })
    }

    /// Opens a VHDX file from disk, resolving any parent locator chain.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let p = path.as_ref();
        let bytes = fs::read(p)?;
        let mut img = Self::from_bytes(bytes, None)?;
        img.path = Some(p.to_path_buf());
        if img.metadata.has_parent {
            let ploc = img.metadata.parent_path.clone().ok_or_else(|| {
                CrismError::file_not_found(
                    "MissingParentDisk: differencing VHDX missing parent locator",
                )
            })?;
            let cand = PathBuf::from(&ploc);
            let resolved = if cand.is_absolute() {
                cand
            } else {
                p.parent().unwrap_or_else(|| Path::new(".")).join(cand)
            };
            if !resolved.exists() {
                return Err(CrismError::file_not_found(format!(
                    "MissingParentDisk: {}",
                    resolved.display()
                )));
            }
            img.parent = Some(Box::new(Self::open(&resolved)?));
        }
        Ok(img)
    }

    /// Parses a VHDX container from raw bytes (selecting the highest valid header sequence).
    pub fn from_bytes(data: Vec<u8>, parent: Option<Box<VhdxImage>>) -> Result<Self> {
        if data.len() < VHDX_REGION2_OFFSET + VHDX_REGION_SIZE {
            return Err(CrismError::bad_format(
                "VHDX",
                "file shorter than headers/regions",
            ));
        }
        if &data[0..8] != VHDX_FILE_SIG {
            return Err(CrismError::bad_format(
                "VHDX",
                "invalid \"vhdxfile\" signature",
            ));
        }

        let h1 =
            VhdxHeader::parse(&data[VHDX_HEADER1_OFFSET..VHDX_HEADER1_OFFSET + VHDX_HEADER_SIZE])
                .ok();
        let h2 =
            VhdxHeader::parse(&data[VHDX_HEADER2_OFFSET..VHDX_HEADER2_OFFSET + VHDX_HEADER_SIZE])
                .ok();

        let (active_header, active_header_slot) = match (h1, h2) {
            (Some(a), Some(b)) => {
                if b.sequence_number >= a.sequence_number {
                    (b, 1)
                } else {
                    (a, 0)
                }
            }
            (Some(a), None) => (a, 0),
            (None, Some(b)) => (b, 1),
            (None, None) => {
                return Err(CrismError::invalid_data(
                    "VHDX",
                    "CorruptVirtualDisk: neither VHDX header slot passed CRC-32C validation",
                ));
            }
        };

        let regions =
            parse_region_table(&data[VHDX_REGION1_OFFSET..VHDX_REGION1_OFFSET + VHDX_REGION_SIZE])
                .or_else(|_| {
                    parse_region_table(
                        &data[VHDX_REGION2_OFFSET..VHDX_REGION2_OFFSET + VHDX_REGION_SIZE],
                    )
                })?;

        let bat_reg = regions
            .iter()
            .find(|r| r.guid == GUID_REGION_BAT)
            .ok_or_else(|| CrismError::bad_format("VHDX", "missing BAT region"))?;
        let meta_reg = regions
            .iter()
            .find(|r| r.guid == GUID_REGION_META)
            .ok_or_else(|| CrismError::bad_format("VHDX", "missing Metadata region"))?;

        let bat_offset = bat_reg.file_offset as usize;
        let meta_off = meta_reg.file_offset as usize;
        let meta_end = meta_off
            .checked_add(meta_reg.length as usize)
            .ok_or_else(|| CrismError::invalid_data("VHDX", "metadata region overflow"))?;
        let meta_slice = data
            .get(meta_off..meta_end)
            .ok_or_else(|| CrismError::bad_format("VHDX", "metadata region out of bounds"))?;
        let metadata = parse_metadata_region(meta_slice)?;

        let chunk_ratio = (((1u64 << 23) * u64::from(metadata.logical_sector_size))
            / u64::from(metadata.block_size)) as usize;
        let payload_blocks_count = metadata
            .virtual_disk_size
            .div_ceil(u64::from(metadata.block_size)) as usize;

        let mut warnings = Vec::new();
        if !active_header.log_guid.is_nil() {
            warnings.push(format!(
                "VHDX has dirty log ({}); replay required before writes",
                active_header.log_guid
            ));
        }

        Ok(Self {
            path: None,
            data,
            active_header,
            active_header_slot,
            regions,
            metadata,
            bat_offset,
            payload_blocks_count,
            chunk_ratio,
            parent,
            warnings,
        })
    }

    /// Returns `true` when `LogGuid != 0` (writes blocked until replay).
    #[must_use]
    pub fn is_dirty(&self) -> bool {
        !self.active_header.log_guid.is_nil()
    }

    /// Injects a dirty log GUID and raw log entry bytes into the log ring buffer
    /// (used by integration tests).
    pub fn stage_dirty_log(&mut self, log_guid: Guid, entry_bytes: &[u8]) -> Result<()> {
        let log_off = self.active_header.log_offset as usize;
        let log_len = self.active_header.log_length as usize;
        if entry_bytes.len() > log_len {
            return Err(CrismError::invalid_argument("log entry exceeds log region"));
        }
        self.data[log_off..log_off + log_len].fill(0);
        self.data[log_off..log_off + entry_bytes.len()].copy_from_slice(entry_bytes);
        let mut next_hdr = self.active_header.clone();
        next_hdr.sequence_number = next_hdr.sequence_number.saturating_add(1);
        next_hdr.log_guid = log_guid;
        self.write_header_alternating(next_hdr);
        Ok(())
    }

    /// Replays all valid sequential log entries and clears `LogGuid` on the active header.
    pub fn replay_log(&mut self) -> Result<usize> {
        if !self.is_dirty() {
            return Ok(0);
        }
        let log_guid = self.active_header.log_guid;
        let log_off = self.active_header.log_offset as usize;
        let log_len = self.active_header.log_length as usize;
        let replayed = VhdxLogReplayer::replay_into(&mut self.data, log_off, log_len, log_guid)?;
        let mut clean_hdr = self.active_header.clone();
        clean_hdr.sequence_number = clean_hdr.sequence_number.saturating_add(1);
        clean_hdr.log_guid = Guid::NIL;
        self.write_header_alternating(clean_hdr);
        self.warnings.clear();
        Ok(replayed)
    }

    /// Saves this VHDX image atomically to `path`.
    pub fn save_to_path(&mut self, path: impl AsRef<Path>) -> Result<()> {
        let p = path.as_ref();
        atomic_write_vhdx(p, &self.data)?;
        self.path = Some(p.to_path_buf());
        Ok(())
    }

    /// Flattens a differencing VHDX chain into a standalone Fixed VHDX image.
    pub fn merge_to_fixed(&self, page83: Guid) -> Result<Self> {
        let mut merged = Self::create_fixed(
            self.metadata.virtual_disk_size,
            self.metadata.block_size,
            page83,
        )?;
        let sec = self.metadata.logical_sector_size as usize;
        let mut buf = vec![0u8; sec];
        let mut off = 0u64;
        while off < self.metadata.virtual_disk_size {
            self.read_at(off, &mut buf)?;
            merged.write_at(off, &buf)?;
            off += sec as u64;
        }
        Ok(merged)
    }

    /// Returns the raw VHDX file bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.data
    }

    fn write_header_alternating(&mut self, hdr: VhdxHeader) {
        let next_slot = if self.active_header_slot == 0 { 1 } else { 0 };
        let off = if next_slot == 0 {
            VHDX_HEADER1_OFFSET
        } else {
            VHDX_HEADER2_OFFSET
        };
        let bytes = hdr.to_bytes();
        self.data[off..off + VHDX_HEADER_SIZE].copy_from_slice(&bytes);
        self.active_header = hdr;
        self.active_header_slot = next_slot;
    }

    fn bat_index_for_block(&self, blk_idx: usize) -> usize {
        blk_idx + (blk_idx / self.chunk_ratio)
    }

    fn read_bat_entry(&self, blk_idx: usize) -> Result<u64> {
        if blk_idx >= self.payload_blocks_count {
            return Err(CrismError::invalid_data(
                "VHDX",
                "BAT block index out of range",
            ));
        }
        let pos = self.bat_offset + self.bat_index_for_block(blk_idx) * 8;
        read_u64_le(&self.data, pos)
    }

    fn allocate_payload_block(&mut self, blk_idx: usize) -> Result<u64> {
        let file_off = align_up_u64(self.data.len() as u64, ONE_MIB)?;
        let block_size = u64::from(self.metadata.block_size);
        let new_len = (file_off + block_size) as usize;
        self.data.resize(new_len, 0);
        let entry = (file_off & !0xF_FFFF) | BAT_STATE_FULLY_PRESENT;
        let pos = self.bat_offset + self.bat_index_for_block(blk_idx) * 8;
        self.data[pos..pos + 8].copy_from_slice(&entry.to_le_bytes());
        Ok(file_off)
    }
}

impl BlockDevice for VhdxImage {
    fn sector_size(&self) -> u32 {
        self.metadata.logical_sector_size
    }

    fn len_bytes(&self) -> u64 {
        self.metadata.virtual_disk_size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or_else(|| CrismError::invalid_data("VHDX", "read offset overflow"))?;
        if end > self.metadata.virtual_disk_size {
            return Err(CrismError::invalid_data(
                "VHDX",
                format!(
                    "read out of bounds: {offset}..{end} (size {})",
                    self.metadata.virtual_disk_size
                ),
            ));
        }

        let block_size = u64::from(self.metadata.block_size);
        let mut remaining = buf.len();
        let mut cur_off = offset;
        let mut out_pos = 0usize;

        while remaining > 0 {
            let blk_idx = (cur_off / block_size) as usize;
            let in_blk = (cur_off % block_size) as usize;
            let step = remaining.min(self.metadata.block_size as usize - in_blk);
            let entry = self.read_bat_entry(blk_idx)?;
            let state = entry & 0x7;
            let file_off = entry & !0xF_FFFF;

            match state {
                BAT_STATE_FULLY_PRESENT => {
                    let pos = file_off as usize + in_blk;
                    let slice = self.data.get(pos..pos + step).ok_or_else(|| {
                        CrismError::invalid_data("VHDX", "payload block out of bounds")
                    })?;
                    buf[out_pos..out_pos + step].copy_from_slice(slice);
                }
                BAT_STATE_ZERO => {
                    buf[out_pos..out_pos + step].fill(0);
                }
                BAT_STATE_PARTIALLY_PRESENT | BAT_STATE_NOT_PRESENT | BAT_STATE_UNMAPPED => {
                    if let Some(ref parent) = self.parent {
                        parent.read_at(cur_off, &mut buf[out_pos..out_pos + step])?;
                    } else {
                        buf[out_pos..out_pos + step].fill(0);
                    }
                }
                other => {
                    return Err(CrismError::invalid_data(
                        "VHDX",
                        format!("unknown BAT state {other}"),
                    ));
                }
            }

            cur_off += step as u64;
            out_pos += step;
            remaining -= step;
        }
        Ok(())
    }

    fn write_at(&mut self, offset: u64, buf: &[u8]) -> Result<()> {
        if self.is_dirty() {
            return Err(CrismError::invalid_data(
                "VHDX",
                "DirtyLogRequiresReplay: refuse to write while LogGuid is non-zero",
            ));
        }
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or_else(|| CrismError::invalid_data("VHDX", "write offset overflow"))?;
        if end > self.metadata.virtual_disk_size {
            return Err(CrismError::invalid_data(
                "VHDX",
                format!(
                    "write out of bounds: {offset}..{end} (size {})",
                    self.metadata.virtual_disk_size
                ),
            ));
        }

        let block_size = u64::from(self.metadata.block_size);
        let mut remaining = buf.len();
        let mut cur_off = offset;
        let mut in_pos = 0usize;

        while remaining > 0 {
            let blk_idx = (cur_off / block_size) as usize;
            let in_blk = (cur_off % block_size) as usize;
            let step = remaining.min(self.metadata.block_size as usize - in_blk);
            let entry = self.read_bat_entry(blk_idx)?;
            let state = entry & 0x7;
            let file_off = if state == BAT_STATE_FULLY_PRESENT {
                entry & !0xF_FFFF
            } else {
                let new_off = self.allocate_payload_block(blk_idx)?;
                // Copy parent data into freshly allocated block for differencing disks.
                if let Some(parent) = self.parent.clone() {
                    let mut pbuf = vec![0u8; self.metadata.block_size as usize];
                    parent.read_at(blk_idx as u64 * block_size, &mut pbuf)?;
                    let pos = new_off as usize;
                    self.data[pos..pos + pbuf.len()].copy_from_slice(&pbuf);
                }
                new_off
            };

            let pos = file_off as usize + in_blk;
            self.data[pos..pos + step].copy_from_slice(&buf[in_pos..in_pos + step]);

            cur_off += step as u64;
            in_pos += step;
            remaining -= step;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<()> {
        if let Some(path) = self.path.clone() {
            atomic_write_vhdx(&path, &self.data)?;
        }
        Ok(())
    }
}

fn encode_region_table(entries: &[VhdxRegionEntry]) -> Vec<u8> {
    let mut out = vec![0u8; VHDX_REGION_SIZE];
    out[0x00..0x04].copy_from_slice(&VHDX_REGI_SIG.to_le_bytes());
    out[0x08..0x0C].copy_from_slice(&(entries.len() as u32).to_le_bytes());
    for (i, e) in entries.iter().enumerate() {
        let off = 0x10 + i * 32;
        out[off..off + 16].copy_from_slice(e.guid.as_bytes());
        out[off + 16..off + 24].copy_from_slice(&e.file_offset.to_le_bytes());
        out[off + 24..off + 28].copy_from_slice(&e.length.to_le_bytes());
        out[off + 28..off + 32].copy_from_slice(&u32::from(e.required).to_le_bytes());
    }
    let crc = crc32c(&out);
    out[0x04..0x08].copy_from_slice(&crc.to_le_bytes());
    out
}

fn parse_region_table(slot: &[u8]) -> Result<Vec<VhdxRegionEntry>> {
    if slot.len() < VHDX_REGION_SIZE {
        return Err(CrismError::bad_format("VHDX", "region table truncated"));
    }
    let s = &slot[..VHDX_REGION_SIZE];
    if read_u32_le(s, 0x00)? != VHDX_REGI_SIG {
        return Err(CrismError::bad_format("VHDX", "invalid region signature"));
    }
    let stored_crc = read_u32_le(s, 0x04)?;
    let computed_crc = crc32c_with_zeroed_range(s, 0x04, 4);
    if stored_crc != computed_crc {
        return Err(CrismError::invalid_data(
            "VHDX",
            format!(
                "CorruptVirtualDisk: region table CRC-32C mismatch (0x{stored_crc:08X} != 0x{computed_crc:08X})"
            ),
        ));
    }
    let count = read_u32_le(s, 0x08)? as usize;
    if count > 2047 {
        return Err(CrismError::invalid_data(
            "VHDX",
            "region table entry count > 2047",
        ));
    }
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let off = 0x10 + i * 32;
        out.push(VhdxRegionEntry {
            guid: read_guid(s, off)?,
            file_offset: read_u64_le(s, off + 16)?,
            length: read_u32_le(s, off + 24)?,
            required: read_u32_le(s, off + 28)? != 0,
        });
    }
    Ok(out)
}

fn encode_metadata_region(meta: &VhdxMetadata) -> Vec<u8> {
    let mut payloads: Vec<(Guid, u32, Vec<u8>)> = Vec::new();
    let mut fp = [0u8; 8];
    fp[0..4].copy_from_slice(&meta.block_size.to_le_bytes());
    let flags = u32::from(meta.leave_blocks_allocated) | (u32::from(meta.has_parent) << 1);
    fp[4..8].copy_from_slice(&flags.to_le_bytes());
    payloads.push((GUID_META_FILE_PARAMS, 0x06, fp.to_vec()));
    payloads.push((
        GUID_META_DISK_SIZE,
        0x06,
        meta.virtual_disk_size.to_le_bytes().to_vec(),
    ));
    payloads.push((
        GUID_META_PAGE83,
        0x06,
        meta.page83_guid.to_bytes_le().to_vec(),
    ));
    payloads.push((
        GUID_META_LOGICAL_SECTOR,
        0x06,
        meta.logical_sector_size.to_le_bytes().to_vec(),
    ));
    payloads.push((
        GUID_META_PHYSICAL_SECTOR,
        0x06,
        meta.physical_sector_size.to_le_bytes().to_vec(),
    ));
    if let Some(ref p) = meta.parent_path {
        payloads.push((GUID_META_PARENT_LOCATOR, 0x06, p.as_bytes().to_vec()));
    }

    let mut out = vec![0u8; 0x1_0000];
    out[0..8].copy_from_slice(VHDX_META_SIG);
    out[10..12].copy_from_slice(&(payloads.len() as u16).to_le_bytes());
    let mut data_cursor = 0x1000usize;
    for (i, (guid, item_flags, bytes)) in payloads.iter().enumerate() {
        let off = 32 + i * 32;
        out[off..off + 16].copy_from_slice(guid.as_bytes());
        out[off + 16..off + 20].copy_from_slice(&(data_cursor as u32).to_le_bytes());
        out[off + 20..off + 24].copy_from_slice(&(bytes.len() as u32).to_le_bytes());
        out[off + 24..off + 28].copy_from_slice(&item_flags.to_le_bytes());
        out[data_cursor..data_cursor + bytes.len()].copy_from_slice(bytes);
        data_cursor += bytes.len();
    }
    out
}

fn parse_metadata_region(region: &[u8]) -> Result<VhdxMetadata> {
    if region.len() < 32 || &region[0..8] != VHDX_META_SIG {
        return Err(CrismError::bad_format(
            "VHDX",
            "invalid metadata region signature",
        ));
    }
    let count = read_u16_le(region, 10)? as usize;
    let mut block_size = None;
    let mut leave_blocks_allocated = false;
    let mut has_parent = false;
    let mut virtual_disk_size = None;
    let mut logical_sector_size = None;
    let mut physical_sector_size = 512;
    let mut page83_guid = Guid::NIL;
    let mut parent_path = None;

    for i in 0..count {
        let off = 32 + i * 32;
        let guid = read_guid(region, off)?;
        let item_off = read_u32_le(region, off + 16)? as usize;
        let item_len = read_u32_le(region, off + 20)? as usize;
        let item_end = item_off
            .checked_add(item_len)
            .ok_or_else(|| CrismError::invalid_data("VHDX", "metadata item end overflow"))?;
        let slice = region
            .get(item_off..item_end)
            .ok_or_else(|| CrismError::bad_format("VHDX", "metadata item out of bounds"))?;
        if guid == GUID_META_FILE_PARAMS {
            block_size = Some(read_u32_le(slice, 0)?);
            let flags = read_u32_le(slice, 4)?;
            leave_blocks_allocated = (flags & 1) != 0;
            has_parent = (flags & 2) != 0;
        } else if guid == GUID_META_DISK_SIZE {
            virtual_disk_size = Some(read_u64_le(slice, 0)?);
        } else if guid == GUID_META_PAGE83 {
            page83_guid = read_guid(slice, 0)?;
        } else if guid == GUID_META_LOGICAL_SECTOR {
            logical_sector_size = Some(read_u32_le(slice, 0)?);
        } else if guid == GUID_META_PHYSICAL_SECTOR {
            physical_sector_size = read_u32_le(slice, 0)?;
        } else if guid == GUID_META_PARENT_LOCATOR {
            let s = std::str::from_utf8(slice)
                .map_err(|_| CrismError::bad_format("VHDX", "parent locator not UTF-8"))?;
            parent_path = Some(s.to_string());
        }
    }

    Ok(VhdxMetadata {
        block_size: block_size
            .ok_or_else(|| CrismError::bad_format("VHDX", "missing FileParameters metadata"))?,
        leave_blocks_allocated,
        has_parent,
        virtual_disk_size: virtual_disk_size
            .ok_or_else(|| CrismError::bad_format("VHDX", "missing VirtualDiskSize metadata"))?,
        logical_sector_size: logical_sector_size
            .ok_or_else(|| CrismError::bad_format("VHDX", "missing LogicalSectorSize metadata"))?,
        physical_sector_size,
        page83_guid,
        parent_path,
    })
}

fn align_up(value: usize, align: usize) -> Result<usize> {
    let rem = value % align;
    if rem == 0 {
        Ok(value)
    } else {
        value
            .checked_add(align - rem)
            .ok_or_else(|| CrismError::invalid_data("VHDX", "alignment overflow"))
    }
}

fn align_up_u64(value: u64, align: u64) -> Result<u64> {
    let rem = value % align;
    if rem == 0 {
        Ok(value)
    } else {
        value
            .checked_add(align - rem)
            .ok_or_else(|| CrismError::invalid_data("VHDX", "alignment overflow"))
    }
}

fn read_u16_le(data: &[u8], off: usize) -> Result<u16> {
    let end = off
        .checked_add(2)
        .ok_or_else(|| CrismError::invalid_data("VHDX", "u16 offset overflow"))?;
    let s = data
        .get(off..end)
        .ok_or_else(|| CrismError::bad_format("VHDX", "EOF reading u16 LE"))?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(data: &[u8], off: usize) -> Result<u32> {
    let end = off
        .checked_add(4)
        .ok_or_else(|| CrismError::invalid_data("VHDX", "u32 offset overflow"))?;
    let s = data
        .get(off..end)
        .ok_or_else(|| CrismError::bad_format("VHDX", "EOF reading u32 LE"))?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_le(data: &[u8], off: usize) -> Result<u64> {
    let end = off
        .checked_add(8)
        .ok_or_else(|| CrismError::invalid_data("VHDX", "u64 offset overflow"))?;
    let s = data
        .get(off..end)
        .ok_or_else(|| CrismError::bad_format("VHDX", "EOF reading u64 LE"))?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn read_guid(data: &[u8], off: usize) -> Result<Guid> {
    let end = off
        .checked_add(16)
        .ok_or_else(|| CrismError::invalid_data("VHDX", "GUID offset overflow"))?;
    let s = data
        .get(off..end)
        .ok_or_else(|| CrismError::bad_format("VHDX", "EOF reading GUID"))?;
    let mut b = [0u8; 16];
    b.copy_from_slice(s);
    Ok(Guid::from_bytes_le(b))
}

fn atomic_write_vhdx(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    if !parent.as_os_str().is_empty() {
        fs::create_dir_all(parent)?;
    }
    let fname = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "disk.vhdx".to_string());
    let tmp = parent.join(format!(".{fname}.crism.tmp"));
    let write_res = (|| -> Result<()> {
        let mut f = File::create(&tmp)?;
        f.write_all(bytes)?;
        f.flush()?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(CrismError::from(err));
    }
    Ok(())
}

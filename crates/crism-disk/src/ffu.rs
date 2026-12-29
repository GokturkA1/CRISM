//! FFU (Full Flash Update) v1, compressed v2 (`XPRESS Plain` = `3`), and
//! multi-store extension reader, writer, optimizer, and raw `.sfu` byte-slice
//! splitter.
//!
//! Reference: `specs_26H2/04_ffu_vhd.md` §1 and `00_26H2_delta_summary.md` §1.
//! All multi-byte fields are Little-Endian (LE).

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use crism_codecs::xpress_plain;
use crism_types::{BlockDevice, CrismError, Result, SignatureVerifier, VerifyStatus};
use sha2::{Digest, Sha256};

/// `SECURITY_HEADER.cbSize` (32 bytes).
pub const SECURITY_HEADER_SIZE: usize = 0x20;
/// `SECURITY_HEADER.signature` (12 ASCII bytes, trailing space).
pub const SECURITY_SIGNATURE: &[u8; 12] = b"SignedImage ";
/// `CALG_SHA_256` algorithm identifier required by FFU.
pub const CALG_SHA_256: u32 = 0x0000_800C;
/// Maximum allowed `dwChunkSizeInKb` (`0x3F_FFFF`).
pub const MAX_CHUNK_SIZE_KB: u32 = 0x003F_FFFF;
/// Default FFU chunk size in KiB (`128 KiB`).
pub const DEFAULT_CHUNK_SIZE_KB: u32 = 128;

/// `IMAGE_HEADER.signature` (12 ASCII bytes, two trailing spaces).
pub const IMAGE_SIGNATURE: &[u8; 12] = b"ImageFlash  ";
/// `IMAGE_HEADER.cbSize` for v1 images.
pub const IMAGE_HEADER_SIZE_V1: u32 = 0x18;
/// `IMAGE_HEADER.cbSize` for extended images carrying `DeviceTargetInfo` records.
pub const IMAGE_HEADER_SIZE_EXT: u32 = 0x1C;

/// Base `STORE_HEADER` length (`248` bytes).
pub const STORE_HEADER_BASE_SIZE: usize = 0xF8;
/// Compressed `STORE_HEADER` length (`252` bytes, Extension A).
pub const STORE_HEADER_COMPRESSED_SIZE: usize = 0xFC;
/// Fixed byte length of Extension B (`MajorVersion == 2 && FullFlashMajorVersion != 3`).
pub const STORE_HEADER_EXT_B_FIXED_BYTES: usize = 16;

/// `BLOCK_DATA_ENTRY` disk access method: offset from start of disk.
pub const DISK_BEGIN: u32 = 0;
/// `BLOCK_DATA_ENTRY` disk access method: offset from end of disk.
pub const DISK_END: u32 = 2;

/// Observed undocumented flag bit (`[DOĞRULANMADI]`) preserved verbatim.
pub const COMPRESSED_ENTRY_FLAG_UNKNOWN_02: u32 = 0x02;

/// `4 MiB` copy buffer used by `.sfu` raw byte-slice splitting (`04 §1.4`).
pub const SFU_COPY_BUFFER_BYTES: usize = 4 * 1024 * 1024;

/// Compression algorithm encoded in Extension A (`STORE_HEADER+0xF8`).
///
/// NOTE: Value `3` is NT `RtlCompressBuffer` **XPRESS Plain** (`0x0003`), NOT WIM `LZMS`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FfuCompression {
    /// Uncompressed blocks (`0`).
    None,
    /// XPRESS Plain (`3`).
    XpressPlain,
}

impl FfuCompression {
    /// Returns the raw FFU `CompressionAlgorithm` code.
    #[must_use]
    pub const fn to_code(self) -> u32 {
        match self {
            Self::None => 0,
            Self::XpressPlain => 3,
        }
    }

    /// Validates a raw `u32` `CompressionAlgorithm` field from Extension A.
    pub fn from_code(raw: u32) -> Result<Self> {
        if (raw >> 16) != 0 {
            return Err(CrismError::unsupported_compression(format!(
                "FFU CompressionAlgorithm upper 16 bits must be zero, got 0x{raw:08X}"
            )));
        }
        match raw & 0xFFFF {
            0 => Ok(Self::None),
            3 => Ok(Self::XpressPlain),
            other => Err(CrismError::unsupported_compression(format!(
                "FFU CompressionAlgorithm {other} is not supported (expected 0=None or 3=XPRESS Plain)"
            ))),
        }
    }
}

/// Parsed `SECURITY_HEADER` (`0x20` bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityHeader {
    /// Header size (`0x20`).
    pub cb_size: u32,
    /// Chunk size in KiB (`1..=0x3FFFFF`).
    pub chunk_size_kb: u32,
    /// Hash algorithm ID (`0x0000800C` = `CALG_SHA_256`).
    pub alg_id: u32,
    /// Byte length of the optional Authenticode catalog payload.
    pub catalog_size: u32,
    /// Byte length of the SHA-256 hash table (`chunk_count << 5`).
    pub hash_table_size: u32,
}

impl SecurityHeader {
    /// Parses a `SECURITY_HEADER` from the start of `data`.
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < SECURITY_HEADER_SIZE {
            return Err(CrismError::bad_format(
                "FFU",
                format!(
                    "SECURITY_HEADER truncated: {} < {SECURITY_HEADER_SIZE}",
                    data.len()
                ),
            ));
        }
        let cb_size = read_u32_le(data, 0x00)?;
        if cb_size != SECURITY_HEADER_SIZE as u32 {
            return Err(CrismError::bad_format(
                "FFU",
                format!("unexpected SECURITY_HEADER.cbSize: 0x{cb_size:X} (expected 0x20)"),
            ));
        }
        if &data[0x04..0x10] != SECURITY_SIGNATURE {
            return Err(CrismError::bad_format(
                "FFU",
                "invalid SECURITY_HEADER signature (expected \"SignedImage \")",
            ));
        }
        let chunk_size_kb = read_u32_le(data, 0x10)?;
        if chunk_size_kb == 0 || chunk_size_kb > MAX_CHUNK_SIZE_KB {
            return Err(CrismError::invalid_data(
                "FFU",
                format!(
                    "invalid dwChunkSizeInKb {chunk_size_kb} (must be 1..=0x{MAX_CHUNK_SIZE_KB:X})"
                ),
            ));
        }
        let alg_id = read_u32_le(data, 0x14)?;
        if alg_id != CALG_SHA_256 {
            return Err(CrismError::bad_format(
                "FFU",
                format!(
                    "unsupported SECURITY_HEADER.dwAlgId 0x{alg_id:08X} (expected 0x{CALG_SHA_256:08X})"
                ),
            ));
        }
        let catalog_size = read_u32_le(data, 0x18)?;
        let hash_table_size = read_u32_le(data, 0x1C)?;
        if hash_table_size % 32 != 0 {
            return Err(CrismError::invalid_data(
                "FFU",
                format!("dwHashTableSize {hash_table_size} is not a multiple of 32 bytes"),
            ));
        }
        Ok(Self {
            cb_size,
            chunk_size_kb,
            alg_id,
            catalog_size,
            hash_table_size,
        })
    }

    /// Serializes this header into 32 LE bytes.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SECURITY_HEADER_SIZE] {
        let mut out = [0u8; SECURITY_HEADER_SIZE];
        out[0x00..0x04].copy_from_slice(&self.cb_size.to_le_bytes());
        out[0x04..0x10].copy_from_slice(SECURITY_SIGNATURE);
        out[0x10..0x14].copy_from_slice(&self.chunk_size_kb.to_le_bytes());
        out[0x14..0x18].copy_from_slice(&self.alg_id.to_le_bytes());
        out[0x18..0x1C].copy_from_slice(&self.catalog_size.to_le_bytes());
        out[0x1C..0x20].copy_from_slice(&self.hash_table_size.to_le_bytes());
        out
    }

    /// Returns the chunk size in bytes (`dwChunkSizeInKb << 10`).
    pub fn chunk_size_bytes(&self) -> Result<usize> {
        let kb = usize::try_from(self.chunk_size_kb)
            .map_err(|_| CrismError::invalid_data("FFU", "chunk_size_kb overflow"))?;
        kb.checked_shl(10)
            .ok_or_else(|| CrismError::invalid_data("FFU", "chunk_size_bytes overflow"))
    }
}

/// Opaque passthrough `DeviceTargetInfo` record (`7 × u32 LE` length header + 7 raw fields).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceTargetInfo {
    /// Raw length-prefixed payload slices preserved byte-for-byte.
    pub fields: [Vec<u8>; 7],
}

impl DeviceTargetInfo {
    /// Parses one `DeviceTargetInfo` record starting at `data[*offset..]`.
    pub fn parse(data: &[u8], offset: &mut usize) -> Result<Self> {
        let mut lengths = [0usize; 7];
        for (i, slot) in lengths.iter_mut().enumerate() {
            let pos = (*offset).checked_add(i * 4).ok_or_else(|| {
                CrismError::invalid_data("FFU", "DeviceTargetInfo offset overflow")
            })?;
            let raw_len = read_u32_le(data, pos)?;
            *slot = usize::try_from(raw_len)
                .map_err(|_| CrismError::invalid_data("FFU", "DeviceTargetInfo length overflow"))?;
        }
        let mut cursor = (*offset)
            .checked_add(28)
            .ok_or_else(|| CrismError::invalid_data("FFU", "DeviceTargetInfo header overflow"))?;
        let mut fields: [Vec<u8>; 7] = Default::default();
        for (i, &flen) in lengths.iter().enumerate() {
            let end = cursor.checked_add(flen).ok_or_else(|| {
                CrismError::invalid_data("FFU", "DeviceTargetInfo field overflow")
            })?;
            let slice = data.get(cursor..end).ok_or_else(|| {
                CrismError::invalid_data("FFU", "DeviceTargetInfo field truncated")
            })?;
            fields[i] = slice.to_vec();
            cursor = end;
        }
        *offset = cursor;
        Ok(Self { fields })
    }

    /// Appends this record verbatim to `out`.
    pub fn write_to(&self, out: &mut Vec<u8>) -> Result<()> {
        for field in &self.fields {
            let len = u32::try_from(field.len())
                .map_err(|_| CrismError::invalid_data("FFU", "DeviceTargetInfo field > u32"))?;
            out.extend_from_slice(&len.to_le_bytes());
        }
        for field in &self.fields {
            out.extend_from_slice(field);
        }
        Ok(())
    }
}

/// Parsed `IMAGE_HEADER` (`0x18` or `0x1C` bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageHeader {
    /// Header size (`0x18` or `0x1C`).
    pub cb_size: u32,
    /// Byte length of the UTF-8 INI manifest.
    pub manifest_length: u32,
    /// Chunk size in KiB.
    pub chunk_size_kb: u32,
    /// Optional raw `DeviceTargetInfo` records (`cbSize == 0x1C`).
    pub device_target_infos: Vec<DeviceTargetInfo>,
}

impl ImageHeader {
    /// Parses `IMAGE_HEADER`, manifest bytes, and optional `DeviceTargetInfo` records
    /// from `data[start..]`. Returns `(header, manifest_utf8, end_offset)`.
    pub fn parse(data: &[u8], start: usize) -> Result<(Self, String, usize)> {
        let base_end = start
            .checked_add(IMAGE_HEADER_SIZE_V1 as usize)
            .ok_or_else(|| CrismError::invalid_data("FFU", "IMAGE_HEADER offset overflow"))?;
        let base = data.get(start..base_end).ok_or_else(|| {
            CrismError::bad_format("FFU", "IMAGE_HEADER truncated before 0x18 bytes")
        })?;
        let cb_size = read_u32_le(base, 0x00)?;
        if cb_size != IMAGE_HEADER_SIZE_V1 && cb_size != IMAGE_HEADER_SIZE_EXT {
            return Err(CrismError::bad_format(
                "FFU",
                format!("unexpected IMAGE_HEADER.cbSize 0x{cb_size:X} (expected 0x18 or 0x1C)"),
            ));
        }
        if &base[0x04..0x10] != IMAGE_SIGNATURE {
            return Err(CrismError::bad_format(
                "FFU",
                "invalid IMAGE_HEADER signature (expected \"ImageFlash  \")",
            ));
        }
        let manifest_length = read_u32_le(base, 0x10)?;
        let chunk_size_kb = read_u32_le(base, 0x14)?;
        let (target_count, mut cursor) = if cb_size == IMAGE_HEADER_SIZE_EXT {
            let cnt = read_u32_le(data, base_end)?;
            let next = base_end.checked_add(4).ok_or_else(|| {
                CrismError::invalid_data("FFU", "IMAGE_HEADER ext offset overflow")
            })?;
            (cnt, next)
        } else {
            (0, base_end)
        };

        let man_len = usize::try_from(manifest_length)
            .map_err(|_| CrismError::invalid_data("FFU", "manifest length overflow"))?;
        let man_end = cursor
            .checked_add(man_len)
            .ok_or_else(|| CrismError::invalid_data("FFU", "manifest end overflow"))?;
        let man_bytes = data
            .get(cursor..man_end)
            .ok_or_else(|| CrismError::bad_format("FFU", "FFU manifest truncated"))?;
        let manifest = std::str::from_utf8(man_bytes)
            .map_err(|e| CrismError::bad_format("FFU", format!("manifest not valid UTF-8: {e}")))?
            .to_string();
        cursor = man_end;

        let mut device_target_infos = Vec::new();
        for _ in 0..target_count {
            device_target_infos.push(DeviceTargetInfo::parse(data, &mut cursor)?);
        }

        Ok((
            Self {
                cb_size,
                manifest_length,
                chunk_size_kb,
                device_target_infos,
            },
            manifest,
            cursor,
        ))
    }
}

/// Helper for generating and querying FFU UTF-8 INI manifests while strictly
/// preserving the literal **`IsManiOSStore`** key spelling (`04 §1.2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FfuManifest {
    /// Raw UTF-8 INI text preserved verbatim when loaded from disk.
    pub raw: String,
}

/// Parameters for generating a standard UTF-8 INI FFU manifest.
#[derive(Debug, Clone, Copy)]
pub struct FfuManifestParams<'a> {
    /// Manifest version string (e.g. `"2.0"`).
    pub version: &'a str,
    /// Human-readable description.
    pub description: &'a str,
    /// `DevicePlatformId0` value.
    pub platform_id: &'a str,
    /// `FullFlashMajorVersion` (`2` uncompressed, `3` compressed).
    pub full_flash_major: u16,
    /// `FullFlashMinorVersion`.
    pub full_flash_minor: u16,
    /// Target logical sector size in bytes.
    pub sector_size: u32,
    /// Minimum target sector count.
    pub min_sector_count: u64,
    /// Exact literal `IsManiOSStore` flag (`True` / `False`).
    pub is_mani_os_store: bool,
}

impl FfuManifest {
    /// Builds a standard FFU manifest with the exact literal `IsManiOSStore` key.
    #[must_use]
    pub fn build(params: FfuManifestParams<'_>) -> Self {
        let os_flag = if params.is_mani_os_store {
            "True"
        } else {
            "False"
        };
        let raw = format!(
            "[FullFlash]\r\n\
             Version = {}\r\n\
             Description = {}\r\n\
             DevicePlatformId0 = {}\r\n\
             FullFlashMajorVersion = {}\r\n\
             FullFlashMinorVersion = {}\r\n\
             NumberOfStores = 1\r\n\
             \r\n\
             [Store]\r\n\
             StoreId = OS\r\n\
             StoreIndex = 0\r\n\
             SectorSize = {}\r\n\
             MinSectorCount = {}\r\n\
             IsManiOSStore = {os_flag}\r\n",
            params.version,
            params.description,
            params.platform_id,
            params.full_flash_major,
            params.full_flash_minor,
            params.sector_size,
            params.min_sector_count,
        );
        Self { raw }
    }

    /// Reads the raw string value of a key from the INI manifest without altering spelling.
    #[must_use]
    pub fn get_value(&self, key: &str) -> Option<&str> {
        for line in self.raw.lines() {
            let trimmed = line.trim();
            if let Some((k, v)) = trimmed.split_once('=') {
                if k.trim() == key {
                    return Some(v.trim());
                }
            }
        }
        None
    }

    /// Parses `MinSectorCount` if present.
    #[must_use]
    pub fn min_sector_count(&self) -> Option<u64> {
        self.get_value("MinSectorCount")?.parse::<u64>().ok()
    }

    /// Parses `SectorSize` if present.
    #[must_use]
    pub fn sector_size(&self) -> Option<u32> {
        self.get_value("SectorSize")?.parse::<u32>().ok()
    }
}

/// Optional Extension B fields (`MajorVersion == 2 && FullFlashMajorVersion != 3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultiStoreExtension {
    /// Store count (only `1` is accepted by reader).
    pub number_of_stores: u16,
    /// 0-based store index.
    pub store_index: u16,
    /// Payload size of this store in bytes.
    pub store_payload_size: u64,
    /// Target device path decoded from UTF-16LE (`DevicePathLength` code units).
    pub device_path: String,
}

/// Parsed `STORE_HEADER` (`0xF8` base + Extension A or Extension B).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreHeader {
    /// `0` = Full image.
    pub update_type: u32,
    /// Must be `1` or `2`.
    pub major_version: u16,
    /// Must be `0`.
    pub minor_version: u16,
    /// `2` = uncompressed, `3` = compressed FFU v2.
    pub full_flash_major_version: u16,
    /// Sub-version (`0`).
    pub full_flash_minor_version: u16,
    /// NUL-separated ASCII platform IDs stored in `[0x0C..0xCC]`.
    pub platform_id: [u8; 192],
    /// Block size in bytes (typically `128 KiB`).
    pub block_size_in_bytes: u32,
    /// Number of write descriptors.
    pub write_descriptor_count: u32,
    /// Total byte length of write descriptors.
    pub write_descriptor_length: u32,
    /// Number of validation descriptors.
    pub validate_descriptor_count: u32,
    /// Total byte length of validation descriptors.
    pub validate_descriptor_length: u32,
    /// Initial table index.
    pub initial_table_index: u32,
    /// Initial table count.
    pub initial_table_count: u32,
    /// Flash-only table index.
    pub flash_only_table_index: u32,
    /// Flash-only table count.
    pub flash_only_table_count: u32,
    /// Final table index.
    pub final_table_index: u32,
    /// Final table count.
    pub final_table_count: u32,
    /// Extension A compression algorithm (`MajorVersion == 1 && FullFlashMajorVersion == 3`).
    pub compression: Option<FfuCompression>,
    /// Extension B multi-store metadata (`MajorVersion == 2 && FullFlashMajorVersion != 3`).
    pub multi_store: Option<MultiStoreExtension>,
}

impl StoreHeader {
    /// Parses a `STORE_HEADER` (and its version extension) starting at `data[start..]`.
    /// Returns `(header, next_offset)`.
    pub fn parse(data: &[u8], start: usize) -> Result<(Self, usize)> {
        let base_end = start
            .checked_add(STORE_HEADER_BASE_SIZE)
            .ok_or_else(|| CrismError::invalid_data("FFU", "STORE_HEADER offset overflow"))?;
        let base = data
            .get(start..base_end)
            .ok_or_else(|| CrismError::bad_format("FFU", "STORE_HEADER truncated before 0xF8 B"))?;

        let update_type = read_u32_le(base, 0x00)?;
        let major_version = read_u16_le(base, 0x04)?;
        let minor_version = read_u16_le(base, 0x06)?;
        let full_flash_major_version = read_u16_le(base, 0x08)?;
        let full_flash_minor_version = read_u16_le(base, 0x0A)?;

        if !matches!(major_version, 1 | 2) {
            return Err(CrismError::bad_format(
                "FFU",
                format!("unsupported STORE_HEADER.MajorVersion {major_version} (expected 1 or 2)"),
            ));
        }
        if minor_version != 0 {
            return Err(CrismError::bad_format(
                "FFU",
                format!("unsupported STORE_HEADER.MinorVersion {minor_version} (expected 0)"),
            ));
        }
        if major_version == 2 && full_flash_major_version == 3 {
            return Err(CrismError::bad_format(
                "FFU",
                "invalid STORE_HEADER combination: MajorVersion == 2 && FullFlashMajorVersion == 3",
            ));
        }

        let mut platform_id = [0u8; 192];
        platform_id.copy_from_slice(&base[0x0C..0xCC]);

        let block_size_in_bytes = read_u32_le(base, 0xCC)?;
        if block_size_in_bytes == 0 {
            return Err(CrismError::invalid_data(
                "FFU",
                "STORE_HEADER.BlockSizeInBytes must be non-zero",
            ));
        }

        let write_descriptor_count = read_u32_le(base, 0xD0)?;
        let write_descriptor_length = read_u32_le(base, 0xD4)?;
        let validate_descriptor_count = read_u32_le(base, 0xD8)?;
        let validate_descriptor_length = read_u32_le(base, 0xDC)?;
        let initial_table_index = read_u32_le(base, 0xE0)?;
        let initial_table_count = read_u32_le(base, 0xE4)?;
        let flash_only_table_index = read_u32_le(base, 0xE8)?;
        let flash_only_table_count = read_u32_le(base, 0xEC)?;
        let final_table_index = read_u32_le(base, 0xF0)?;
        let final_table_count = read_u32_le(base, 0xF4)?;

        let mut cursor = base_end;
        let mut compression = None;
        let mut multi_store = None;

        if major_version == 1 && full_flash_major_version == 3 {
            // Extension A: total 0xFC bytes.
            let alg_raw = read_u32_le(data, cursor)?;
            compression = Some(FfuCompression::from_code(alg_raw)?);
            cursor = cursor.checked_add(4).ok_or_else(|| {
                CrismError::invalid_data("FFU", "STORE_HEADER ext A offset overflow")
            })?;
        } else if major_version == 2 && full_flash_major_version != 3 {
            // Extension B: +16 fixed bytes (0xF8..0x108), where the first UTF-16LE
            // code unit of DevicePath occupies the final 2 bytes (0x106..0x108).
            let fixed_end = cursor
                .checked_add(STORE_HEADER_EXT_B_FIXED_BYTES)
                .ok_or_else(|| {
                    CrismError::invalid_data("FFU", "STORE_HEADER ext B offset overflow")
                })?;
            let ext = data.get(cursor..fixed_end).ok_or_else(|| {
                CrismError::bad_format("FFU", "STORE_HEADER Extension B truncated")
            })?;
            let number_of_stores = read_u16_le(ext, 0x00)?;
            if number_of_stores != 1 {
                return Err(CrismError::unsupported(format!(
                    "multi-store FFU with NumberOfStores={number_of_stores} is not supported (only 1)"
                )));
            }
            let store_index = read_u16_le(ext, 0x02)?;
            let store_payload_size = read_u64_le(ext, 0x04)?;
            let device_path_len_units = usize::from(read_u16_le(ext, 0x0C)?);
            let path_start = cursor
                .checked_add(0x0E)
                .ok_or_else(|| CrismError::invalid_data("FFU", "DevicePath start overflow"))?;
            let path_bytes_len = device_path_len_units.checked_mul(2).ok_or_else(|| {
                CrismError::invalid_data("FFU", "DevicePath byte length overflow")
            })?;
            let path_end = path_start
                .checked_add(path_bytes_len)
                .ok_or_else(|| CrismError::invalid_data("FFU", "DevicePath end overflow"))?;
            let path_bytes = data.get(path_start..path_end).ok_or_else(|| {
                CrismError::bad_format("FFU", "STORE_HEADER Extension B DevicePath truncated")
            })?;
            let mut u16s = Vec::with_capacity(device_path_len_units);
            for chunk in path_bytes.chunks_exact(2) {
                u16s.push(u16::from_le_bytes([chunk[0], chunk[1]]));
            }
            let device_path = String::from_utf16(&u16s).map_err(|e| {
                CrismError::bad_format("FFU", format!("invalid UTF-16LE DevicePath: {e}"))
            })?;
            // Do not double-read the first UTF-16 code unit that overlaps the last
            // 2 bytes of the 16-byte fixed extension (`0x106..0x108`).
            cursor = path_end.max(fixed_end);
            multi_store = Some(MultiStoreExtension {
                number_of_stores,
                store_index,
                store_payload_size,
                device_path,
            });
        }

        Ok((
            Self {
                update_type,
                major_version,
                minor_version,
                full_flash_major_version,
                full_flash_minor_version,
                platform_id,
                block_size_in_bytes,
                write_descriptor_count,
                write_descriptor_length,
                validate_descriptor_count,
                validate_descriptor_length,
                initial_table_index,
                initial_table_count,
                flash_only_table_index,
                flash_only_table_count,
                final_table_index,
                final_table_count,
                compression,
                multi_store,
            },
            cursor,
        ))
    }

    /// Serializes this `STORE_HEADER` and its active extension into `out`.
    pub fn write_to(&self, out: &mut Vec<u8>) -> Result<()> {
        let mut base = [0u8; STORE_HEADER_BASE_SIZE];
        base[0x00..0x04].copy_from_slice(&self.update_type.to_le_bytes());
        base[0x04..0x06].copy_from_slice(&self.major_version.to_le_bytes());
        base[0x06..0x08].copy_from_slice(&self.minor_version.to_le_bytes());
        base[0x08..0x0A].copy_from_slice(&self.full_flash_major_version.to_le_bytes());
        base[0x0A..0x0C].copy_from_slice(&self.full_flash_minor_version.to_le_bytes());
        base[0x0C..0xCC].copy_from_slice(&self.platform_id);
        base[0xCC..0xD0].copy_from_slice(&self.block_size_in_bytes.to_le_bytes());
        base[0xD0..0xD4].copy_from_slice(&self.write_descriptor_count.to_le_bytes());
        base[0xD4..0xD8].copy_from_slice(&self.write_descriptor_length.to_le_bytes());
        base[0xD8..0xDC].copy_from_slice(&self.validate_descriptor_count.to_le_bytes());
        base[0xDC..0xE0].copy_from_slice(&self.validate_descriptor_length.to_le_bytes());
        base[0xE0..0xE4].copy_from_slice(&self.initial_table_index.to_le_bytes());
        base[0xE4..0xE8].copy_from_slice(&self.initial_table_count.to_le_bytes());
        base[0xE8..0xEC].copy_from_slice(&self.flash_only_table_index.to_le_bytes());
        base[0xEC..0xF0].copy_from_slice(&self.flash_only_table_count.to_le_bytes());
        base[0xF0..0xF4].copy_from_slice(&self.final_table_index.to_le_bytes());
        base[0xF4..0xF8].copy_from_slice(&self.final_table_count.to_le_bytes());
        out.extend_from_slice(&base);

        if self.major_version == 1 && self.full_flash_major_version == 3 {
            let alg = self.compression.unwrap_or(FfuCompression::None).to_code();
            out.extend_from_slice(&alg.to_le_bytes());
        } else if self.major_version == 2 && self.full_flash_major_version != 3 {
            let ext = self.multi_store.as_ref().ok_or_else(|| {
                CrismError::invalid_argument("MajorVersion 2 requires multi_store extension")
            })?;
            let units: Vec<u16> = ext.device_path.encode_utf16().collect();
            let unit_len = u16::try_from(units.len()).map_err(|_| {
                CrismError::invalid_data("FFU", "DevicePath exceeds u16 UTF-16 code units")
            })?;
            out.extend_from_slice(&ext.number_of_stores.to_le_bytes());
            out.extend_from_slice(&ext.store_index.to_le_bytes());
            out.extend_from_slice(&ext.store_payload_size.to_le_bytes());
            out.extend_from_slice(&unit_len.to_le_bytes());
            if units.is_empty() {
                // Pad final 2 bytes of the 16-byte fixed extension when DevicePath is empty.
                out.extend_from_slice(&0u16.to_le_bytes());
            } else {
                for u in units {
                    out.extend_from_slice(&u.to_le_bytes());
                }
            }
        }
        Ok(())
    }

    /// Returns the list of ASCII platform IDs stored in `PlatformId`.
    #[must_use]
    pub fn platform_ids(&self) -> Vec<String> {
        self.platform_id
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect()
    }
}

/// Target location entry for a block write descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskLocation {
    /// `DISK_BEGIN` (`0`) or `DISK_END` (`2`).
    pub access_method: u32,
    /// Block index relative to the start or end of the target device.
    pub block_index: u32,
}

/// Parsed `BLOCK_DATA_ENTRY` (uncompressed or compressed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockDataEntry {
    /// Uncompressed entry (`8 + LocationCount * 8` bytes).
    Uncompressed {
        /// Number of consecutive blocks carried in this payload.
        block_count: u32,
        /// Destination disk locations.
        locations: Vec<DiskLocation>,
    },
    /// Compressed entry (`12 + LocationCount * 8` bytes; `LocationCount == 1` → `0x14` bytes).
    Compressed {
        /// Number of chunks carried.
        chunk_count: u32,
        /// Byte size of the stored payload (compressed or raw if `CompressionAlgorithm == 0`).
        data_size: u32,
        /// Raw flags preserved verbatim (`0x02` bit passed through unchanged).
        flags: u32,
        /// Primary destination block index (`+0x10`).
        block_index: u32,
        /// Extra location pairs when `LocationCount > 1` (raw passthrough).
        extra_locations: Vec<(u32, u32)>,
    },
}

impl BlockDataEntry {
    /// Returns the serialized byte size of this entry.
    pub fn serialized_len(&self) -> Result<usize> {
        match self {
            Self::Uncompressed { locations, .. } => locations
                .len()
                .checked_mul(8)
                .and_then(|n| n.checked_add(8))
                .ok_or_else(|| CrismError::invalid_data("FFU", "entry size overflow")),
            Self::Compressed {
                extra_locations, ..
            } => extra_locations
                .len()
                .checked_add(1)
                .and_then(|c| c.checked_mul(8))
                .and_then(|n| n.checked_add(12))
                .ok_or_else(|| CrismError::invalid_data("FFU", "entry size overflow")),
        }
    }

    /// Serializes this entry into `out`.
    pub fn write_to(&self, out: &mut Vec<u8>) -> Result<()> {
        match self {
            Self::Uncompressed {
                block_count,
                locations,
            } => {
                let loc_cnt = u32::try_from(locations.len())
                    .map_err(|_| CrismError::invalid_data("FFU", "LocationCount exceeds u32"))?;
                out.extend_from_slice(&loc_cnt.to_le_bytes());
                out.extend_from_slice(&block_count.to_le_bytes());
                for loc in locations {
                    out.extend_from_slice(&loc.access_method.to_le_bytes());
                    out.extend_from_slice(&loc.block_index.to_le_bytes());
                }
            }
            Self::Compressed {
                chunk_count,
                data_size,
                flags,
                block_index,
                extra_locations,
            } => {
                let loc_cnt = u32::try_from(extra_locations.len().saturating_add(1))
                    .map_err(|_| CrismError::invalid_data("FFU", "LocationCount exceeds u32"))?;
                out.extend_from_slice(&loc_cnt.to_le_bytes());
                out.extend_from_slice(&chunk_count.to_le_bytes());
                out.extend_from_slice(&data_size.to_le_bytes());
                out.extend_from_slice(&flags.to_le_bytes());
                out.extend_from_slice(&block_index.to_le_bytes());
                for &(method, idx) in extra_locations {
                    out.extend_from_slice(&method.to_le_bytes());
                    out.extend_from_slice(&idx.to_le_bytes());
                }
            }
        }
        Ok(())
    }

    fn parse(
        data: &[u8],
        offset: &mut usize,
        is_compressed: bool,
        warnings: &mut Vec<String>,
    ) -> Result<Self> {
        let loc_count = read_u32_le(data, *offset)? as usize;
        if loc_count == 0 {
            return Err(CrismError::invalid_data(
                "FFU",
                "BLOCK_DATA_ENTRY.LocationCount must be >= 1",
            ));
        }

        if is_compressed {
            let entry_len = loc_count
                .checked_mul(8)
                .and_then(|n| n.checked_add(12))
                .ok_or_else(|| CrismError::invalid_data("FFU", "compressed entry size overflow"))?;
            let end = (*offset)
                .checked_add(entry_len)
                .ok_or_else(|| CrismError::invalid_data("FFU", "compressed entry end overflow"))?;
            let slice = data.get(*offset..end).ok_or_else(|| {
                CrismError::bad_format("FFU", "compressed BLOCK_DATA_ENTRY truncated")
            })?;
            let chunk_count = read_u32_le(slice, 0x04)?;
            let data_size = read_u32_le(slice, 0x08)?;
            let flags = read_u32_le(slice, 0x0C)?;
            if (flags & !COMPRESSED_ENTRY_FLAG_UNKNOWN_02) != 0 {
                warnings.push(format!(
                    "BLOCK_DATA_ENTRY carries unrecognized high flag bits: 0x{flags:08X} (preserved verbatim)"
                ));
            }
            let block_index = read_u32_le(slice, 0x10)?;
            let mut extra_locations = Vec::with_capacity(loc_count.saturating_sub(1));
            for i in 1..loc_count {
                let pos = 0x14 + (i - 1) * 8;
                let method = read_u32_le(slice, pos)?;
                let idx = read_u32_le(slice, pos + 4)?;
                extra_locations.push((method, idx));
            }
            *offset = end;
            Ok(Self::Compressed {
                chunk_count,
                data_size,
                flags,
                block_index,
                extra_locations,
            })
        } else {
            let entry_len = loc_count
                .checked_mul(8)
                .and_then(|n| n.checked_add(8))
                .ok_or_else(|| {
                    CrismError::invalid_data("FFU", "uncompressed entry size overflow")
                })?;
            let end = (*offset).checked_add(entry_len).ok_or_else(|| {
                CrismError::invalid_data("FFU", "uncompressed entry end overflow")
            })?;
            let slice = data.get(*offset..end).ok_or_else(|| {
                CrismError::bad_format("FFU", "uncompressed BLOCK_DATA_ENTRY truncated")
            })?;
            let block_count = read_u32_le(slice, 0x04)?;
            let mut locations = Vec::with_capacity(loc_count);
            for i in 0..loc_count {
                let pos = 0x08 + i * 8;
                let access_method = read_u32_le(slice, pos)?;
                let block_index = read_u32_le(slice, pos + 4)?;
                locations.push(DiskLocation {
                    access_method,
                    block_index,
                });
            }
            *offset = end;
            Ok(Self::Uncompressed {
                block_count,
                locations,
            })
        }
    }
}

/// Reader for FFU v1, compressed v2, and multi-store containers.
#[derive(Debug, Clone)]
pub struct FfuReader {
    /// Raw backing bytes of the FFU container.
    raw: Vec<u8>,
    /// Parsed `SECURITY_HEADER`.
    pub security_header: SecurityHeader,
    /// Optional raw catalog bytes (`dwCatalogSize`).
    pub catalog: Vec<u8>,
    /// Raw SHA-256 hash table bytes (`dwHashTableSize`).
    pub hash_table: Vec<u8>,
    /// Aligned offset where `IMAGE_HEADER` begins (start of SHA-256 coverage).
    pub payload_start: usize,
    /// Parsed `IMAGE_HEADER`.
    pub image_header: ImageHeader,
    /// Parsed UTF-8 INI manifest (preserving `IsManiOSStore`).
    pub manifest: FfuManifest,
    /// Parsed `STORE_HEADER`.
    pub store_header: StoreHeader,
    /// Parsed write descriptor entries.
    pub write_entries: Vec<BlockDataEntry>,
    /// Raw validation descriptor bytes (preserved verbatim).
    pub validation_descriptors: Vec<u8>,
    /// Chunk-aligned offset where block payloads begin.
    pub data_start: usize,
    /// Non-fatal warnings encountered while parsing (e.g., unrecognized flag bits).
    pub warnings: Vec<String>,
}

impl FfuReader {
    /// Opens an FFU file from disk.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let bytes = fs::read(path.as_ref())?;
        Self::from_bytes(bytes)
    }

    /// Parses an FFU container from raw bytes.
    pub fn from_bytes(raw: Vec<u8>) -> Result<Self> {
        let security_header = SecurityHeader::parse(&raw)?;
        let chunk_size = security_header.chunk_size_bytes()?;

        let cat_end = SECURITY_HEADER_SIZE
            .checked_add(security_header.catalog_size as usize)
            .ok_or_else(|| CrismError::invalid_data("FFU", "catalog end overflow"))?;
        let catalog = raw
            .get(SECURITY_HEADER_SIZE..cat_end)
            .ok_or_else(|| CrismError::bad_format("FFU", "FFU catalog truncated"))?
            .to_vec();

        let ht_end = cat_end
            .checked_add(security_header.hash_table_size as usize)
            .ok_or_else(|| CrismError::invalid_data("FFU", "hash table end overflow"))?;
        let hash_table = raw
            .get(cat_end..ht_end)
            .ok_or_else(|| CrismError::bad_format("FFU", "FFU hash table truncated"))?
            .to_vec();

        let payload_start = align_up(ht_end, chunk_size)?;
        if raw.len() < payload_start {
            return Err(CrismError::bad_format(
                "FFU",
                format!(
                    "FFU truncated before payload_start ({} < {payload_start})",
                    raw.len()
                ),
            ));
        }

        let hashed_len = raw.len() - payload_start;
        if (hashed_len & 0x7F) != 0 || (hashed_len % chunk_size) != 0 {
            return Err(CrismError::invalid_data(
                "FFU",
                format!(
                    "hashed region length {hashed_len} is not aligned to chunk size {chunk_size}"
                ),
            ));
        }
        let expected_chunks = hashed_len / chunk_size;
        let expected_ht_size = expected_chunks
            .checked_shl(5)
            .ok_or_else(|| CrismError::invalid_data("FFU", "hash table size overflow"))?;
        if hash_table.len() != expected_ht_size {
            return Err(CrismError::invalid_data(
                "FFU",
                format!(
                    "dwHashTableSize mismatch: header has {}, expected {expected_ht_size} for {expected_chunks} chunk(s)",
                    hash_table.len()
                ),
            ));
        }

        let (image_header, manifest_str, img_end) = ImageHeader::parse(&raw, payload_start)?;
        if image_header.chunk_size_kb != security_header.chunk_size_kb {
            return Err(CrismError::invalid_data(
                "FFU",
                format!(
                    "chunk size mismatch between SECURITY_HEADER ({}) and IMAGE_HEADER ({})",
                    security_header.chunk_size_kb, image_header.chunk_size_kb
                ),
            ));
        }

        let store_start = align_up(img_end, chunk_size)?;
        let (store_header, mut desc_cursor) = StoreHeader::parse(&raw, store_start)?;

        let write_desc_end = desc_cursor
            .checked_add(store_header.write_descriptor_length as usize)
            .ok_or_else(|| CrismError::invalid_data("FFU", "write descriptors end overflow"))?;
        if write_desc_end > raw.len() {
            return Err(CrismError::bad_format(
                "FFU",
                "FFU write descriptors exceed file length",
            ));
        }

        let is_compressed = store_header.full_flash_major_version == 3;
        let mut warnings = Vec::new();
        let mut write_entries = Vec::with_capacity(store_header.write_descriptor_count as usize);
        for _ in 0..store_header.write_descriptor_count {
            write_entries.push(BlockDataEntry::parse(
                &raw,
                &mut desc_cursor,
                is_compressed,
                &mut warnings,
            )?);
        }
        if desc_cursor != write_desc_end {
            return Err(CrismError::invalid_data(
                "FFU",
                format!(
                    "WriteDescriptorLength mismatch: parsed {} bytes, header declares {}",
                    desc_cursor - (write_desc_end - store_header.write_descriptor_length as usize),
                    store_header.write_descriptor_length
                ),
            ));
        }

        let val_end = desc_cursor
            .checked_add(store_header.validate_descriptor_length as usize)
            .ok_or_else(|| {
                CrismError::invalid_data("FFU", "validation descriptors end overflow")
            })?;
        let validation_descriptors = raw
            .get(desc_cursor..val_end)
            .ok_or_else(|| CrismError::bad_format("FFU", "FFU validation descriptors truncated"))?
            .to_vec();

        let data_start = align_up(val_end, chunk_size)?;
        if data_start > raw.len() {
            return Err(CrismError::bad_format(
                "FFU",
                "FFU truncated before block data payload",
            ));
        }

        Ok(Self {
            raw,
            security_header,
            catalog,
            hash_table,
            payload_start,
            image_header,
            manifest: FfuManifest { raw: manifest_str },
            store_header,
            write_entries,
            validation_descriptors,
            data_start,
            warnings,
        })
    }

    /// Calls [`SignatureVerifier::verify_ffu_catalog`] when a catalog is present.
    pub fn verify_catalog(&self, verifier: &dyn SignatureVerifier) -> Result<VerifyStatus> {
        if self.security_header.catalog_size == 0 {
            return Ok(VerifyStatus::Unverified);
        }
        verifier.verify_ffu_catalog(&self.catalog, &self.hash_table)
    }

    /// Verifies every 32-byte SHA-256 entry covering `[payload_start .. file_end)`.
    pub fn verify_integrity(&self) -> Result<()> {
        let chunk_size = self.security_header.chunk_size_bytes()?;
        let hashed = &self.raw[self.payload_start..];
        let num_chunks = hashed.len() / chunk_size;
        for i in 0..num_chunks {
            let chunk = &hashed[i * chunk_size..(i + 1) * chunk_size];
            let digest = Sha256::digest(chunk);
            let expected = &self.hash_table[i * 32..(i + 1) * 32];
            if digest.as_slice() != expected {
                return Err(CrismError::invalid_data(
                    "FFU",
                    format!("IntegrityMismatch: SHA-256 mismatch at chunk {i}"),
                ));
            }
        }
        Ok(())
    }

    /// Returns the raw payload slice for write entry `index` (used by optimizer/tests).
    pub fn read_entry_payload(&self, index: usize) -> Result<Vec<u8>> {
        let block_size = usize::try_from(self.store_header.block_size_in_bytes)
            .map_err(|_| CrismError::invalid_data("FFU", "block_size overflow"))?;
        let mut cursor = self.data_start;
        for (i, entry) in self.write_entries.iter().enumerate() {
            let byte_len = match entry {
                BlockDataEntry::Uncompressed { block_count, .. } => usize::try_from(*block_count)
                    .ok()
                    .and_then(|c| c.checked_mul(block_size))
                    .ok_or_else(|| CrismError::invalid_data("FFU", "payload len overflow"))?,
                BlockDataEntry::Compressed { data_size, .. } => *data_size as usize,
            };
            let end = cursor
                .checked_add(byte_len)
                .ok_or_else(|| CrismError::invalid_data("FFU", "payload offset overflow"))?;
            let slice = self
                .raw
                .get(cursor..end)
                .ok_or_else(|| CrismError::bad_format("FFU", "block payload truncated"))?;
            if i == index {
                return match (entry, self.store_header.compression) {
                    (BlockDataEntry::Compressed { .. }, Some(FfuCompression::XpressPlain)) => {
                        xpress_plain::decompress(slice, block_size)
                    }
                    _ => Ok(slice.to_vec()),
                };
            }
            cursor = end;
        }
        Err(CrismError::file_not_found(format!(
            "FFU block entry index {index}"
        )))
    }

    /// Applies this FFU image onto `dev`, honoring `DISK_BEGIN`/`DISK_END` locations,
    /// optional SHA-256 verification, and the [`SignatureVerifier`] hook.
    pub fn apply_to(
        &self,
        dev: &mut dyn BlockDevice,
        check_integrity: bool,
        verifier: &dyn SignatureVerifier,
    ) -> Result<()> {
        if self.security_header.catalog_size > 0 {
            let _ = self.verify_catalog(verifier)?;
        }
        if check_integrity {
            self.verify_integrity()?;
        }

        if let (Some(min_sectors), Some(sector_size)) = (
            self.manifest.min_sector_count(),
            self.manifest.sector_size(),
        ) {
            let required = min_sectors
                .checked_mul(u64::from(sector_size))
                .ok_or_else(|| CrismError::invalid_data("FFU", "MinSectorCount overflow"))?;
            if dev.len_bytes() < required {
                return Err(CrismError::disk_full(format!(
                    "target device too small: {} < required {required} bytes",
                    dev.len_bytes()
                )));
            }
        }

        let block_size = u64::from(self.store_header.block_size_in_bytes);
        let block_size_usize = usize::try_from(block_size)
            .map_err(|_| CrismError::invalid_data("FFU", "block_size overflow"))?;
        let mut cursor = self.data_start;

        for entry in &self.write_entries {
            match entry {
                BlockDataEntry::Uncompressed {
                    block_count,
                    locations,
                } => {
                    let payload_len = usize::try_from(*block_count)
                        .ok()
                        .and_then(|c| c.checked_mul(block_size_usize))
                        .ok_or_else(|| CrismError::invalid_data("FFU", "payload len overflow"))?;
                    let end = cursor
                        .checked_add(payload_len)
                        .ok_or_else(|| CrismError::invalid_data("FFU", "payload end overflow"))?;
                    let payload = self
                        .raw
                        .get(cursor..end)
                        .ok_or_else(|| CrismError::bad_format("FFU", "block payload truncated"))?;
                    cursor = end;

                    for loc in locations {
                        let offset = resolve_disk_offset(
                            dev.len_bytes(),
                            block_size,
                            *block_count,
                            loc.access_method,
                            loc.block_index,
                        )?;
                        dev.write_at(offset, payload)?;
                    }
                }
                BlockDataEntry::Compressed {
                    data_size,
                    block_index,
                    extra_locations,
                    ..
                } => {
                    let end = cursor
                        .checked_add(*data_size as usize)
                        .ok_or_else(|| CrismError::invalid_data("FFU", "payload end overflow"))?;
                    let slice = self
                        .raw
                        .get(cursor..end)
                        .ok_or_else(|| CrismError::bad_format("FFU", "block payload truncated"))?;
                    cursor = end;

                    let decoded = match self.store_header.compression {
                        Some(FfuCompression::XpressPlain) => {
                            xpress_plain::decompress(slice, block_size_usize)?
                        }
                        Some(FfuCompression::None) | None => {
                            if slice.len() != block_size_usize {
                                return Err(CrismError::invalid_data(
                                    "FFU",
                                    format!(
                                        "uncompressed entry size {} != block size {block_size_usize}",
                                        slice.len()
                                    ),
                                ));
                            }
                            slice.to_vec()
                        }
                    };

                    let primary_off = resolve_disk_offset(
                        dev.len_bytes(),
                        block_size,
                        1,
                        DISK_BEGIN,
                        *block_index,
                    )?;
                    dev.write_at(primary_off, &decoded)?;

                    for &(method, idx) in extra_locations {
                        let off = resolve_disk_offset(dev.len_bytes(), block_size, 1, method, idx)?;
                        dev.write_at(off, &decoded)?;
                    }
                }
            }
        }

        dev.flush()
    }

    /// Returns the raw FFU file bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.raw
    }
}

/// Options controlling FFU creation / capture.
#[derive(Debug, Clone)]
pub struct FfuWriteOptions {
    /// Chunk size in KiB (`128` KiB default).
    pub chunk_size_kb: u32,
    /// Block size in bytes (must be non-zero; default `128 KiB`).
    pub block_size_bytes: u32,
    /// `STORE_HEADER.MajorVersion` (`1` or `2`).
    pub major_version: u16,
    /// `STORE_HEADER.FullFlashMajorVersion` (`2` uncompressed, `3` compressed).
    pub full_flash_major_version: u16,
    /// Compression algorithm (used when `full_flash_major_version == 3`).
    pub compression: FfuCompression,
    /// Platform identifier ASCII string.
    pub platform_id: String,
    /// Optional catalog bytes stored in the security header region.
    pub catalog: Vec<u8>,
    /// Optional `DeviceTargetInfo` records (`cbSize == 0x1C` when non-empty).
    pub device_target_infos: Vec<DeviceTargetInfo>,
    /// Optional `MultiStoreExtension` (required when `major_version == 2`).
    pub multi_store: Option<MultiStoreExtension>,
    /// Optional explicit manifest override (if `None`, generated with `IsManiOSStore`).
    pub manifest: Option<FfuManifest>,
    /// Whether to skip all-zero blocks during capture.
    pub skip_zero_blocks: bool,
    /// Value written to `BLOCK_DATA_ENTRY.Flags` on compressed entries (default `0`).
    pub compressed_entry_flags: u32,
    /// Emit `DISK_END` location on the final non-zero block (uncompressed FFU only).
    pub emit_disk_end_for_last_block: bool,
}

impl Default for FfuWriteOptions {
    fn default() -> Self {
        Self {
            chunk_size_kb: DEFAULT_CHUNK_SIZE_KB,
            block_size_bytes: DEFAULT_CHUNK_SIZE_KB * 1024,
            major_version: 1,
            full_flash_major_version: 2,
            compression: FfuCompression::None,
            platform_id: "Generic.x64".to_string(),
            catalog: Vec::new(),
            device_target_infos: Vec::new(),
            multi_store: None,
            manifest: None,
            skip_zero_blocks: true,
            compressed_entry_flags: 0,
            emit_disk_end_for_last_block: false,
        }
    }
}

/// Builder / writer producing valid FFU v1, compressed v2, and multi-store containers.
#[derive(Debug, Default, Clone)]
pub struct FfuWriter;

impl FfuWriter {
    /// Captures a [`BlockDevice`] into an FFU byte buffer.
    pub fn capture_from(dev: &dyn BlockDevice, opts: &FfuWriteOptions) -> Result<Vec<u8>> {
        if opts.chunk_size_kb == 0 || opts.chunk_size_kb > MAX_CHUNK_SIZE_KB {
            return Err(CrismError::invalid_argument("invalid chunk_size_kb"));
        }
        if opts.block_size_bytes == 0 {
            return Err(CrismError::invalid_argument(
                "block_size_bytes must be non-zero",
            ));
        }
        if opts.major_version == 2 && opts.full_flash_major_version == 3 {
            return Err(CrismError::invalid_argument(
                "MajorVersion 2 cannot be combined with FullFlashMajorVersion 3",
            ));
        }

        let dev_len = dev.len_bytes();
        let block_size = u64::from(opts.block_size_bytes);
        if dev_len % block_size != 0 {
            return Err(CrismError::invalid_argument(format!(
                "device length {dev_len} is not a multiple of block_size {block_size}"
            )));
        }
        let total_blocks = dev_len / block_size;
        let mut entries = Vec::new();
        let mut payload = Vec::new();
        let is_compressed = opts.full_flash_major_version == 3;
        let mut buf = vec![0u8; opts.block_size_bytes as usize];

        for blk in 0..total_blocks {
            dev.read_at(blk * block_size, &mut buf)?;
            if opts.skip_zero_blocks && buf.iter().all(|&b| b == 0) {
                continue;
            }
            let blk_u32 = u32::try_from(blk)
                .map_err(|_| CrismError::invalid_data("FFU", "block index exceeds u32"))?;

            if is_compressed {
                let encoded = match opts.compression {
                    FfuCompression::None => buf.clone(),
                    FfuCompression::XpressPlain => xpress_plain::compress(&buf)?,
                };
                let data_size = u32::try_from(encoded.len())
                    .map_err(|_| CrismError::invalid_data("FFU", "encoded block exceeds u32"))?;
                payload.extend_from_slice(&encoded);
                entries.push(BlockDataEntry::Compressed {
                    chunk_count: 1,
                    data_size,
                    flags: opts.compressed_entry_flags,
                    block_index: blk_u32,
                    extra_locations: Vec::new(),
                });
            } else {
                payload.extend_from_slice(&buf);
                let loc = if opts.emit_disk_end_for_last_block && blk + 1 == total_blocks {
                    DiskLocation {
                        access_method: DISK_END,
                        block_index: 0,
                    }
                } else {
                    DiskLocation {
                        access_method: DISK_BEGIN,
                        block_index: blk_u32,
                    }
                };
                entries.push(BlockDataEntry::Uncompressed {
                    block_count: 1,
                    locations: vec![loc],
                });
            }
        }

        let sector_size = dev.sector_size();
        let min_sector_count = dev_len / u64::from(sector_size);
        let manifest = opts.manifest.clone().unwrap_or_else(|| {
            FfuManifest::build(FfuManifestParams {
                version: "2.0",
                description: "Captured by crism",
                platform_id: &opts.platform_id,
                full_flash_major: opts.full_flash_major_version,
                full_flash_minor: 0,
                sector_size,
                min_sector_count,
                is_mani_os_store: true,
            })
        });

        Self::assemble(&manifest, opts, entries, &payload)
    }

    /// Captures a [`BlockDevice`] and writes the FFU atomically to `out_path`.
    pub fn capture_to_path(
        dev: &dyn BlockDevice,
        out_path: impl AsRef<Path>,
        opts: &FfuWriteOptions,
    ) -> Result<()> {
        let bytes = Self::capture_from(dev, opts)?;
        atomic_write_file(out_path.as_ref(), &bytes)
    }

    /// Assembles headers, aligned sections, and the SHA-256 hash table over
    /// `[payload_start .. file_end)`.
    pub fn assemble(
        manifest: &FfuManifest,
        opts: &FfuWriteOptions,
        entries: Vec<BlockDataEntry>,
        payload: &[u8],
    ) -> Result<Vec<u8>> {
        let chunk_size = (opts.chunk_size_kb as usize)
            .checked_shl(10)
            .ok_or_else(|| CrismError::invalid_data("FFU", "chunk size overflow"))?;

        // Build IMAGE_HEADER + manifest + optional DeviceTargetInfo records.
        let mut image_section = Vec::new();
        let cb_size = if opts.device_target_infos.is_empty() {
            IMAGE_HEADER_SIZE_V1
        } else {
            IMAGE_HEADER_SIZE_EXT
        };
        let man_bytes = manifest.raw.as_bytes();
        let man_len = u32::try_from(man_bytes.len())
            .map_err(|_| CrismError::invalid_data("FFU", "manifest exceeds u32"))?;

        image_section.extend_from_slice(&cb_size.to_le_bytes());
        image_section.extend_from_slice(IMAGE_SIGNATURE);
        image_section.extend_from_slice(&man_len.to_le_bytes());
        image_section.extend_from_slice(&opts.chunk_size_kb.to_le_bytes());
        if cb_size == IMAGE_HEADER_SIZE_EXT {
            let cnt = u32::try_from(opts.device_target_infos.len())
                .map_err(|_| CrismError::invalid_data("FFU", "DeviceTargetInfo count > u32"))?;
            image_section.extend_from_slice(&cnt.to_le_bytes());
        }
        image_section.extend_from_slice(man_bytes);
        for info in &opts.device_target_infos {
            info.write_to(&mut image_section)?;
        }
        pad_to_align(&mut image_section, chunk_size)?;

        // Build write descriptors.
        let mut write_desc = Vec::new();
        for entry in &entries {
            entry.write_to(&mut write_desc)?;
        }

        let mut platform_id = [0u8; 192];
        let pid_bytes = opts.platform_id.as_bytes();
        let copy_len = pid_bytes.len().min(191);
        platform_id[..copy_len].copy_from_slice(&pid_bytes[..copy_len]);

        let write_desc_count = u32::try_from(entries.len())
            .map_err(|_| CrismError::invalid_data("FFU", "WriteDescriptorCount > u32"))?;
        let write_desc_len = u32::try_from(write_desc.len())
            .map_err(|_| CrismError::invalid_data("FFU", "WriteDescriptorLength > u32"))?;

        let store_header = StoreHeader {
            update_type: 0,
            major_version: opts.major_version,
            minor_version: 0,
            full_flash_major_version: opts.full_flash_major_version,
            full_flash_minor_version: 0,
            platform_id,
            block_size_in_bytes: opts.block_size_bytes,
            write_descriptor_count: write_desc_count,
            write_descriptor_length: write_desc_len,
            validate_descriptor_count: 0,
            validate_descriptor_length: 0,
            initial_table_index: 0,
            initial_table_count: 0,
            flash_only_table_index: 0,
            flash_only_table_count: 0,
            final_table_index: 0,
            final_table_count: write_desc_count,
            compression: if opts.major_version == 1 && opts.full_flash_major_version == 3 {
                Some(opts.compression)
            } else {
                None
            },
            multi_store: if opts.major_version == 2 && opts.full_flash_major_version != 3 {
                Some(opts.multi_store.clone().unwrap_or(MultiStoreExtension {
                    number_of_stores: 1,
                    store_index: 0,
                    store_payload_size: payload.len() as u64,
                    device_path: String::new(),
                }))
            } else {
                None
            },
        };

        let mut store_section = Vec::new();
        store_header.write_to(&mut store_section)?;
        store_section.extend_from_slice(&write_desc);
        pad_to_align(&mut store_section, chunk_size)?;

        // Build hashed region `[payload_start .. file_end)`.
        let mut hashed =
            Vec::with_capacity(image_section.len() + store_section.len() + payload.len());
        hashed.extend_from_slice(&image_section);
        hashed.extend_from_slice(&store_section);
        hashed.extend_from_slice(payload);
        pad_to_align(&mut hashed, chunk_size)?;

        let num_chunks = hashed.len() / chunk_size;
        let hash_table_size = u32::try_from(
            num_chunks
                .checked_shl(5)
                .ok_or_else(|| CrismError::invalid_data("FFU", "hash table size overflow"))?,
        )
        .map_err(|_| CrismError::invalid_data("FFU", "hash table size exceeds u32"))?;

        let mut hash_table = Vec::with_capacity(hash_table_size as usize);
        for i in 0..num_chunks {
            let chunk = &hashed[i * chunk_size..(i + 1) * chunk_size];
            hash_table.extend_from_slice(&Sha256::digest(chunk));
        }

        let sec = SecurityHeader {
            cb_size: SECURITY_HEADER_SIZE as u32,
            chunk_size_kb: opts.chunk_size_kb,
            alg_id: CALG_SHA_256,
            catalog_size: u32::try_from(opts.catalog.len())
                .map_err(|_| CrismError::invalid_data("FFU", "catalog exceeds u32"))?,
            hash_table_size,
        };

        let mut out = Vec::new();
        out.extend_from_slice(&sec.to_bytes());
        out.extend_from_slice(&opts.catalog);
        out.extend_from_slice(&hash_table);
        pad_to_align(&mut out, chunk_size)?;
        out.extend_from_slice(&hashed);
        Ok(out)
    }
}

/// Drops all-zero blocks from an existing FFU and writes the optimized result atomically.
#[derive(Debug, Default, Clone, Copy)]
pub struct FfuOptimizer;

impl FfuOptimizer {
    /// Optimizes `src_path` into `dst_path`, omitting all-zero blocks while preserving
    /// manifest text, `DeviceTargetInfo`, catalog, and `Flags` bits verbatim.
    pub fn optimize_file(
        src_path: impl AsRef<Path>,
        dst_path: impl AsRef<Path>,
        recompress: Option<FfuCompression>,
    ) -> Result<usize> {
        let reader = FfuReader::open(src_path.as_ref())?;
        let block_size = reader.store_header.block_size_in_bytes as usize;
        let target_comp = recompress.or(reader.store_header.compression);
        let is_compressed = target_comp.is_some();

        let mut new_entries = Vec::new();
        let mut new_payload = Vec::new();
        let mut dropped = 0usize;

        for (i, entry) in reader.write_entries.iter().enumerate() {
            let block_data = reader.read_entry_payload(i)?;
            if block_data.iter().all(|&b| b == 0) {
                dropped += 1;
                continue;
            }
            match entry {
                BlockDataEntry::Uncompressed {
                    block_count,
                    locations,
                } => {
                    if is_compressed && *block_count == 1 && block_data.len() == block_size {
                        let encoded = match target_comp {
                            Some(FfuCompression::XpressPlain) => {
                                xpress_plain::compress(&block_data)?
                            }
                            _ => block_data,
                        };
                        let data_size = u32::try_from(encoded.len()).map_err(|_| {
                            CrismError::invalid_data("FFU", "encoded block exceeds u32")
                        })?;
                        new_payload.extend_from_slice(&encoded);
                        new_entries.push(BlockDataEntry::Compressed {
                            chunk_count: 1,
                            data_size,
                            flags: 0,
                            block_index: locations.first().map_or(0, |l| l.block_index),
                            extra_locations: Vec::new(),
                        });
                    } else {
                        new_payload.extend_from_slice(&block_data);
                        new_entries.push(entry.clone());
                    }
                }
                BlockDataEntry::Compressed {
                    chunk_count,
                    flags,
                    block_index,
                    extra_locations,
                    ..
                } => {
                    let encoded = match target_comp {
                        Some(FfuCompression::XpressPlain) => xpress_plain::compress(&block_data)?,
                        _ => block_data,
                    };
                    let data_size = u32::try_from(encoded.len()).map_err(|_| {
                        CrismError::invalid_data("FFU", "encoded block exceeds u32")
                    })?;
                    new_payload.extend_from_slice(&encoded);
                    new_entries.push(BlockDataEntry::Compressed {
                        chunk_count: *chunk_count,
                        data_size,
                        flags: *flags,
                        block_index: *block_index,
                        extra_locations: extra_locations.clone(),
                    });
                }
            }
        }

        let opts = FfuWriteOptions {
            chunk_size_kb: reader.security_header.chunk_size_kb,
            block_size_bytes: reader.store_header.block_size_in_bytes,
            major_version: if is_compressed {
                1
            } else {
                reader.store_header.major_version
            },
            full_flash_major_version: if is_compressed {
                3
            } else {
                reader.store_header.full_flash_major_version
            },
            compression: target_comp.unwrap_or(FfuCompression::None),
            platform_id: reader
                .store_header
                .platform_ids()
                .into_iter()
                .next()
                .unwrap_or_default(),
            catalog: reader.catalog.clone(),
            device_target_infos: reader.image_header.device_target_infos.clone(),
            multi_store: reader.store_header.multi_store.clone(),
            manifest: Some(reader.manifest.clone()),
            skip_zero_blocks: true,
            compressed_entry_flags: 0,
            emit_disk_end_for_last_block: false,
        };

        let out_bytes = FfuWriter::assemble(&reader.manifest, &opts, new_entries, &new_payload)?;
        atomic_write_file(dst_path.as_ref(), &out_bytes)?;
        Ok(dropped)
    }
}

/// Raw byte-slice `.sfu` splitter (`4 MiB` copy buffer, NO per-part FFU headers).
///
/// Part naming: `<base>.sfu`, `<base>2.sfu`, `<base>3.sfu`, ...
#[derive(Debug, Default, Clone, Copy)]
pub struct FfuSplitter;

impl FfuSplitter {
    /// Splits `src_path` into raw byte-slice `.sfu` parts capped at `max_part_bytes`.
    pub fn split(
        src_path: impl AsRef<Path>,
        out_dir: impl AsRef<Path>,
        base_name: &str,
        max_part_bytes: u64,
    ) -> Result<Vec<PathBuf>> {
        if max_part_bytes == 0 {
            return Err(CrismError::invalid_argument(
                "max_part_bytes must be greater than zero",
            ));
        }
        fs::create_dir_all(out_dir.as_ref())?;
        let mut src = File::open(src_path.as_ref())?;
        let total_len = src.metadata()?.len();
        if total_len == 0 {
            return Err(CrismError::invalid_data("FFU", "cannot split empty file"));
        }

        let mut parts = Vec::new();
        let mut buf = vec![0u8; SFU_COPY_BUFFER_BYTES];
        let mut part_idx = 1u32;
        let mut remaining_total = total_len;

        while remaining_total > 0 {
            let part_name = if part_idx == 1 {
                format!("{base_name}.sfu")
            } else {
                format!("{base_name}{part_idx}.sfu")
            };
            let part_path = out_dir.as_ref().join(part_name);
            let mut out = File::create(&part_path)?;
            let mut part_remaining = max_part_bytes.min(remaining_total);

            while part_remaining > 0 {
                let to_read = (part_remaining.min(buf.len() as u64)) as usize;
                let n = src.read(&mut buf[..to_read])?;
                if n == 0 {
                    break;
                }
                out.write_all(&buf[..n])?;
                part_remaining -= n as u64;
                remaining_total -= n as u64;
            }
            out.flush()?;
            out.sync_all()?;
            parts.push(part_path);
            part_idx = part_idx.saturating_add(1);
        }

        Ok(parts)
    }

    /// Concatenates `<base>.sfu`, `<base>2.sfu`, ... back into a single `.ffu` file.
    pub fn reassemble(first_part: impl AsRef<Path>, out_path: impl AsRef<Path>) -> Result<u64> {
        let first = first_part.as_ref();
        if !first.exists() {
            return Err(CrismError::file_not_found(first.display()));
        }
        let parent = first.parent().unwrap_or_else(|| Path::new("."));
        let stem = first
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or_else(|| CrismError::invalid_argument("invalid .sfu file name"))?;

        let mut combined = Vec::new();
        let mut buf = vec![0u8; SFU_COPY_BUFFER_BYTES];
        let mut idx = 1u32;
        loop {
            let candidate = if idx == 1 {
                first.to_path_buf()
            } else {
                parent.join(format!("{stem}{idx}.sfu"))
            };
            if !candidate.exists() {
                break;
            }
            let mut f = File::open(&candidate)?;
            loop {
                let n = f.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                combined.extend_from_slice(&buf[..n]);
            }
            idx = idx.saturating_add(1);
        }

        atomic_write_file(out_path.as_ref(), &combined)?;
        Ok(combined.len() as u64)
    }
}

fn resolve_disk_offset(
    dev_len: u64,
    block_size: u64,
    block_count: u32,
    access_method: u32,
    block_index: u32,
) -> Result<u64> {
    let span = u64::from(block_count)
        .checked_mul(block_size)
        .ok_or_else(|| CrismError::invalid_data("FFU", "block span overflow"))?;
    let rel = u64::from(block_index)
        .checked_mul(block_size)
        .ok_or_else(|| CrismError::invalid_data("FFU", "block offset overflow"))?;
    match access_method {
        DISK_BEGIN => Ok(rel),
        DISK_END => dev_len
            .checked_sub(rel)
            .and_then(|e| e.checked_sub(span))
            .ok_or_else(|| CrismError::invalid_data("FFU", "DISK_END offset underflow")),
        other => Err(CrismError::invalid_data(
            "FFU",
            format!("unknown DiskAccessMethod {other}"),
        )),
    }
}

fn align_up(value: usize, align: usize) -> Result<usize> {
    if align == 0 {
        return Ok(value);
    }
    let rem = value % align;
    if rem == 0 {
        Ok(value)
    } else {
        value
            .checked_add(align - rem)
            .ok_or_else(|| CrismError::invalid_data("FFU", "alignment overflow"))
    }
}

fn pad_to_align(buf: &mut Vec<u8>, align: usize) -> Result<()> {
    let target = align_up(buf.len(), align)?;
    buf.resize(target, 0);
    Ok(())
}

fn read_u16_le(data: &[u8], off: usize) -> Result<u16> {
    let end = off
        .checked_add(2)
        .ok_or_else(|| CrismError::invalid_data("FFU", "u16 offset overflow"))?;
    let s = data
        .get(off..end)
        .ok_or_else(|| CrismError::bad_format("FFU", "unexpected EOF reading u16"))?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(data: &[u8], off: usize) -> Result<u32> {
    let end = off
        .checked_add(4)
        .ok_or_else(|| CrismError::invalid_data("FFU", "u32 offset overflow"))?;
    let s = data
        .get(off..end)
        .ok_or_else(|| CrismError::bad_format("FFU", "unexpected EOF reading u32"))?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_le(data: &[u8], off: usize) -> Result<u64> {
    let end = off
        .checked_add(8)
        .ok_or_else(|| CrismError::invalid_data("FFU", "u64 offset overflow"))?;
    let s = data
        .get(off..end)
        .ok_or_else(|| CrismError::bad_format("FFU", "unexpected EOF reading u64"))?;
    Ok(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

pub(crate) fn atomic_write_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    if !parent.as_os_str().is_empty() {
        fs::create_dir_all(parent)?;
    }
    let fname = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "image.ffu".to_string());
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

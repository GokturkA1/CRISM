//! WIM disk header (`WIM_HEADER_DISK`, 208 bytes = `0xD0`).
//!
//! Supports v1.13 (`0x00010D00`), v0.14 solid (`0x00000E00`), and 26H2
//! multi-instance WIM versions (`0x000200F0` non-solid, `0x000300F0` solid).

use crism_types::{CrismError, Guid, Result};

use crate::resource::ResHdr;

/// Magic signature `"MSWIM\0\0\0"` at offset `+0x00`.
pub const WIM_MAGIC: [u8; 8] = *b"MSWIM\0\0\0";
/// Minimum and standard disk header size (`0xD0` = 208 bytes).
pub const WIM_HEADER_SIZE: usize = 0xD0;

/// Standard WIM v1.13 version constant.
pub const WIM_VERSION_V1_13: u32 = 0x0001_0D00;
/// Solid ESD / LZMS-WIM v0.14 version constant.
pub const WIM_VERSION_V0_14_SOLID: u32 = 0x0000_0E00;
/// 26H2 multi-instance non-solid WIM version constant.
pub const WIM_VERSION_26H2_NON_SOLID: u32 = 0x0002_00F0;
/// 26H2 multi-instance solid WIM version constant.
pub const WIM_VERSION_26H2_SOLID: u32 = 0x0003_00F0;

// Standard header flag bits (`dwFlags`, `+0x10`).
/// Reserved flag bit.
pub const FLAG_RESERVED: u32 = 0x0000_0001;
/// Container uses compression.
pub const FLAG_COMPRESSION: u32 = 0x0000_0002;
/// Read-only container.
pub const FLAG_READONLY: u32 = 0x0000_0004;
/// Member of a split WIM (`.swm`) set.
pub const FLAG_SPANNED: u32 = 0x0000_0008;
/// Resource-only container (no image metadata).
pub const FLAG_RESOURCE_ONLY: u32 = 0x0000_0010;
/// Metadata-only container.
pub const FLAG_METADATA_ONLY: u32 = 0x0000_0020;
/// Incomplete/interrupted write marker.
pub const FLAG_WRITE_IN_PROGRESS: u32 = 0x0000_0040;
/// Reparse point fixup enabled during capture.
pub const FLAG_RP_FIX: u32 = 0x0000_0080;

/// Standard XPRESS Plain compression bit.
pub const FLAG_COMPRESS_XPRESS: u32 = 0x0002_0000;
/// Standard LZX compression bit.
pub const FLAG_COMPRESS_LZX: u32 = 0x0004_0000;
/// Standard LZMS compression bit.
pub const FLAG_COMPRESS_LZMS: u32 = 0x0008_0000;
/// CompactOS / WOF XPRESS Huffman compression bit.
pub const FLAG_COMPRESS_XPRESS_HUFF: u32 = 0x0020_0000;
/// Undocumented Codec `6` bit (`[DOĞRULANMADI]` — always rejected).
pub const FLAG_COMPRESS_CODEC_6: u32 = 0x0040_0000;
/// Shifted Codec `6` bit inside 26H2 `+0x10` `u16` field.
pub const SHIFTED_COMPRESS_CODEC_6: u16 = 0x0040;

const SHIFTED_COMPRESS_XPRESS: u16 = 0x0002;
const SHIFTED_COMPRESS_LZX: u16 = 0x0004;
const SHIFTED_COMPRESS_LZMS: u16 = 0x0008;
const SHIFTED_COMPRESS_XPRESS_HUFF: u16 = 0x0020;
const SHIFTED_COMPRESS_MASK: u16 = SHIFTED_COMPRESS_XPRESS
    | SHIFTED_COMPRESS_LZX
    | SHIFTED_COMPRESS_LZMS
    | SHIFTED_COMPRESS_XPRESS_HUFF
    | SHIFTED_COMPRESS_CODEC_6;

/// Recognized WIM container version family.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WimVersionKind {
    /// Classic WIM v1.13 (`dwVersion & 0xFFFFFF00 == 0x00010D00`).
    V1_13,
    /// Solid ESD v0.14 (`dwVersion & 0xFFFFFF00 == 0x00000E00`).
    V0_14Solid,
    /// 26H2 multi-instance non-solid (`0x000200F0`).
    MultiInstanceNonSolid,
    /// 26H2 multi-instance solid (`0x000300F0`).
    MultiInstanceSolid,
}

impl WimVersionKind {
    /// Returns `true` for 26H2 multi-instance versions using shifted `+0x10` `u16` flags.
    #[must_use]
    pub const fn is_multi_instance(self) -> bool {
        matches!(self, Self::MultiInstanceNonSolid | Self::MultiInstanceSolid)
    }

    /// Returns `true` for solid container versions (`v0.14` or `0x000300F0`).
    #[must_use]
    pub const fn is_solid(self) -> bool {
        matches!(self, Self::V0_14Solid | Self::MultiInstanceSolid)
    }
}

/// Supported WIM resource compression codecs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WimCompression {
    /// Uncompressed resources (`dwCompressionSize == 0` or default `0x8000`).
    None,
    /// XPRESS compression (v1.13 `0x0002_0000`; `ERRATA_26H2.md #13`: live DISM `/Compress:fast` uses `XPRESS Huffman` `0x0104`).
    Xpress,
    /// WIM LZX (default `32 KiB`).
    Lzx,
    /// LZMS (default `128 KiB` non-solid, larger in solid ESD).
    Lzms,
    /// CompactOS / WOF XPRESS Huffman (`4 KiB`, `8 KiB`, or `32 KiB`).
    XpressHuff,
}

impl WimCompression {
    /// Default chunk size for this compression codec.
    #[must_use]
    pub const fn default_chunk_size(self) -> u32 {
        match self {
            Self::None => 0,
            Self::Xpress | Self::Lzx | Self::XpressHuff => 0x8000,
            Self::Lzms => 0x2_0000,
        }
    }

    /// Unshifted standard `dwFlags` compression bits for v1.13 / v0.14 headers.
    #[must_use]
    pub const fn flag_bits(self) -> u32 {
        match self {
            Self::None => 0,
            Self::Xpress => FLAG_COMPRESSION | FLAG_COMPRESS_XPRESS,
            Self::Lzx => FLAG_COMPRESSION | FLAG_COMPRESS_LZX,
            Self::Lzms => FLAG_COMPRESSION | FLAG_COMPRESS_LZMS,
            Self::XpressHuff => FLAG_COMPRESSION | FLAG_COMPRESS_XPRESS_HUFF,
        }
    }

    /// Shifted `u16` compression bits stored at `+0x10` in 26H2 multi-instance headers.
    #[must_use]
    pub const fn shifted_bits(self) -> u16 {
        match self {
            Self::None => 0,
            Self::Xpress => SHIFTED_COMPRESS_XPRESS,
            Self::Lzx => SHIFTED_COMPRESS_LZX,
            Self::Lzms => SHIFTED_COMPRESS_LZMS,
            Self::XpressHuff => SHIFTED_COMPRESS_XPRESS_HUFF,
        }
    }
}

/// Parsed 208-byte `WIM_HEADER_DISK`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WimHeader {
    /// Header size (`>= 0xD0`).
    pub cb_size: u32,
    /// Raw `dwVersion` value preserved verbatim.
    pub version: u32,
    /// Classified version family.
    pub version_kind: WimVersionKind,
    /// Raw `dwFlags` value preserved verbatim (`+0x10..+0x14`).
    pub raw_flags: u32,
    /// Preserved upper 16 bits (`+0x12..+0x14`) for 26H2 multi-instance headers (passthrough).
    pub multi_instance_flags_hi: u16,
    /// Decoded compression codec.
    pub compression: WimCompression,
    /// Compression chunk size in bytes (`+0x14`).
    pub compression_size: u32,
    /// Container GUID shared across split `.swm` parts (`+0x18`, mixed-endian).
    pub guid: Guid,
    /// 1-based part number (`+0x28`).
    pub part_number: u16,
    /// Total parts in the split set (`+0x2A`).
    pub total_parts: u16,
    /// Number of images in the container (`+0x2C`).
    pub image_count: u32,
    /// Lookup / offset table resource header (`+0x30`).
    pub offset_table: ResHdr,
    /// UTF-16LE XML metadata resource header (`+0x48`).
    pub xml_data: ResHdr,
    /// Boot metadata resource header (`+0x60`).
    pub boot_metadata: ResHdr,
    /// 1-based default bootable image index (`0` = none) (`+0x78`).
    pub boot_index: u32,
    /// Integrity (SHA-1 chunk hash) table resource header (`+0x7C`).
    pub integrity: ResHdr,
    /// Preserved 60-byte reserved tail (`+0x94..+0xD0`, byte-for-byte passthrough).
    pub unused: [u8; 60],
}

impl WimHeader {
    /// Creates a new default header for writing a v1.13, v0.14 solid, or 26H2 multi-instance WIM.
    #[must_use]
    pub fn new(
        version: u32,
        compression: WimCompression,
        compression_size: u32,
        guid: Guid,
        image_count: u32,
    ) -> Self {
        let version_kind = classify_version(version).unwrap_or(WimVersionKind::V1_13);
        let raw_flags = if version_kind.is_multi_instance() {
            u32::from(compression.shifted_bits())
        } else {
            compression.flag_bits()
        };
        Self {
            cb_size: WIM_HEADER_SIZE as u32,
            version,
            version_kind,
            raw_flags,
            multi_instance_flags_hi: 0,
            compression,
            compression_size,
            guid,
            part_number: 1,
            total_parts: 1,
            image_count,
            offset_table: ResHdr::ZERO,
            xml_data: ResHdr::ZERO,
            boot_metadata: ResHdr::ZERO,
            boot_index: 0,
            integrity: ResHdr::ZERO,
            unused: [0u8; 60],
        }
    }

    /// Returns `true` if `FLAG_WRITE_IN_PROGRESS` (`0x40`) is set (standard headers).
    #[must_use]
    pub const fn write_in_progress(&self) -> bool {
        !self.version_kind.is_multi_instance() && (self.raw_flags & FLAG_WRITE_IN_PROGRESS) != 0
    }

    /// Returns `true` if `FLAG_SPANNED` (`0x08`) is set.
    #[must_use]
    pub const fn is_spanned(&self) -> bool {
        !self.version_kind.is_multi_instance() && (self.raw_flags & FLAG_SPANNED) != 0
    }

    /// Returns `true` if `FLAG_READONLY` (`0x04`) is set.
    #[must_use]
    pub const fn is_readonly(&self) -> bool {
        !self.version_kind.is_multi_instance() && (self.raw_flags & FLAG_READONLY) != 0
    }

    /// Returns `true` if `FLAG_RP_FIX` (`0x80`) is set.
    #[must_use]
    pub const fn has_rp_fix(&self) -> bool {
        !self.version_kind.is_multi_instance() && (self.raw_flags & FLAG_RP_FIX) != 0
    }

    /// Sets or clears non-compression standard flags (ignored for multi-instance shifted headers).
    pub fn set_flag(&mut self, bit: u32, enabled: bool) {
        if self.version_kind.is_multi_instance() {
            return;
        }
        if enabled {
            self.raw_flags |= bit;
        } else {
            self.raw_flags &= !bit;
        }
    }

    /// Parses and validates a `WIM_HEADER_DISK` from `buf` against `file_len`.
    pub fn parse(buf: &[u8], file_len: u64, path_label: &str) -> Result<Self> {
        if buf.len() < WIM_HEADER_SIZE {
            return Err(CrismError::bad_format(
                path_label,
                format!("WIM header truncated: {} < {WIM_HEADER_SIZE}", buf.len()),
            ));
        }
        if buf[0..8] != WIM_MAGIC {
            return Err(CrismError::bad_format(
                path_label,
                "invalid WIM magic (expected 'MSWIM\\0\\0\\0')",
            ));
        }

        let cb_size = read_u32_le(buf, 0x08);
        if (cb_size as usize) < WIM_HEADER_SIZE {
            return Err(CrismError::bad_format(
                path_label,
                format!("cbSize 0x{cb_size:X} is smaller than 0x{WIM_HEADER_SIZE:X}"),
            ));
        }
        if u64::from(cb_size) > file_len {
            return Err(CrismError::invalid_data(
                path_label,
                format!("cbSize {cb_size} exceeds file length {file_len}"),
            ));
        }

        let version = read_u32_le(buf, 0x0C);
        let version_kind = classify_version(version).ok_or_else(|| {
            CrismError::bad_format(
                path_label,
                format!("unsupported WIM dwVersion 0x{version:08X}"),
            )
        })?;

        let raw_flags = read_u32_le(buf, 0x10);
        let (compression, multi_instance_flags_hi) = if version_kind.is_multi_instance() {
            let lo = (raw_flags & 0xFFFF) as u16;
            let hi = (raw_flags >> 16) as u16;
            let comp = decode_shifted_compression(lo)?;
            (comp, hi)
        } else {
            let comp = decode_standard_compression(raw_flags)?;
            (comp, 0)
        };

        let compression_size = read_u32_le(buf, 0x14);
        if version_kind == WimVersionKind::V1_13
            && !matches!(compression_size, 0 | 0x1000 | 0x2000 | 0x8000)
        {
            return Err(CrismError::bad_format(
                path_label,
                format!("invalid v1.13 dwCompressionSize 0x{compression_size:X}"),
            ));
        }

        let mut guid_bytes = [0u8; 16];
        guid_bytes.copy_from_slice(&buf[0x18..0x28]);
        let guid = Guid::from_bytes_le(guid_bytes);

        let part_number = read_u16_le(buf, 0x28);
        let total_parts = read_u16_le(buf, 0x2A);
        let image_count = read_u32_le(buf, 0x2C);

        let offset_table = ResHdr::from_bytes(&buf[0x30..0x48])?;
        let xml_data = ResHdr::from_bytes(&buf[0x48..0x60])?;
        let boot_metadata = ResHdr::from_bytes(&buf[0x60..0x78])?;
        let boot_index = read_u32_le(buf, 0x78);
        let integrity = ResHdr::from_bytes(&buf[0x7C..0x94])?;

        let mut unused = [0u8; 60];
        unused.copy_from_slice(&buf[0x94..0xD0]);

        // Mandatory 6 overflow-free bounds checks (`01 §2.3`) for offset table, XML, and integrity.
        offset_table.validate_bounds(file_len, "rhOffsetTable")?;
        xml_data.validate_bounds(file_len, "rhXmlData")?;
        integrity.validate_bounds(file_len, "rhIntegrity")?;

        // Boot index invariants (`01 §2`).
        if boot_index == 0 {
            if !boot_metadata.is_zero() {
                return Err(CrismError::invalid_data(
                    path_label,
                    "rhBootMetadata must be zero when dwBootIndex == 0",
                ));
            }
        } else if boot_index > image_count {
            return Err(CrismError::invalid_data(
                path_label,
                format!("dwBootIndex {boot_index} exceeds dwImageCount {image_count}"),
            ));
        } else {
            boot_metadata.validate_bounds(file_len, "rhBootMetadata")?;
        }

        Ok(Self {
            cb_size,
            version,
            version_kind,
            raw_flags,
            multi_instance_flags_hi,
            compression,
            compression_size,
            guid,
            part_number,
            total_parts,
            image_count,
            offset_table,
            xml_data,
            boot_metadata,
            boot_index,
            integrity,
            unused,
        })
    }

    /// Serializes this header into exactly 208 bytes (`WIM_HEADER_SIZE`).
    #[must_use]
    pub fn to_bytes(&self) -> [u8; WIM_HEADER_SIZE] {
        let mut out = [0u8; WIM_HEADER_SIZE];
        out[0x00..0x08].copy_from_slice(&WIM_MAGIC);
        out[0x08..0x0C].copy_from_slice(&self.cb_size.to_le_bytes());
        out[0x0C..0x10].copy_from_slice(&self.version.to_le_bytes());

        let flags_to_write = if self.version_kind.is_multi_instance() {
            // Preserve upper 16 bits (`+0x12..+0x13`) verbatim while writing shifted codec bits.
            let lo =
                (self.raw_flags as u16 & !SHIFTED_COMPRESS_MASK) | self.compression.shifted_bits();
            u32::from(lo) | (u32::from(self.multi_instance_flags_hi) << 16)
        } else {
            self.raw_flags
        };
        out[0x10..0x14].copy_from_slice(&flags_to_write.to_le_bytes());
        out[0x14..0x18].copy_from_slice(&self.compression_size.to_le_bytes());
        out[0x18..0x28].copy_from_slice(self.guid.as_bytes());
        out[0x28..0x2A].copy_from_slice(&self.part_number.to_le_bytes());
        out[0x2A..0x2C].copy_from_slice(&self.total_parts.to_le_bytes());
        out[0x2C..0x30].copy_from_slice(&self.image_count.to_le_bytes());
        out[0x30..0x48].copy_from_slice(&self.offset_table.to_bytes());
        out[0x48..0x60].copy_from_slice(&self.xml_data.to_bytes());
        out[0x60..0x78].copy_from_slice(&self.boot_metadata.to_bytes());
        out[0x78..0x7C].copy_from_slice(&self.boot_index.to_le_bytes());
        out[0x7C..0x94].copy_from_slice(&self.integrity.to_bytes());
        out[0x94..0xD0].copy_from_slice(&self.unused);
        out
    }
}

/// Classifies a raw `dwVersion` value according to `01 §1`.
#[must_use]
pub const fn classify_version(version: u32) -> Option<WimVersionKind> {
    if (version & 0xFFFF_FF00) == WIM_VERSION_V1_13 {
        Some(WimVersionKind::V1_13)
    } else if (version & 0xFFFF_FF00) == WIM_VERSION_V0_14_SOLID {
        Some(WimVersionKind::V0_14Solid)
    } else {
        let ver_lo = (version & 0xFFFF) as u16;
        let ver_hi = (version >> 16) as u16;
        if (ver_lo & 0xF00F) == 0 && (ver_hi & 0xFFFC) == 0 && ver_lo == 0x00F0 {
            if (version & 0x0001_0000) != 0 {
                Some(WimVersionKind::MultiInstanceSolid)
            } else {
                Some(WimVersionKind::MultiInstanceNonSolid)
            }
        } else {
            None
        }
    }
}

fn decode_standard_compression(flags: u32) -> Result<WimCompression> {
    if (flags & FLAG_COMPRESS_CODEC_6) != 0 {
        return Err(CrismError::unsupported_compression(
            "WIM codec 6 (flag 0x00400000) is undocumented and unsupported",
        ));
    }
    if (flags & FLAG_COMPRESS_XPRESS_HUFF) != 0 {
        Ok(WimCompression::XpressHuff)
    } else if (flags & FLAG_COMPRESS_LZMS) != 0 {
        Ok(WimCompression::Lzms)
    } else if (flags & FLAG_COMPRESS_LZX) != 0 {
        Ok(WimCompression::Lzx)
    } else if (flags & FLAG_COMPRESS_XPRESS) != 0 {
        Ok(WimCompression::Xpress)
    } else {
        Ok(WimCompression::None)
    }
}

fn decode_shifted_compression(lo_flags: u16) -> Result<WimCompression> {
    if (lo_flags & SHIFTED_COMPRESS_CODEC_6) != 0 {
        return Err(CrismError::unsupported_compression(
            "WIM codec 6 (26H2 shifted flag 0x0040) is undocumented and unsupported",
        ));
    }
    if (lo_flags & SHIFTED_COMPRESS_XPRESS_HUFF) != 0 {
        Ok(WimCompression::XpressHuff)
    } else if (lo_flags & SHIFTED_COMPRESS_LZMS) != 0 {
        Ok(WimCompression::Lzms)
    } else if (lo_flags & SHIFTED_COMPRESS_LZX) != 0 {
        Ok(WimCompression::Lzx)
    } else if (lo_flags & SHIFTED_COMPRESS_XPRESS) != 0 {
        Ok(WimCompression::Xpress)
    } else {
        Ok(WimCompression::None)
    }
}

const fn read_u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

const fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

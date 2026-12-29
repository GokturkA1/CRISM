//! REGF base block header verification and XOR-32 checksum calculation.
//!
//! Reference: `specs_26H2/05_offline_servicing_features_drivers_appx.md` §1.2.

use crism_types::{CrismError, Result};

/// REGF magic signature (`"regf"`).
pub const REGF_MAGIC: &[u8; 4] = b"regf";
/// Hive bin magic signature (`"hbin"`).
pub const HBIN_MAGIC: &[u8; 4] = b"hbin";
/// Fixed size of the REGF base block (`4096` bytes).
pub const BASE_BLOCK_SIZE: usize = 4096;
/// Byte length covered by the XOR-32 header checksum (`127 × u32 LE`).
pub const CHECKSUM_COVERAGE: usize = 0x1FC;
/// Offset of the `Checksum` field inside the REGF base block.
pub const CHECKSUM_OFFSET: usize = 0x1FC;

/// Parsed fields of interest from a 4 KiB REGF base block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegfHeader {
    /// Primary sequence number (`+0x04`).
    pub sequence1: u32,
    /// Secondary sequence number (`+0x08`).
    pub sequence2: u32,
    /// Relative cell offset of the root key node (`+0x24`).
    pub root_cell_offset: u32,
    /// Total byte length of all `hbin` blocks following the base block (`+0x28`).
    pub hive_bins_data_size: u32,
    /// Stored XOR-32 checksum (`+0x1FC`).
    pub checksum: u32,
}

impl RegfHeader {
    /// Returns `true` when `Sequence1 != Sequence2`.
    #[must_use]
    pub const fn is_dirty(&self) -> bool {
        self.sequence1 != self.sequence2
    }
}

/// Computes the REGF base block XOR-32 checksum over `[0x000..0x1FC)`.
///
/// Special rules per `05 §1.2`:
/// - `0xFFFF_FFFF` maps to `0xFFFF_FFFE`.
/// - `0x0000_0000` maps to `0x0000_0001`.
pub fn compute_xor32_checksum(base_block: &[u8], hive_label: &str) -> Result<u32> {
    if base_block.len() < CHECKSUM_COVERAGE {
        return Err(CrismError::hive_error(
            hive_label,
            format!(
                "base block shorter than checksum range: {} < {CHECKSUM_COVERAGE}",
                base_block.len()
            ),
        ));
    }
    let mut xor = 0u32;
    for chunk in base_block[..CHECKSUM_COVERAGE].chunks_exact(4) {
        let word = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        xor ^= word;
    }
    Ok(normalize_xor32(xor))
}

/// Applies the REGF XOR-32 sentinel remapping rules.
#[must_use]
pub const fn normalize_xor32(raw_xor: u32) -> u32 {
    if raw_xor == 0xFFFF_FFFF {
        0xFFFF_FFFE
    } else if raw_xor == 0x0000_0000 {
        0x0000_0001
    } else {
        raw_xor
    }
}

/// Validates a 4 KiB REGF base block against `file_len`, including magic,
/// `HiveBinsDataSize` alignment/bounds, and XOR-32 checksum.
pub fn verify_base_block(
    base_block: &[u8],
    file_len: usize,
    hive_label: &str,
) -> Result<RegfHeader> {
    if base_block.len() < BASE_BLOCK_SIZE || file_len < BASE_BLOCK_SIZE {
        return Err(CrismError::hive_error(
            hive_label,
            format!("hive shorter than 4096-byte base block (len={file_len})"),
        ));
    }
    if &base_block[0x00..0x04] != REGF_MAGIC {
        return Err(CrismError::hive_error(
            hive_label,
            "invalid REGF magic signature (expected \"regf\")",
        ));
    }

    let sequence1 = u32::from_le_bytes([
        base_block[0x04],
        base_block[0x05],
        base_block[0x06],
        base_block[0x07],
    ]);
    let sequence2 = u32::from_le_bytes([
        base_block[0x08],
        base_block[0x09],
        base_block[0x0A],
        base_block[0x0B],
    ]);
    let root_cell_offset = u32::from_le_bytes([
        base_block[0x24],
        base_block[0x25],
        base_block[0x26],
        base_block[0x27],
    ]);
    let hive_bins_data_size = u32::from_le_bytes([
        base_block[0x28],
        base_block[0x29],
        base_block[0x2A],
        base_block[0x2B],
    ]);
    let stored_checksum = u32::from_le_bytes([
        base_block[CHECKSUM_OFFSET],
        base_block[CHECKSUM_OFFSET + 1],
        base_block[CHECKSUM_OFFSET + 2],
        base_block[CHECKSUM_OFFSET + 3],
    ]);

    if (hive_bins_data_size as usize) % BASE_BLOCK_SIZE != 0 {
        return Err(CrismError::hive_error(
            hive_label,
            format!("HiveBinsDataSize {hive_bins_data_size} is not a multiple of 4096"),
        ));
    }
    let min_file_len = BASE_BLOCK_SIZE
        .checked_add(hive_bins_data_size as usize)
        .ok_or_else(|| CrismError::hive_error(hive_label, "HiveBinsDataSize overflow"))?;
    if min_file_len > file_len {
        return Err(CrismError::hive_error(
            hive_label,
            format!("HiveBinsDataSize exceeds file length: {min_file_len} > {file_len}"),
        ));
    }

    let computed = compute_xor32_checksum(base_block, hive_label)?;
    if stored_checksum != computed {
        return Err(CrismError::hive_error(
            hive_label,
            format!(
                "base block XOR-32 checksum mismatch (stored 0x{stored_checksum:08X}, computed 0x{computed:08X})"
            ),
        ));
    }

    Ok(RegfHeader {
        sequence1,
        sequence2,
        root_cell_offset,
        hive_bins_data_size,
        checksum: stored_checksum,
    })
}

/// Writes `sequence1`, `sequence2`, `root_cell_offset`, `hive_bins_data_size`,
/// and recomputed XOR-32 checksum into a mutable 4 KiB base block buffer.
pub fn update_base_block_fields(
    base_block: &mut [u8],
    sequence1: u32,
    sequence2: u32,
    root_cell_offset: u32,
    hive_bins_data_size: u32,
    hive_label: &str,
) -> Result<u32> {
    if base_block.len() < BASE_BLOCK_SIZE {
        return Err(CrismError::hive_error(
            hive_label,
            "base block buffer shorter than 4096 bytes",
        ));
    }
    base_block[0x00..0x04].copy_from_slice(REGF_MAGIC);
    base_block[0x04..0x08].copy_from_slice(&sequence1.to_le_bytes());
    base_block[0x08..0x0C].copy_from_slice(&sequence2.to_le_bytes());
    base_block[0x24..0x28].copy_from_slice(&root_cell_offset.to_le_bytes());
    base_block[0x28..0x2C].copy_from_slice(&hive_bins_data_size.to_le_bytes());
    let checksum = compute_xor32_checksum(base_block, hive_label)?;
    base_block[CHECKSUM_OFFSET..CHECKSUM_OFFSET + 4].copy_from_slice(&checksum.to_le_bytes());
    Ok(checksum)
}

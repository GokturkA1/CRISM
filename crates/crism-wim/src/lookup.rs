//! WIM Lookup / Offset table (`RESHDR_DISK_ENTRY`, 50 bytes = `0x32`).

use std::collections::BTreeMap;

use crism_types::{CrismError, Result};

use crate::resource::{ResHdr, RESHDR_SIZE};

/// Size of each lookup table record (`0x32` = 50 bytes).
pub const LOOKUP_ENTRY_SIZE: usize = 50;

/// Parsed 50-byte `RESHDR_DISK_ENTRY`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LookupEntry {
    /// Resource header (`+0x00..+0x18`).
    pub res_hdr: ResHdr,
    /// 1-based SWM part number holding this resource (`+0x18..+0x1A`).
    pub part_number: u16,
    /// Single-instancing reference count (`+0x1A..+0x1E`).
    pub ref_count: u32,
    /// SHA-1 digest of the uncompressed stream (`+0x1E..+0x32`).
    pub hash: [u8; 20],
}

impl LookupEntry {
    /// Parses a single 50-byte lookup entry.
    pub fn from_bytes(buf: &[u8]) -> Result<Self> {
        if buf.len() < LOOKUP_ENTRY_SIZE {
            return Err(CrismError::invalid_data(
                "lookup_entry",
                format!("truncated entry: {} < {LOOKUP_ENTRY_SIZE}", buf.len()),
            ));
        }
        let res_hdr = ResHdr::from_bytes(&buf[0..RESHDR_SIZE])?;
        let part_number = u16::from_le_bytes([buf[0x18], buf[0x19]]);
        let ref_count = u32::from_le_bytes([buf[0x1A], buf[0x1B], buf[0x1C], buf[0x1D]]);
        let mut hash = [0u8; 20];
        hash.copy_from_slice(&buf[0x1E..0x32]);
        Ok(Self {
            res_hdr,
            part_number,
            ref_count,
            hash,
        })
    }

    /// Serializes this entry into exactly 50 bytes.
    #[must_use]
    pub fn to_bytes(self) -> [u8; LOOKUP_ENTRY_SIZE] {
        let mut out = [0u8; LOOKUP_ENTRY_SIZE];
        out[0..RESHDR_SIZE].copy_from_slice(&self.res_hdr.to_bytes());
        out[0x18..0x1A].copy_from_slice(&self.part_number.to_le_bytes());
        out[0x1A..0x1E].copy_from_slice(&self.ref_count.to_le_bytes());
        out[0x1E..0x32].copy_from_slice(&self.hash);
        out
    }

    /// Returns `true` when the SHA-1 hash is all zeros.
    #[must_use]
    pub fn has_zero_hash(self) -> bool {
        self.hash == [0u8; 20]
    }
}

/// Parsed and validated lookup table indexed by SHA-1 digest.
#[derive(Debug, Clone, Default)]
pub struct LookupTable {
    /// All active parsed entries (preserving original order for deterministic serialization).
    pub entries: Vec<LookupEntry>,
    /// Single-instancing lookup map from SHA-1 hash to entry index.
    pub by_hash: BTreeMap<[u8; 20], usize>,
    /// Indices of solid container region records (`SOLID` flag set).
    pub solid_indices: Vec<usize>,
}

impl LookupTable {
    /// Parses a lookup table buffer and validates metadata reference count invariants.
    ///
    /// - Total length must be an exact multiple of `50` bytes.
    /// - Entries with `bFlags & 0xC0 != 0` are skipped.
    /// - Non-`SOLID` entries with all-zero SHA-1 are skipped.
    /// - For unspanned files or part 1 (`part_number < 2`), `sum(metadata.dwRefCount)`
    ///   must equal `expected_image_count` without `u32` overflow.
    pub fn parse(bytes: &[u8], part_number: u16, expected_image_count: u32) -> Result<Self> {
        if bytes.len() % LOOKUP_ENTRY_SIZE != 0 {
            return Err(CrismError::invalid_data(
                "lookup_table",
                format!(
                    "lookup table length {} is not a multiple of {LOOKUP_ENTRY_SIZE}",
                    bytes.len()
                ),
            ));
        }

        let mut entries = Vec::new();
        let mut by_hash = BTreeMap::new();
        let mut solid_indices = Vec::new();
        let mut metadata_ref_sum: u32 = 0;

        for chunk in bytes.chunks_exact(LOOKUP_ENTRY_SIZE) {
            let entry = LookupEntry::from_bytes(chunk)?;
            if entry.res_hdr.has_invalid_flags() {
                continue;
            }
            if entry.res_hdr.is_solid() {
                let idx = entries.len();
                entries.push(entry);
                if entry.has_zero_hash() {
                    // Solid container region (`bHash == 0`, `liOriginalSize == 0x1_0000_0000`
                    // sentinel; `ERRATA_26H2.md #14`).
                    solid_indices.push(idx);
                } else {
                    // Solid virtual file entry (`bHash != 0`, `liOffset` = offset inside
                    // decompressed solid stream, `liSize` = uncompressed length,
                    // `liOriginalSize == 0`; `ERRATA_26H2.md #14`).
                    by_hash.entry(entry.hash).or_insert(idx);
                }
                continue;
            }
            if entry.has_zero_hash() {
                continue;
            }
            if entry.res_hdr.is_metadata() {
                metadata_ref_sum =
                    metadata_ref_sum
                        .checked_add(entry.ref_count)
                        .ok_or_else(|| {
                            CrismError::invalid_data(
                                "lookup_table",
                                "metadata dwRefCount sum overflow (0x80070216)",
                            )
                        })?;
            }
            let idx = entries.len();
            entries.push(entry);
            by_hash.entry(entry.hash).or_insert(idx);
        }

        if part_number < 2 && metadata_ref_sum != expected_image_count {
            return Err(CrismError::invalid_data(
                "lookup_table",
                format!(
                    "metadata dwRefCount sum {metadata_ref_sum} != dwImageCount {expected_image_count}"
                ),
            ));
        }

        Ok(Self {
            entries,
            by_hash,
            solid_indices,
        })
    }

    /// Serializes all entries sequentially into `entries.len() * 50` bytes.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.entries.len().saturating_mul(LOOKUP_ENTRY_SIZE));
        for entry in &self.entries {
            out.extend_from_slice(&entry.to_bytes());
        }
        out
    }

    /// Looks up an entry by its 20-byte uncompressed SHA-1 hash.
    #[must_use]
    pub fn find_by_hash(&self, hash: &[u8; 20]) -> Option<&LookupEntry> {
        self.by_hash.get(hash).and_then(|&i| self.entries.get(i))
    }

    /// Returns all metadata stream entries in table order.
    pub fn metadata_entries(&self) -> impl Iterator<Item = &LookupEntry> {
        self.entries
            .iter()
            .filter(|e| e.res_hdr.is_metadata() && !e.res_hdr.is_solid())
    }
}

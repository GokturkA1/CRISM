//! Split WIM (`.swm`) splitting and spanned reading (`01 §8`).
//!
//! Naming convention: `foo.swm`, `foo2.swm`, `foo3.swm`, ...

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crism_types::{CrismError, Guid, Result};

use crate::archive::{atomic_write_file, WimReader};
use crate::header::{FLAG_METADATA_ONLY, FLAG_SPANNED, WIM_HEADER_SIZE};
use crate::lookup::{LookupEntry, LookupTable};
use crate::resource::{ResHdr, RES_FLAG_METADATA};

/// Formats the canonical split part path (`base.swm`, `base2.swm`, `base3.swm`, ...).
#[must_use]
pub fn swm_part_path(base_swm_path: &Path, part_number: u16) -> PathBuf {
    if part_number <= 1 {
        return base_swm_path.to_path_buf();
    }
    let parent = base_swm_path.parent().unwrap_or_else(|| Path::new("."));
    let stem = base_swm_path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "image".to_string());
    let ext = base_swm_path
        .extension()
        .map(|e| e.to_string_lossy().into_owned())
        .unwrap_or_else(|| "swm".to_string());
    parent.join(format!("{stem}{part_number}.{ext}"))
}

/// Splits a loaded WIM container into `.swm` parts respecting `max_part_bytes`.
///
/// Rules (`01 §8.1`):
/// - All parts share `gWIMGuid` and carry `FLAG_SPANNED` (`0x08`).
/// - `METADATA`, `dwBootIndex`, and `rhBootMetadata` reside strictly in Part 1.
/// - An oversized single atomic resource is NOT split; it occupies its own part.
/// - If Part 1's base (`header + metadata + xml`) exceeds `max_part_bytes`, file
///   resources begin in Part 2.
pub fn split_wim(reader: &WimReader, max_part_bytes: u64) -> Result<Vec<Vec<u8>>> {
    if max_part_bytes < WIM_HEADER_SIZE as u64 {
        return Err(CrismError::invalid_argument(format!(
            "max_part_bytes {max_part_bytes} is smaller than WIM header ({WIM_HEADER_SIZE} B)"
        )));
    }

    let raw = reader.raw_bytes();
    let mut meta_items = Vec::new();
    let mut data_items = Vec::new();

    for entry in &reader.lookup.entries {
        let start = usize::try_from(entry.res_hdr.offset)
            .map_err(|_| CrismError::invalid_data("swm", "resource offset exceeds usize"))?;
        let size = usize::try_from(entry.res_hdr.size)
            .map_err(|_| CrismError::invalid_data("swm", "resource size exceeds usize"))?;
        let end = start
            .checked_add(size)
            .ok_or_else(|| CrismError::invalid_data("swm", "resource offset + size overflow"))?;
        let blob = raw
            .get(start..end)
            .ok_or_else(|| CrismError::invalid_data("swm", "resource slice out of bounds"))?;
        if entry.res_hdr.is_metadata() && !entry.res_hdr.is_solid() {
            meta_items.push((*entry, blob));
        } else {
            data_items.push((*entry, blob));
        }
    }

    // Reserve Part 1 metadata + XML base size.
    let xml_bytes = &reader.raw_xml_bytes;
    let meta_bytes_total: u64 = meta_items.iter().map(|(e, _)| e.res_hdr.size).sum();
    let base_part1 = (WIM_HEADER_SIZE as u64)
        .saturating_add(meta_bytes_total)
        .saturating_add(xml_bytes.len() as u64)
        .saturating_add((meta_items.len() as u64) * 50);

    let mut part_buckets: Vec<Vec<(LookupEntry, &[u8])>> = Vec::new();
    let mut current_bucket: Vec<(LookupEntry, &[u8])> = Vec::new();
    let mut current_used = base_part1;
    let mut in_part1 = true;

    for (entry, blob) in data_items {
        let cost = entry.res_hdr.size.saturating_add(50);

        if in_part1 && base_part1 > max_part_bytes {
            // Part 1 base already exceeds limit: leave data for Part 2.
            part_buckets.push(Vec::new());
            in_part1 = false;
            current_used = (WIM_HEADER_SIZE as u64).saturating_add(xml_bytes.len() as u64);
        }

        let would_exceed = current_used.saturating_add(cost) > max_part_bytes;
        if would_exceed && (!current_bucket.is_empty() || in_part1) {
            part_buckets.push(std::mem::take(&mut current_bucket));
            in_part1 = false;
            current_used = (WIM_HEADER_SIZE as u64).saturating_add(xml_bytes.len() as u64);
        }

        current_used = current_used.saturating_add(cost);
        current_bucket.push((entry, blob));

        // If this single atomic resource exceeded max_part_bytes on its own, close the part now.
        let part_base = (WIM_HEADER_SIZE as u64).saturating_add(xml_bytes.len() as u64);
        if part_base.saturating_add(cost) > max_part_bytes {
            part_buckets.push(std::mem::take(&mut current_bucket));
            in_part1 = false;
            current_used = part_base;
        }
    }

    if !current_bucket.is_empty() || part_buckets.is_empty() {
        part_buckets.push(current_bucket);
    }

    let total_parts = u16::try_from(part_buckets.len())
        .map_err(|_| CrismError::invalid_data("swm", "split part count exceeds u16"))?;

    let mut out_parts = Vec::with_capacity(part_buckets.len());
    for (idx, bucket) in part_buckets.into_iter().enumerate() {
        let part_number = (idx + 1) as u16;
        let mut header = reader.header.clone();
        header.set_flag(FLAG_SPANNED, true);
        // ERRATA_26H2_ADDENDUM.md §2.4: Part 1 carries METADATA_ONLY (0x20).
        header.set_flag(FLAG_METADATA_ONLY, part_number == 1);
        header.part_number = part_number;
        header.total_parts = total_parts;
        header.integrity = ResHdr::ZERO;

        let mut body = vec![0u8; WIM_HEADER_SIZE];
        let mut lookup_entries = Vec::new();

        if part_number == 1 {
            // Part 1 carries all metadata resources and boot fields.
            let mut boot_meta_hdr = ResHdr::ZERO;
            for (mi, (entry, blob)) in meta_items.iter().enumerate() {
                let offset = body.len() as u64;
                body.extend_from_slice(blob);
                let mut new_hdr = entry.res_hdr;
                new_hdr.offset = offset;
                if header.boot_index == (mi as u32 + 1) {
                    boot_meta_hdr = new_hdr;
                }
                lookup_entries.push(LookupEntry {
                    res_hdr: new_hdr,
                    part_number: 1,
                    ref_count: entry.ref_count,
                    hash: entry.hash,
                });
            }
            header.boot_metadata = boot_meta_hdr;
        } else {
            header.boot_index = 0;
            header.boot_metadata = ResHdr::ZERO;
        }

        for (entry, blob) in bucket {
            let offset = body.len() as u64;
            body.extend_from_slice(blob);
            let mut new_hdr = entry.res_hdr;
            new_hdr.offset = offset;
            lookup_entries.push(LookupEntry {
                res_hdr: new_hdr,
                part_number,
                ref_count: entry.ref_count,
                hash: entry.hash,
            });
        }

        let lt_bytes = LookupTable {
            entries: lookup_entries,
            by_hash: BTreeMap::new(),
            solid_indices: Vec::new(),
        }
        .to_bytes();
        let lt_offset = body.len() as u64;
        body.extend_from_slice(&lt_bytes);
        header.offset_table = ResHdr {
            size: lt_bytes.len() as u64,
            flags: RES_FLAG_METADATA,
            offset: lt_offset,
            original_size: lt_bytes.len() as u64,
        };

        let xml_offset = body.len() as u64;
        body.extend_from_slice(xml_bytes);
        header.xml_data = ResHdr {
            size: xml_bytes.len() as u64,
            flags: RES_FLAG_METADATA,
            offset: xml_offset,
            original_size: xml_bytes.len() as u64,
        };

        body[0..WIM_HEADER_SIZE].copy_from_slice(&header.to_bytes());
        out_parts.push(body);
    }

    Ok(out_parts)
}

/// Splits `reader` and writes `.swm` part files atomically to disk.
pub fn split_wim_to_paths(
    reader: &WimReader,
    base_swm_path: &Path,
    max_part_bytes: u64,
) -> Result<Vec<PathBuf>> {
    let parts = split_wim(reader, max_part_bytes)?;
    let mut paths = Vec::with_capacity(parts.len());
    for (idx, bytes) in parts.iter().enumerate() {
        let path = swm_part_path(base_swm_path, (idx + 1) as u16);
        atomic_write_file(&path, bytes)?;
        paths.push(path);
    }
    Ok(paths)
}

/// Unified reader over a split WIM (`.swm`) set.
#[derive(Debug)]
pub struct SwmReader {
    /// Common GUID verified across all parts.
    pub guid: Guid,
    /// Total expected part count.
    pub total_parts: u16,
    parts: BTreeMap<u16, WimReader>,
    global_index: BTreeMap<[u8; 20], (u16, LookupEntry)>,
}

impl SwmReader {
    /// Opens a split `.swm` set starting from Part 1 (`base_swm_path`).
    ///
    /// Fails with `FileNotFound` if any expected part (`1..=total_parts`) is missing.
    pub fn open(base_swm_path: &Path) -> Result<Self> {
        let part1 = WimReader::open(base_swm_path)?;
        let guid = part1.header.guid;
        let total_parts = part1.header.total_parts.max(1);
        let mut readers = Vec::with_capacity(total_parts as usize);
        readers.push(part1);

        for p in 2..=total_parts {
            let path = swm_part_path(base_swm_path, p);
            if !path.exists() {
                return Err(CrismError::file_not_found(path.display()));
            }
            readers.push(WimReader::open(&path)?);
        }

        let _ = guid;
        Self::from_parts(readers)
    }

    /// Combines already-opened `.swm` part readers while validating GUID and `usTotalParts`.
    pub fn from_parts(part_readers: Vec<WimReader>) -> Result<Self> {
        let first = part_readers
            .first()
            .ok_or_else(|| CrismError::invalid_argument("SWM set contains no parts"))?;
        let guid = first.header.guid;
        let total_parts = first.header.total_parts.max(1);

        let mut parts = BTreeMap::new();
        let mut global_index = BTreeMap::new();

        for reader in part_readers {
            if reader.header.guid != guid {
                return Err(CrismError::invalid_data(
                    "swm",
                    format!(
                        "GUID mismatch on part {}: expected {guid}, got {}",
                        reader.header.part_number, reader.header.guid
                    ),
                ));
            }
            if reader.header.total_parts != total_parts {
                return Err(CrismError::invalid_data(
                    "swm",
                    format!(
                        "usTotalParts mismatch on part {}: expected {total_parts}, got {}",
                        reader.header.part_number, reader.header.total_parts
                    ),
                ));
            }
            let pn = reader.header.part_number;
            for entry in &reader.lookup.entries {
                if !entry.res_hdr.is_solid() && !entry.has_zero_hash() {
                    global_index.entry(entry.hash).or_insert((pn, *entry));
                }
            }
            parts.insert(pn, reader);
        }

        for expected in 1..=total_parts {
            if !parts.contains_key(&expected) {
                return Err(CrismError::file_not_found(format!(
                    "missing SWM part {expected} of {total_parts} (GUID {guid})"
                )));
            }
        }

        Ok(Self {
            guid,
            total_parts,
            parts,
            global_index,
        })
    }

    /// Reads an image metadata stream strictly from Part 1.
    pub fn read_image_metadata(&self, image_index: u32) -> Result<crate::metadata::MetadataStream> {
        let part1 = self
            .parts
            .get(&1)
            .ok_or_else(|| CrismError::file_not_found("missing SWM part 1"))?;
        part1.read_image_metadata(image_index)
    }

    /// Resolves and reads a resource by SHA-1 across all parts in the set.
    pub fn read_resource_by_hash(&self, hash: &[u8; 20]) -> Result<Vec<u8>> {
        if *hash == [0u8; 20] {
            return Ok(Vec::new());
        }
        let &(part_num, ref entry) = self.global_index.get(hash).ok_or_else(|| {
            CrismError::file_not_found(format!(
                "resource SHA-1 {} not found in SWM set",
                crism_types::vectors::bytes_to_hex_lower(hash)
            ))
        })?;
        let part = self
            .parts
            .get(&part_num)
            .ok_or_else(|| CrismError::file_not_found(format!("missing SWM part {part_num}")))?;
        part.read_lookup_entry(entry)
    }
}

//! WIM metadata stream parser and writer: `SECURITYBLOCK_DISK`, `DIRENTRY`,
//! `STREAMENTRY`, and tagged metadata extensions (including raw passthrough
//! for `dwTag == 3`).

use crism_types::{CrismError, ExtendedAttr, FileTime, Result};

/// Windows `FILE_ATTRIBUTE_DIRECTORY`.
pub const FILE_ATTR_DIRECTORY: u32 = 0x0000_0010;
/// Windows `FILE_ATTRIBUTE_REPARSE_POINT`.
pub const FILE_ATTR_REPARSE_POINT: u32 = 0x0000_0400;
/// Sentinel indicating no security descriptor is assigned.
pub const NO_SECURITY_ID: u32 = 0xFFFF_FFFF;

/// Fixed prefix length of `DIRENTRY` before variable name fields.
const DIRENTRY_FIXED_SIZE: usize = 0x66;
/// Fixed prefix length of `STREAMENTRY` before stream name bytes.
const STREAMENTRY_FIXED_SIZE: usize = 0x26;

/// `SECURITYBLOCK_DISK` storing self-relative Windows `SECURITY_DESCRIPTOR` blobs byte-for-byte.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SecurityBlock {
    /// Raw self-relative `SECURITY_DESCRIPTOR` blobs (preserved verbatim, never canonicalized).
    pub descriptors: Vec<Vec<u8>>,
}

impl SecurityBlock {
    /// Parses a `SECURITYBLOCK_DISK` from the start of a metadata stream and returns
    /// `(block, root_direntry_offset)`.
    pub fn parse(stream: &[u8]) -> Result<(Self, usize)> {
        if stream.len() < 8 {
            return Err(CrismError::invalid_data(
                "SECURITYBLOCK_DISK",
                format!("metadata stream too short: {} < 8", stream.len()),
            ));
        }

        let total_len = u32::from_le_bytes([stream[0], stream[1], stream[2], stream[3]]) as usize;
        let num_entries = u32::from_le_bytes([stream[4], stream[5], stream[6], stream[7]]) as usize;

        if total_len == 0 && num_entries == 0 {
            return Ok((Self::default(), 8));
        }

        if total_len > stream.len() {
            return Err(CrismError::invalid_data(
                "SECURITYBLOCK_DISK",
                format!(
                    "dwTotalLength {total_len} exceeds metadata stream length {}",
                    stream.len()
                ),
            ));
        }

        let sizes_bytes = num_entries.checked_mul(8).ok_or_else(|| {
            CrismError::invalid_data("SECURITYBLOCK_DISK", "entry table overflow")
        })?;
        let header_and_sizes = 8usize.checked_add(sizes_bytes).ok_or_else(|| {
            CrismError::invalid_data("SECURITYBLOCK_DISK", "header + sizes overflow")
        })?;
        if total_len < header_and_sizes {
            return Err(CrismError::invalid_data(
                "SECURITYBLOCK_DISK",
                format!("dwTotalLength {total_len} < header + sizes ({header_and_sizes})"),
            ));
        }

        let mut descriptors = Vec::with_capacity(num_entries);
        let mut cursor = header_and_sizes;
        for i in 0..num_entries {
            let off = 8 + i * 8;
            let sz_u64 = u64::from_le_bytes([
                stream[off],
                stream[off + 1],
                stream[off + 2],
                stream[off + 3],
                stream[off + 4],
                stream[off + 5],
                stream[off + 6],
                stream[off + 7],
            ]);
            if (sz_u64 >> 32) != 0 {
                return Err(CrismError::invalid_data(
                    "SECURITYBLOCK_DISK",
                    format!("liSizes[{i}] has non-zero upper 32 bits: 0x{sz_u64:X}"),
                ));
            }
            let sz = sz_u64 as usize;
            let end = cursor.checked_add(sz).ok_or_else(|| {
                CrismError::invalid_data("SECURITYBLOCK_DISK", "descriptor offset overflow")
            })?;
            if end > total_len {
                return Err(CrismError::invalid_data(
                    "SECURITYBLOCK_DISK",
                    format!("descriptor {i} exceeds dwTotalLength ({end} > {total_len})"),
                ));
            }
            descriptors.push(stream[cursor..end].to_vec());
            cursor = end;
        }

        let trailing_pad = total_len - cursor;
        if trailing_pad >= 8 {
            return Err(CrismError::invalid_data(
                "SECURITYBLOCK_DISK",
                format!("SECURITYBLOCK_DISK padding {trailing_pad} >= 8 bytes"),
            ));
        }

        let root_offset = align_up_8(total_len)?;
        Ok((Self { descriptors }, root_offset))
    }

    /// Serializes this security block with 8-byte alignment.
    pub fn write_to(&self, out: &mut Vec<u8>) -> Result<()> {
        if self.descriptors.is_empty() {
            // Canonical empty security block matching `sample.wim` (dwTotalLength=8, dwNumEntries=0).
            out.extend_from_slice(&8u32.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            return Ok(());
        }

        let num_entries = u32::try_from(self.descriptors.len())
            .map_err(|_| CrismError::invalid_data("SECURITYBLOCK_DISK", "too many SD entries"))?;
        let sizes_bytes = self.descriptors.len().checked_mul(8).ok_or_else(|| {
            CrismError::invalid_data("SECURITYBLOCK_DISK", "sizes table overflow")
        })?;
        let payload_bytes = self
            .descriptors
            .iter()
            .try_fold(0usize, |acc, d| acc.checked_add(d.len()))
            .ok_or_else(|| CrismError::invalid_data("SECURITYBLOCK_DISK", "SD payload overflow"))?;
        let raw_total = 8usize
            .checked_add(sizes_bytes)
            .and_then(|v| v.checked_add(payload_bytes))
            .ok_or_else(|| {
                CrismError::invalid_data("SECURITYBLOCK_DISK", "total length overflow")
            })?;
        let total_len = u32::try_from(raw_total)
            .map_err(|_| CrismError::invalid_data("SECURITYBLOCK_DISK", "total length > u32"))?;

        out.extend_from_slice(&total_len.to_le_bytes());
        out.extend_from_slice(&num_entries.to_le_bytes());
        for sd in &self.descriptors {
            let sz = u64::from(
                u32::try_from(sd.len())
                    .map_err(|_| CrismError::invalid_data("SECURITYBLOCK_DISK", "SD > u32"))?,
            );
            out.extend_from_slice(&sz.to_le_bytes());
        }
        for sd in &self.descriptors {
            out.extend_from_slice(sd);
        }
        pad_to_8(out);
        Ok(())
    }
}

/// Union payload stored at `DIRENTRY+0x58`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkOrReparse {
    /// Hardlink group identifier (`ulHardLink`, 64-bit).
    HardLink(u64),
    /// Reparse tag and reserved upper 32-bit field (always takes priority over hardlink).
    Reparse {
        /// `IO_REPARSE_TAG_*` value.
        tag: u32,
        /// Reserved upper 32-bit value.
        reserved: u32,
    },
}

impl Default for LinkOrReparse {
    fn default() -> Self {
        Self::HardLink(0)
    }
}

/// Tagged metadata extension attached after `DIRENTRY` names (`01 §5.3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TaggedItem {
    /// Tag `1`: NTFS Object ID (`FILE_OBJECTID_BUFFER`, exact 64 bytes).
    ObjectId([u8; 64]),
    /// Tag `2`: Packed NTFS Extended Attributes (EA) list.
    ExtendedAttrs(Vec<ExtendedAttr>),
    /// Tag `3`: `[DOĞRULANMADI]` — preserved verbatim as raw bytes (passthrough).
    RawTag3(Vec<u8>),
    /// Tag `4`: Directory case-sensitivity flag (4 bytes; first byte meaningful).
    CaseSensitive([u8; 4]),
    /// Any other tag preserved verbatim for lossless round-trips.
    Unknown {
        /// Numeric tag identifier.
        tag: u32,
        /// Raw payload bytes.
        payload: Vec<u8>,
    },
}

/// Alternate data stream entry (`STREAMENTRY`, `01 §5.4`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamEntry {
    /// Reserved `u64` (written as `0`).
    pub reserved: u64,
    /// SHA-1 digest of the uncompressed stream bytes.
    pub hash: [u8; 20],
    /// Stream name (empty `""` for primary unnamed stream moved at index `0`).
    pub name: String,
}

/// Single directory tree node (`DIRENTRY` + optional `STREAMENTRY` list + children).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntry {
    /// Windows `FILE_ATTRIBUTE_*` bitmask.
    pub attributes: u32,
    /// Index into [`SecurityBlock::descriptors`] (`0xFFFFFFFF` = none).
    pub security_id: u32,
    /// Reserved `u64` (`+0x18`, written as `0`).
    pub reserved1: u64,
    /// Reserved `u64` (`+0x20`, written as `0`).
    pub reserved2: u64,
    /// Creation timestamp (`FILETIME`).
    pub creation_time: FileTime,
    /// Last access timestamp (`FILETIME`).
    pub last_access_time: FileTime,
    /// Last write timestamp (`FILETIME`).
    pub last_write_time: FileTime,
    /// Primary unnamed stream SHA-1 hash (`DIRENTRY+0x40`; `[0; 20]` when `streams` is non-empty).
    pub hash: [u8; 20],
    /// Hardlink group ID or reparse tag/reserved union (`+0x58`).
    pub link_or_reparse: LinkOrReparse,
    /// File name (empty `""` for root directory).
    pub file_name: String,
    /// Optional DOS 8.3 short name (empty `""` when absent).
    pub short_name: String,
    /// Tagged metadata extensions (`01 §5.3`).
    pub tagged_items: Vec<TaggedItem>,
    /// Alternate data streams (`STREAMENTRY` list; if non-empty, index `0` holds primary stream when unnamed).
    pub streams: Vec<StreamEntry>,
    /// Immediate child entries (for directories).
    pub children: Vec<DirEntry>,
}

impl Default for DirEntry {
    fn default() -> Self {
        Self {
            attributes: 0,
            security_id: NO_SECURITY_ID,
            reserved1: 0,
            reserved2: 0,
            creation_time: FileTime::ZERO,
            last_access_time: FileTime::ZERO,
            last_write_time: FileTime::ZERO,
            hash: [0u8; 20],
            link_or_reparse: LinkOrReparse::HardLink(0),
            file_name: String::new(),
            short_name: String::new(),
            tagged_items: Vec::new(),
            streams: Vec::new(),
            children: Vec::new(),
        }
    }
}

impl DirEntry {
    /// Returns `true` when this entry represents a directory.
    #[must_use]
    pub const fn is_dir(&self) -> bool {
        (self.attributes & FILE_ATTR_DIRECTORY) != 0
    }

    /// Returns `true` when this entry represents a reparse point.
    #[must_use]
    pub const fn is_reparse(&self) -> bool {
        (self.attributes & FILE_ATTR_REPARSE_POINT) != 0
    }

    /// Returns the SHA-1 hash of the primary unnamed data stream, accounting for
    /// the WIM rule that moves it into `streams[0]` when `streams` is non-empty.
    #[must_use]
    pub fn primary_hash(&self) -> [u8; 20] {
        if let Some(first) = self.streams.first() {
            if first.name.is_empty() {
                return first.hash;
            }
        }
        self.hash
    }

    /// Returns the hardlink group ID when this entry is not a reparse point and `id != 0`.
    #[must_use]
    pub const fn hardlink_id(&self) -> Option<u64> {
        if self.is_reparse() {
            return None;
        }
        match self.link_or_reparse {
            LinkOrReparse::HardLink(id) if id != 0 => Some(id),
            _ => None,
        }
    }

    /// Sorts all child entries recursively using UTF-16LE case-insensitive ordinal ordering.
    pub fn sort_children_recursive(&mut self) {
        self.children
            .sort_by(|a, b| cmp_utf16_ci(&a.file_name, &b.file_name));
        for child in &mut self.children {
            child.sort_children_recursive();
        }
    }

    /// Flattens the tree into `(relative_path, &DirEntry)` entries (depth-first, root omitted).
    pub fn walk(&self) -> Vec<(String, &DirEntry)> {
        let mut out = Vec::new();
        for child in &self.children {
            walk_inner(child, "", &mut out);
        }
        out
    }
}

fn walk_inner<'a>(node: &'a DirEntry, prefix: &str, out: &mut Vec<(String, &'a DirEntry)>) {
    let path = if prefix.is_empty() {
        node.file_name.clone()
    } else {
        format!("{prefix}/{}", node.file_name)
    };
    out.push((path.clone(), node));
    for child in &node.children {
        walk_inner(child, &path, out);
    }
}

/// Complete decoded WIM image metadata stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadataStream {
    /// Self-relative `SECURITY_DESCRIPTOR` table.
    pub security_block: SecurityBlock,
    /// Root directory entry (always `file_name == ""`).
    pub root: DirEntry,
}

impl MetadataStream {
    /// Parses a complete decompressed WIM metadata stream.
    pub fn parse(stream: &[u8]) -> Result<Self> {
        let (security_block, root_offset) = SecurityBlock::parse(stream)?;
        let roots = parse_dir_list(stream, root_offset)?;
        let root = roots
            .into_iter()
            .next()
            .ok_or_else(|| CrismError::invalid_data("metadata_stream", "missing root DIRENTRY"))?;
        Ok(Self {
            security_block,
            root,
        })
    }

    /// Serializes this metadata stream with canonical 8-byte alignment and sorted siblings.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut sorted_root = self.root.clone();
        sorted_root.sort_children_recursive();

        let mut out = Vec::new();
        self.security_block.write_to(&mut out)?;
        let sd_count = self.security_block.descriptors.len();

        // Write root entry followed by root sibling terminator (0u64).
        let root_start = out.len();
        write_single_direntry(&mut out, &sorted_root, 0, sd_count)?;
        out.extend_from_slice(&0u64.to_le_bytes());

        // Recursively serialize child directory lists and patch `liSubdirOffset`.
        // Empty directories point to an 8-byte zero terminator so DISM treats them as dirs.
        if !sorted_root.children.is_empty() {
            let sub_off = write_dir_list(&mut out, &sorted_root.children, sd_count)?;
            patch_u64_le(&mut out, root_start + 0x10, sub_off as u64)?;
        } else {
            let term_off = out.len();
            out.extend_from_slice(&0u64.to_le_bytes());
            patch_u64_le(&mut out, root_start + 0x10, term_off as u64)?;
        }

        Ok(out)
    }
}

fn write_dir_list(out: &mut Vec<u8>, entries: &[DirEntry], sd_count: usize) -> Result<usize> {
    let list_start = out.len();
    let mut entry_starts = Vec::with_capacity(entries.len());

    // First emit all siblings contiguously so sibling iteration stays linear.
    for entry in entries {
        entry_starts.push(out.len());
        write_single_direntry(out, entry, 0, sd_count)?;
    }
    // Terminate sibling list with 8-byte zero `liLength`.
    out.extend_from_slice(&0u64.to_le_bytes());

    // Emit children for each directory and backpatch `liSubdirOffset`.
    // Empty directories point to an 8-byte zero `liLength` terminator so
    // `DISM /Apply-Image` materializes them as directories rather than files
    // (`ERRATA_26H2_ADDENDUM.md §2.2`).
    for (entry, &start) in entries.iter().zip(entry_starts.iter()) {
        if !entry.children.is_empty() {
            let sub_off = write_dir_list(out, &entry.children, sd_count)?;
            patch_u64_le(out, start + 0x10, sub_off as u64)?;
        } else if entry.is_dir() {
            let term_off = out.len();
            out.extend_from_slice(&0u64.to_le_bytes());
            patch_u64_le(out, start + 0x10, term_off as u64)?;
        }
    }

    Ok(list_start)
}

fn write_single_direntry(
    out: &mut Vec<u8>,
    entry: &DirEntry,
    subdir_offset: u64,
    sd_count: usize,
) -> Result<()> {
    let start = out.len();

    let name_u16: Vec<u16> = entry.file_name.encode_utf16().collect();
    let short_u16: Vec<u16> = entry.short_name.encode_utf16().collect();
    let name_bytes_len = u16::try_from(
        name_u16
            .len()
            .checked_mul(2)
            .ok_or_else(|| CrismError::invalid_data("DIRENTRY", "file name too long"))?,
    )
    .map_err(|_| CrismError::invalid_data("DIRENTRY", "file name exceeds u16"))?;
    let short_bytes_len = u16::try_from(
        short_u16
            .len()
            .checked_mul(2)
            .ok_or_else(|| CrismError::invalid_data("DIRENTRY", "short name too long"))?,
    )
    .map_err(|_| CrismError::invalid_data("DIRENTRY", "short name exceeds u16"))?;

    // If alternate streams are present and primary hash is non-zero, ensure unnamed stream[0] carries it.
    let mut streams = entry.streams.clone();
    let primary_hash_field = if streams.is_empty() {
        entry.hash
    } else {
        if streams[0].name.is_empty() {
            // Keep caller-supplied streams[0] hash.
        } else if entry.hash != [0u8; 20] {
            streams.insert(
                0,
                StreamEntry {
                    reserved: 0,
                    hash: entry.hash,
                    name: String::new(),
                },
            );
        }
        [0u8; 20]
    };

    let w_streams = u16::try_from(streams.len())
        .map_err(|_| CrismError::invalid_data("DIRENTRY", "too many streams"))?;

    // Placeholder `liLength` at +0x00.
    // ERRATA_ROUND3.md §2: enforce `dwSecurityId < dwNumEntries || dwSecurityId == 0xFFFFFFFF`.
    let safe_sec_id =
        if entry.security_id != NO_SECURITY_ID && (entry.security_id as usize) >= sd_count {
            NO_SECURITY_ID
        } else {
            entry.security_id
        };
    out.extend_from_slice(&0u64.to_le_bytes());
    out.extend_from_slice(&entry.attributes.to_le_bytes());
    out.extend_from_slice(&safe_sec_id.to_le_bytes());
    out.extend_from_slice(&subdir_offset.to_le_bytes());
    out.extend_from_slice(&0u64.to_le_bytes()); // liReserved1
    out.extend_from_slice(&0u64.to_le_bytes()); // liReserved2
    out.extend_from_slice(&entry.creation_time.to_le_bytes());
    out.extend_from_slice(&entry.last_access_time.to_le_bytes());
    out.extend_from_slice(&entry.last_write_time.to_le_bytes());
    out.extend_from_slice(&primary_hash_field);
    out.extend_from_slice(&0u32.to_le_bytes()); // +0x54 dwUnused = 0

    // +0x58 union: reparse always takes precedence over hardlink when attribute bit is set.
    let union_val: u64 = if entry.is_reparse() {
        match entry.link_or_reparse {
            LinkOrReparse::Reparse { tag, reserved } => {
                u64::from(tag) | (u64::from(reserved) << 32)
            }
            LinkOrReparse::HardLink(_) => 0,
        }
    } else {
        match entry.link_or_reparse {
            LinkOrReparse::HardLink(id) => id,
            LinkOrReparse::Reparse { .. } => 0,
        }
    };
    out.extend_from_slice(&union_val.to_le_bytes());

    out.extend_from_slice(&w_streams.to_le_bytes());
    out.extend_from_slice(&short_bytes_len.to_le_bytes());
    out.extend_from_slice(&name_bytes_len.to_le_bytes());

    if !name_u16.is_empty() {
        for cu in &name_u16 {
            out.extend_from_slice(&cu.to_le_bytes());
        }
        out.extend_from_slice(&0u16.to_le_bytes());
    }
    if !short_u16.is_empty() {
        for cu in &short_u16 {
            out.extend_from_slice(&cu.to_le_bytes());
        }
        out.extend_from_slice(&0u16.to_le_bytes());
    }

    pad_to_8(out);

    if !entry.tagged_items.is_empty() {
        for item in &entry.tagged_items {
            write_tagged_item(out, item)?;
        }
        // Zero terminator tag ends the tagged metadata list.
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
    }

    let entry_len = (out.len() - start) as u64;
    patch_u64_le(out, start, entry_len)?;

    for s in &streams {
        write_streamentry(out, s)?;
    }

    Ok(())
}

fn write_streamentry(out: &mut Vec<u8>, stream: &StreamEntry) -> Result<()> {
    let start = out.len();
    let name_u16: Vec<u16> = stream.name.encode_utf16().collect();
    let name_bytes_len = u16::try_from(
        name_u16
            .len()
            .checked_mul(2)
            .ok_or_else(|| CrismError::invalid_data("STREAMENTRY", "stream name too long"))?,
    )
    .map_err(|_| CrismError::invalid_data("STREAMENTRY", "stream name exceeds u16"))?;

    out.extend_from_slice(&0u64.to_le_bytes()); // liLength placeholder
    out.extend_from_slice(&0u64.to_le_bytes()); // liReserved
    out.extend_from_slice(&stream.hash);
    out.extend_from_slice(&name_bytes_len.to_le_bytes());
    for cu in &name_u16 {
        out.extend_from_slice(&cu.to_le_bytes());
    }
    // ERRATA_ROUND2.md §3: always emit explicit 2-byte UTF-16LE NUL terminator
    // before 8-byte alignment padding (empty "" => liLength 40, "meta" => liLength 48).
    out.extend_from_slice(&0u16.to_le_bytes());
    pad_to_8(out);

    let len = (out.len() - start) as u64;
    patch_u64_le(out, start, len)?;
    Ok(())
}

fn write_tagged_item(out: &mut Vec<u8>, item: &TaggedItem) -> Result<()> {
    let (tag, payload): (u32, Vec<u8>) = match item {
        TaggedItem::ObjectId(id) => (1, id.to_vec()),
        TaggedItem::ExtendedAttrs(eas) => (2, encode_eas(eas)?),
        TaggedItem::RawTag3(raw) => (3, raw.clone()),
        TaggedItem::CaseSensitive(bytes) => (4, bytes.to_vec()),
        TaggedItem::Unknown { tag, payload } => (*tag, payload.clone()),
    };
    let len = u32::try_from(payload.len())
        .map_err(|_| CrismError::invalid_data("tagged_item", "payload exceeds u32"))?;
    out.extend_from_slice(&tag.to_le_bytes());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&payload);
    pad_to_8(out);
    Ok(())
}

fn parse_dir_list(stream: &[u8], start_offset: usize) -> Result<Vec<DirEntry>> {
    let mut entries = Vec::new();
    let mut offset = start_offset;

    loop {
        if offset + 8 > stream.len() {
            return Err(CrismError::invalid_data(
                "DIRENTRY",
                format!("sibling terminator missing at offset {offset}"),
            ));
        }
        let li_length = read_u64_le(stream, offset) as usize;
        if li_length == 0 {
            break;
        }
        if li_length < DIRENTRY_FIXED_SIZE || (li_length & 7) != 0 {
            return Err(CrismError::invalid_data(
                "DIRENTRY",
                format!("invalid liLength {li_length} at offset {offset}"),
            ));
        }
        let entry_end = offset
            .checked_add(li_length)
            .ok_or_else(|| CrismError::invalid_data("DIRENTRY", "entry offset overflow"))?;
        if entry_end > stream.len() {
            return Err(CrismError::invalid_data(
                "DIRENTRY",
                format!(
                    "DIRENTRY exceeds stream bounds ({entry_end} > {})",
                    stream.len()
                ),
            ));
        }

        let buf = &stream[offset..entry_end];
        let attributes = read_u32_le(buf, 0x08);
        let security_id = read_u32_le(buf, 0x0C);
        let subdir_offset = read_u64_le(buf, 0x10) as usize;
        let reserved1 = read_u64_le(buf, 0x18);
        let reserved2 = read_u64_le(buf, 0x20);
        let creation_time = FileTime(read_u64_le(buf, 0x28));
        let last_access_time = FileTime(read_u64_le(buf, 0x30));
        let last_write_time = FileTime(read_u64_le(buf, 0x38));

        let mut hash = [0u8; 20];
        hash.copy_from_slice(&buf[0x40..0x54]);

        let raw_union = read_u64_le(buf, 0x58);
        let link_or_reparse = if (attributes & FILE_ATTR_REPARSE_POINT) != 0 {
            LinkOrReparse::Reparse {
                tag: (raw_union & 0xFFFF_FFFF) as u32,
                reserved: (raw_union >> 32) as u32,
            }
        } else {
            LinkOrReparse::HardLink(raw_union)
        };

        let w_streams = read_u16_le(buf, 0x60) as usize;
        let w_short_len = read_u16_le(buf, 0x62) as usize;
        let w_name_len = read_u16_le(buf, 0x64) as usize;

        if (w_name_len & 1) != 0 || (w_short_len & 1) != 0 {
            return Err(CrismError::invalid_data(
                "DIRENTRY",
                "UTF-16LE name length must be even",
            ));
        }

        let name_end = DIRENTRY_FIXED_SIZE
            .checked_add(w_name_len)
            .ok_or_else(|| CrismError::invalid_data("DIRENTRY", "file name overflow"))?;
        if name_end > buf.len() {
            return Err(CrismError::invalid_data(
                "DIRENTRY",
                "wFileNameLength exceeds liLength",
            ));
        }
        let file_name = decode_utf16le(&buf[DIRENTRY_FIXED_SIZE..name_end]);

        // Verified against `sample.wim`: when wFileNameLength == 0, name_part == 0
        // (root DIRENTRY liLength = align8(0x66) = 0x68 = 104 bytes).
        let name_part = if w_name_len > 0 { w_name_len + 2 } else { 0 };
        let short_start = DIRENTRY_FIXED_SIZE + name_part;
        let short_end = short_start
            .checked_add(w_short_len)
            .ok_or_else(|| CrismError::invalid_data("DIRENTRY", "short name overflow"))?;
        if short_end > buf.len() {
            return Err(CrismError::invalid_data(
                "DIRENTRY",
                "wShortNameLength exceeds liLength",
            ));
        }
        let short_name = decode_utf16le(&buf[short_start..short_end]);

        let short_part = if w_short_len > 0 { w_short_len + 2 } else { 0 };
        let tag_start = align_up_8(DIRENTRY_FIXED_SIZE + name_part + short_part)?;
        let tagged_items = parse_tagged_items(buf, tag_start)?;

        let mut cursor = entry_end;
        let mut streams = Vec::with_capacity(w_streams);
        for _ in 0..w_streams {
            if cursor + 8 > stream.len() {
                return Err(CrismError::invalid_data(
                    "STREAMENTRY",
                    "stream entry extends past metadata stream",
                ));
            }
            let s_len = read_u64_le(stream, cursor) as usize;
            if s_len < STREAMENTRY_FIXED_SIZE || (s_len & 7) != 0 {
                return Err(CrismError::invalid_data(
                    "STREAMENTRY",
                    format!("invalid STREAMENTRY liLength {s_len}"),
                ));
            }
            let s_end = cursor
                .checked_add(s_len)
                .ok_or_else(|| CrismError::invalid_data("STREAMENTRY", "stream offset overflow"))?;
            if s_end > stream.len() {
                return Err(CrismError::invalid_data(
                    "STREAMENTRY",
                    "STREAMENTRY exceeds metadata stream bounds",
                ));
            }
            let sbuf = &stream[cursor..s_end];
            let reserved = read_u64_le(sbuf, 0x08);
            let mut s_hash = [0u8; 20];
            s_hash.copy_from_slice(&sbuf[0x10..0x24]);
            let name_len = read_u16_le(sbuf, 0x24) as usize;
            if (name_len & 1) != 0 {
                return Err(CrismError::invalid_data(
                    "STREAMENTRY",
                    format!("odd wStreamNameLength {name_len} (0x8007000D)"),
                ));
            }
            let s_name_end = STREAMENTRY_FIXED_SIZE
                .checked_add(name_len)
                .ok_or_else(|| CrismError::invalid_data("STREAMENTRY", "stream name overflow"))?;
            if s_name_end > sbuf.len() {
                return Err(CrismError::invalid_data(
                    "STREAMENTRY",
                    "wStreamNameLength exceeds STREAMENTRY liLength",
                ));
            }
            let name = decode_utf16le(&sbuf[STREAMENTRY_FIXED_SIZE..s_name_end]);
            streams.push(StreamEntry {
                reserved,
                hash: s_hash,
                name,
            });
            cursor = s_end;
        }

        let children = if subdir_offset != 0 && (attributes & FILE_ATTR_DIRECTORY) != 0 {
            parse_dir_list(stream, subdir_offset)?
        } else {
            Vec::new()
        };

        entries.push(DirEntry {
            attributes,
            security_id,
            reserved1,
            reserved2,
            creation_time,
            last_access_time,
            last_write_time,
            hash,
            link_or_reparse,
            file_name,
            short_name,
            tagged_items,
            streams,
            children,
        });

        offset = cursor;
    }

    Ok(entries)
}

fn parse_tagged_items(buf: &[u8], mut offset: usize) -> Result<Vec<TaggedItem>> {
    let mut items = Vec::new();
    while offset < buf.len() && buf.len() - offset >= 8 {
        let tag = read_u32_le(buf, offset);
        let len = read_u32_le(buf, offset + 4) as usize;
        if tag == 0 {
            break;
        }
        let payload_start = offset
            .checked_add(8)
            .ok_or_else(|| CrismError::invalid_data("tagged_item", "offset overflow"))?;
        let payload_end = payload_start
            .checked_add(len)
            .ok_or_else(|| CrismError::invalid_data("tagged_item", "payload overflow"))?;
        if payload_end > buf.len() {
            return Err(CrismError::invalid_data(
                "tagged_item",
                format!("tagged item {tag} exceeds DIRENTRY bounds"),
            ));
        }
        let payload = &buf[payload_start..payload_end];
        let item = match tag {
            1 if payload.len() == 0x40 => {
                let mut id = [0u8; 64];
                id.copy_from_slice(payload);
                TaggedItem::ObjectId(id)
            }
            2 if payload.len() >= 9 => TaggedItem::ExtendedAttrs(parse_eas(payload)?),
            3 => TaggedItem::RawTag3(payload.to_vec()),
            4 if payload.len() == 4 => {
                let mut bytes = [0u8; 4];
                bytes.copy_from_slice(payload);
                TaggedItem::CaseSensitive(bytes)
            }
            other => TaggedItem::Unknown {
                tag: other,
                payload: payload.to_vec(),
            },
        };
        items.push(item);
        offset = align_up_8(payload_end)?;
    }
    Ok(items)
}

fn parse_eas(payload: &[u8]) -> Result<Vec<ExtendedAttr>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < payload.len() {
        if payload.len() - pos < 4 {
            return Err(CrismError::invalid_data("EA", "truncated EA header"));
        }
        let val_len = u16::from_le_bytes([payload[pos], payload[pos + 1]]) as usize;
        let name_len = usize::from(payload[pos + 2]);
        let flags = payload[pos + 3];
        let name_start = pos + 4;
        let name_end = name_start + name_len;
        let val_start = name_end + 1; // +1 for ASCII NUL terminator
        let val_end = val_start
            .checked_add(val_len)
            .ok_or_else(|| CrismError::invalid_data("EA", "EA value overflow"))?;
        if val_end > payload.len() {
            return Err(CrismError::invalid_data("EA", "EA entry exceeds payload"));
        }
        let name = String::from_utf8_lossy(&payload[name_start..name_end]).into_owned();
        let value = payload[val_start..val_end].to_vec();
        out.push(ExtendedAttr { name, flags, value });
        pos = val_end;
    }
    Ok(out)
}

fn encode_eas(eas: &[ExtendedAttr]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for ea in eas {
        let name_bytes = ea.name.as_bytes();
        let name_len = u8::try_from(name_bytes.len())
            .map_err(|_| CrismError::invalid_data("EA", "EA name length exceeds 255"))?;
        let val_len = u16::try_from(ea.value.len())
            .map_err(|_| CrismError::invalid_data("EA", "EA value length exceeds u16"))?;
        out.extend_from_slice(&val_len.to_le_bytes());
        out.push(name_len);
        out.push(ea.flags);
        out.extend_from_slice(name_bytes);
        out.push(0); // NUL terminator
        out.extend_from_slice(&ea.value);
    }
    Ok(out)
}

fn decode_utf16le(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

fn cmp_utf16_ci(a: &str, b: &str) -> std::cmp::Ordering {
    let mut ia = a.encode_utf16().map(fold_utf16_upper);
    let mut ib = b.encode_utf16().map(fold_utf16_upper);
    loop {
        match (ia.next(), ib.next()) {
            (Some(ca), Some(cb)) => match ca.cmp(&cb) {
                std::cmp::Ordering::Equal => continue,
                ord => return ord,
            },
            (None, Some(_)) => return std::cmp::Ordering::Less,
            (Some(_), None) => return std::cmp::Ordering::Greater,
            (None, None) => return std::cmp::Ordering::Equal,
        }
    }
}

fn fold_utf16_upper(cu: u16) -> u16 {
    if (b'a' as u16..=b'z' as u16).contains(&cu) {
        cu - 32
    } else if let Some(ch) = char::from_u32(u32::from(cu)) {
        ch.to_uppercase()
            .next()
            .and_then(|u| u16::try_from(u as u32).ok())
            .unwrap_or(cu)
    } else {
        cu
    }
}

fn align_up_8(val: usize) -> Result<usize> {
    val.checked_add(7)
        .map(|v| v & !7)
        .ok_or_else(|| CrismError::invalid_data("metadata", "alignment overflow"))
}

fn pad_to_8(out: &mut Vec<u8>) {
    let rem = out.len() & 7;
    if rem != 0 {
        out.resize(out.len() + (8 - rem), 0);
    }
}

fn patch_u64_le(out: &mut [u8], pos: usize, val: u64) -> Result<()> {
    let end = pos
        .checked_add(8)
        .ok_or_else(|| CrismError::invalid_data("metadata", "patch offset overflow"))?;
    let slice = out
        .get_mut(pos..end)
        .ok_or_else(|| CrismError::invalid_data("metadata", "patch out of bounds"))?;
    slice.copy_from_slice(&val.to_le_bytes());
    Ok(())
}

fn read_u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

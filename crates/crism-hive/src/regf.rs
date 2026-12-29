//! Pure-Rust Windows REGF hive parser, cell allocator, and writer supporting
//! `hbin` dirty tracking, `nk`, `vk` (including inline `<= 4` B), `lf`/`lh`/`li`/`ri`,
//! `sk` (byte-exact SD preservation), `db` (big data `> 16 KiB`), and dirty-log protection.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use crism_types::{CrismError, FileTime, RegValue, Result};

use crate::checksum::{
    update_base_block_fields, verify_base_block, RegfHeader, BASE_BLOCK_SIZE, HBIN_MAGIC,
    REGF_MAGIC,
};

/// Sentinel offset indicating no cell is linked.
pub const INVALID_CELL_OFFSET: u32 = 0xFFFF_FFFF;
/// Header size of each `hbin` block (`32` bytes).
pub const HBIN_HEADER_SIZE: usize = 0x20;
/// Maximum payload bytes stored in a single `db` big-data segment.
pub const BIG_DATA_SEGMENT_MAX: usize = 16344;
/// Inline `vk` data flag (MSB of `DataLength`).
pub const VK_DATA_INLINE_FLAG: u32 = 0x8000_0000;
/// `nk` flag indicating compressed ASCII key name.
pub const NK_FLAG_COMP_NAME: u16 = 0x0020;
/// `nk` flag indicating hive entry (root key).
pub const NK_FLAG_HIVE_ENTRY: u16 = 0x0004;
/// `vk` flag indicating compressed ASCII value name.
pub const VK_FLAG_COMP_NAME: u16 = 0x0001;

/// Windows `REG_*` numeric type identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum RegType {
    /// `REG_NONE` (0).
    None = 0,
    /// `REG_SZ` (1).
    Sz = 1,
    /// `REG_EXPAND_SZ` (2).
    ExpandSz = 2,
    /// `REG_BINARY` (3).
    Binary = 3,
    /// `REG_DWORD` (4).
    Dword = 4,
    /// `REG_MULTI_SZ` (7).
    MultiSz = 7,
    /// `REG_QWORD` (11).
    Qword = 11,
}

impl RegType {
    /// Encodes a [`RegValue`] into `(raw_reg_type, raw_bytes)`.
    #[must_use]
    pub fn encode_value(val: &RegValue) -> (u32, Vec<u8>) {
        match val {
            RegValue::None => (Self::None as u32, Vec::new()),
            RegValue::String(s) => (Self::Sz as u32, encode_utf16_nul(s)),
            RegValue::ExpandString(s) => (Self::ExpandSz as u32, encode_utf16_nul(s)),
            RegValue::Binary(b) => (Self::Binary as u32, b.clone()),
            RegValue::Dword(v) => (Self::Dword as u32, v.to_le_bytes().to_vec()),
            RegValue::MultiString(list) => {
                let mut out = Vec::new();
                for s in list {
                    for u in s.encode_utf16() {
                        out.extend_from_slice(&u.to_le_bytes());
                    }
                    out.extend_from_slice(&0u16.to_le_bytes());
                }
                out.extend_from_slice(&0u16.to_le_bytes());
                (Self::MultiSz as u32, out)
            }
            RegValue::Qword(v) => (Self::Qword as u32, v.to_le_bytes().to_vec()),
            RegValue::Raw { reg_type, data } => (*reg_type, data.clone()),
        }
    }

    /// Decodes `(raw_reg_type, raw_bytes)` into a typed [`RegValue`].
    #[must_use]
    pub fn decode_value(reg_type: u32, data: Vec<u8>) -> RegValue {
        match reg_type {
            0 => RegValue::None,
            1 => RegValue::String(decode_utf16_nul(&data)),
            2 => RegValue::ExpandString(decode_utf16_nul(&data)),
            3 => RegValue::Binary(data),
            4 if data.len() == 4 => {
                RegValue::Dword(u32::from_le_bytes([data[0], data[1], data[2], data[3]]))
            }
            7 => RegValue::MultiString(decode_multi_utf16(&data)),
            11 if data.len() == 8 => RegValue::Qword(u64::from_le_bytes([
                data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
            ])),
            _ => RegValue::Raw { reg_type, data },
        }
    }
}

/// Represents one 4 KiB-aligned `"hbin"` block with dirty tracking.
#[derive(Debug, Clone)]
pub struct Hbin {
    /// Offset relative to start of hive bins area (first `hbin` is `0`).
    pub rel_offset: u32,
    /// Total byte size of this `hbin` (multiple of 4096).
    pub size: u32,
    /// Raw block contents including the 32-byte `"hbin"` header.
    pub data: Vec<u8>,
    /// Tracks whether cells in this `hbin` were modified since last open/commit.
    pub dirty: bool,
}

impl Hbin {
    /// Creates a fresh zero-initialized `hbin` containing a single free cell covering
    /// the entire body `[0x20 .. size)`.
    #[must_use]
    pub fn new(rel_offset: u32, size: u32) -> Self {
        let mut data = vec![0u8; size as usize];
        data[0x00..0x04].copy_from_slice(HBIN_MAGIC);
        data[0x04..0x08].copy_from_slice(&rel_offset.to_le_bytes());
        data[0x08..0x0C].copy_from_slice(&size.to_le_bytes());
        let free_size = (size as i32) - (HBIN_HEADER_SIZE as i32);
        data[HBIN_HEADER_SIZE..HBIN_HEADER_SIZE + 4].copy_from_slice(&free_size.to_le_bytes());
        Self {
            rel_offset,
            size,
            data,
            dirty: true,
        }
    }
}

/// Parsed view of a registry key (`nk`) record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegKey {
    /// Relative cell offset of this `nk`.
    pub cell_offset: u32,
    /// Key flags.
    pub flags: u16,
    /// Last write timestamp (`FILETIME`).
    pub last_write_time: FileTime,
    /// Parent `nk` cell offset.
    pub parent_offset: u32,
    /// Number of immediate subkeys.
    pub subkey_count: u32,
    /// Offset of the subkey index list (`lf`/`lh`/`li`/`ri`).
    pub subkey_list_offset: u32,
    /// Number of values.
    pub value_count: u32,
    /// Offset of the value list (`u32[]`).
    pub value_list_offset: u32,
    /// Offset of the associated `sk` security descriptor cell.
    pub security_offset: u32,
    /// Decoded key name.
    pub name: String,
}

/// Pure-Rust REGF offline registry hive reader/writer.
#[derive(Debug, Clone)]
pub struct RegfHive {
    /// Human-readable label for diagnostics (e.g. `"SOFTWARE"`).
    pub label: String,
    /// Backing file path when opened from disk.
    pub path: Option<PathBuf>,
    /// Raw 4 KiB base block (`[0x000..0x1000)`).
    base_block: Vec<u8>,
    /// Parsed header metadata.
    pub header: RegfHeader,
    /// Parsed `hbin` blocks covering the hive bins region.
    pub hbins: Vec<Hbin>,
    /// Whether the hive is flagged dirty (`Sequence1 != Sequence2` or non-empty `.LOG1`/`.LOG2`).
    dirty: bool,
    /// Optional reason why the hive is flagged dirty.
    pub dirty_reason: Option<String>,
    /// Whether in-memory edits have been made since load/commit.
    modified: bool,
}

impl RegfHive {
    /// Creates a brand-new minimal valid REGF hive with a root key and root `sk` node.
    pub fn create_empty(label: impl Into<String>, root_name: &str) -> Result<Self> {
        let label = label.into();
        let mut base_block = vec![0u8; BASE_BLOCK_SIZE];
        base_block[0x00..0x04].copy_from_slice(REGF_MAGIC);
        base_block[0x04..0x08].copy_from_slice(&1u32.to_le_bytes());
        base_block[0x08..0x0C].copy_from_slice(&1u32.to_le_bytes());
        base_block[0x14..0x18].copy_from_slice(&1u32.to_le_bytes()); // major version
        base_block[0x18..0x1C].copy_from_slice(&5u32.to_le_bytes()); // minor version (1.5)
        base_block[0x20..0x24].copy_from_slice(&1u32.to_le_bytes()); // Format = Direct Memory Load
        base_block[0x28..0x2C].copy_from_slice(&(BASE_BLOCK_SIZE as u32).to_le_bytes());
        base_block[0x2C..0x30].copy_from_slice(&1u32.to_le_bytes()); // clustering factor

        let hbin = Hbin::new(0, BASE_BLOCK_SIZE as u32);
        let header = RegfHeader {
            sequence1: 1,
            sequence2: 1,
            root_cell_offset: INVALID_CELL_OFFSET,
            hive_bins_data_size: BASE_BLOCK_SIZE as u32,
            checksum: 0,
        };
        let mut hive = Self {
            label,
            path: None,
            base_block,
            header,
            hbins: vec![hbin],
            dirty: false,
            dirty_reason: None,
            modified: true,
        };

        // Minimal valid self-relative SECURITY_DESCRIPTOR placeholder (20 bytes).
        let default_sd = [
            0x01, 0x00, 0x04, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        let sk_off = hive.alloc_sk(&default_sd, INVALID_CELL_OFFSET, INVALID_CELL_OFFSET)?;
        hive.write_u32_at_cell(sk_off, 0x04, sk_off)?; // flink = self
        hive.write_u32_at_cell(sk_off, 0x08, sk_off)?; // blink = self
        hive.write_u32_at_cell(sk_off, 0x0C, 1)?; // refcount = 1

        let root_off = hive.alloc_nk(
            root_name,
            NK_FLAG_HIVE_ENTRY,
            INVALID_CELL_OFFSET,
            sk_off,
            FileTime(0),
        )?;
        hive.header.root_cell_offset = root_off;
        hive.refresh_base_block(1, 1)?;
        Ok(hive)
    }

    /// Opens a REGF hive file from disk and detects dirty state via
    /// `Sequence1 != Sequence2` and sibling non-empty `.LOG1` / `.LOG2` files.
    pub fn open(path: impl AsRef<Path>, label: impl Into<String>) -> Result<Self> {
        let p = path.as_ref();
        let label = label.into();
        let bytes = fs::read(p)?;
        let mut hive = Self::from_bytes(&bytes, label)?;
        hive.path = Some(p.to_path_buf());

        // Sibling `.LOG1` / `.LOG2` non-empty check.
        if !hive.dirty {
            for suffix in [".LOG1", ".LOG2", ".log1", ".log2"] {
                let log_path = PathBuf::from(format!("{}{suffix}", p.display()));
                if let Ok(meta) = fs::metadata(&log_path) {
                    if meta.len() > 0 {
                        hive.dirty = true;
                        hive.dirty_reason = Some(format!(
                            "dirty hive: sibling log '{}' is non-empty ({} bytes)",
                            log_path.display(),
                            meta.len()
                        ));
                        break;
                    }
                }
            }
        }
        Ok(hive)
    }

    /// Parses a REGF hive from raw bytes.
    pub fn from_bytes(bytes: &[u8], label: impl Into<String>) -> Result<Self> {
        let label = label.into();
        let header = verify_base_block(bytes, bytes.len(), &label)?;
        let base_block = bytes[..BASE_BLOCK_SIZE].to_vec();
        let bins_end = BASE_BLOCK_SIZE
            .checked_add(header.hive_bins_data_size as usize)
            .ok_or_else(|| CrismError::hive_error(&label, "bins_end overflow"))?;

        let mut hbins = Vec::new();
        let mut cursor = BASE_BLOCK_SIZE;
        while cursor < bins_end {
            let hdr_end = cursor
                .checked_add(HBIN_HEADER_SIZE)
                .ok_or_else(|| CrismError::hive_error(&label, "hbin header overflow"))?;
            if hdr_end > bins_end {
                return Err(CrismError::hive_error(&label, "truncated hbin header"));
            }
            if &bytes[cursor..cursor + 4] != HBIN_MAGIC {
                return Err(CrismError::hive_error(
                    &label,
                    format!("invalid hbin signature at offset 0x{cursor:X}"),
                ));
            }
            let rel_offset = u32::from_le_bytes([
                bytes[cursor + 4],
                bytes[cursor + 5],
                bytes[cursor + 6],
                bytes[cursor + 7],
            ]);
            let size = u32::from_le_bytes([
                bytes[cursor + 8],
                bytes[cursor + 9],
                bytes[cursor + 10],
                bytes[cursor + 11],
            ]);
            if size < BASE_BLOCK_SIZE as u32 || (size as usize) % BASE_BLOCK_SIZE != 0 {
                return Err(CrismError::hive_error(
                    &label,
                    format!("invalid hbin size {size} at offset 0x{cursor:X}"),
                ));
            }
            let expected_rel = (cursor - BASE_BLOCK_SIZE) as u32;
            if rel_offset != expected_rel {
                return Err(CrismError::hive_error(
                    &label,
                    format!("hbin offset mismatch: header 0x{rel_offset:X} != expected 0x{expected_rel:X}"),
                ));
            }
            let end = cursor
                .checked_add(size as usize)
                .ok_or_else(|| CrismError::hive_error(&label, "hbin end overflow"))?;
            if end > bins_end {
                return Err(CrismError::hive_error(
                    &label,
                    "hbin exceeds HiveBinsDataSize",
                ));
            }
            hbins.push(Hbin {
                rel_offset,
                size,
                data: bytes[cursor..end].to_vec(),
                dirty: false,
            });
            cursor = end;
        }

        let (dirty, dirty_reason) = if header.is_dirty() {
            (
                true,
                Some(format!(
                    "dirty hive: Sequence1 ({}) != Sequence2 ({})",
                    header.sequence1, header.sequence2
                )),
            )
        } else {
            (false, None)
        };

        let hive = Self {
            label,
            path: None,
            base_block,
            header,
            hbins,
            dirty,
            dirty_reason,
            modified: false,
        };

        // Validate root cell offset immediately so corrupt offsets fail on open.
        if hive.header.root_cell_offset != INVALID_CELL_OFFSET {
            let _ = hive.read_nk(hive.header.root_cell_offset)?;
        }
        Ok(hive)
    }

    /// Returns `true` if the hive is flagged dirty (`Sequence1 != Sequence2` or `.LOG1`/`.LOG2`).
    #[must_use]
    pub const fn is_dirty(&self) -> bool {
        self.dirty
    }

    /// Returns `true` if any in-memory mutations have been recorded since open/commit.
    #[must_use]
    pub const fn is_modified(&self) -> bool {
        self.modified
    }

    /// Returns the root key node.
    pub fn root_key(&self) -> Result<RegKey> {
        self.read_nk(self.header.root_cell_offset)
    }

    /// Looks up a key path relative to root (using `\` or `/` separators, case-insensitive).
    pub fn find_key(&self, key_path: &str) -> Result<Option<RegKey>> {
        let mut current = self.header.root_cell_offset;
        for part in split_key_path(key_path) {
            let nk = self.read_nk(current)?;
            let subkeys = self.read_subkey_offsets(&nk)?;
            let mut found = None;
            for sub_off in subkeys {
                let sub = self.read_nk(sub_off)?;
                if sub.name.eq_ignore_ascii_case(part) {
                    found = Some(sub_off);
                    break;
                }
            }
            match found {
                Some(next) => current = next,
                None => return Ok(None),
            }
        }
        Ok(Some(self.read_nk(current)?))
    }

    /// Creates `key_path` (and any missing ancestors) and returns its [`RegKey`].
    pub fn create_key(&mut self, key_path: &str) -> Result<RegKey> {
        self.ensure_writable()?;
        let mut current = self.header.root_cell_offset;
        for part in split_key_path(key_path) {
            let nk = self.read_nk(current)?;
            let existing = self.read_subkey_offsets(&nk)?;
            let mut matched = None;
            for sub_off in &existing {
                let sub = self.read_nk(*sub_off)?;
                if sub.name.eq_ignore_ascii_case(part) {
                    matched = Some(*sub_off);
                    break;
                }
            }
            if let Some(sub_off) = matched {
                current = sub_off;
            } else {
                let new_off = self.alloc_nk(part, 0, current, nk.security_offset, FileTime(0))?;
                self.inc_sk_refcount(nk.security_offset)?;
                let mut updated = existing;
                updated.push(new_off);
                self.replace_subkey_list(current, &updated)?;
                current = new_off;
                self.modified = true;
            }
        }
        self.read_nk(current)
    }

    /// Lists immediate subkey names under `key_path`.
    pub fn enum_keys(&self, key_path: &str) -> Result<Vec<String>> {
        let Some(nk) = self.find_key(key_path)? else {
            return Err(CrismError::hive_error(
                &self.label,
                format!("key not found: '{key_path}'"),
            ));
        };
        let offsets = self.read_subkey_offsets(&nk)?;
        let mut names = Vec::with_capacity(offsets.len());
        for off in offsets {
            names.push(self.read_nk(off)?.name);
        }
        Ok(names)
    }

    /// Lists value names under `key_path` (default value is `""`).
    pub fn enum_values(&self, key_path: &str) -> Result<Vec<String>> {
        let Some(nk) = self.find_key(key_path)? else {
            return Err(CrismError::hive_error(
                &self.label,
                format!("key not found: '{key_path}'"),
            ));
        };
        let val_offsets = self.read_value_offsets(&nk)?;
        let mut names = Vec::with_capacity(val_offsets.len());
        for off in val_offsets {
            names.push(self.read_vk_name(off)?);
        }
        Ok(names)
    }

    /// Reads a value from `key_path` (returns `Ok(None)` when key or value is absent).
    pub fn get_value(&self, key_path: &str, name: &str) -> Result<Option<RegValue>> {
        let Some(nk) = self.find_key(key_path)? else {
            return Ok(None);
        };
        for off in self.read_value_offsets(&nk)? {
            let vname = self.read_vk_name(off)?;
            if vname.eq_ignore_ascii_case(name) {
                return Ok(Some(self.read_vk_value(off)?));
            }
        }
        Ok(None)
    }

    /// Sets or replaces a value under `key_path` (creating the key if missing).
    pub fn set_value(&mut self, key_path: &str, name: &str, val: &RegValue) -> Result<()> {
        self.ensure_writable()?;
        let nk = self.create_key(key_path)?;
        let mut val_offsets = self.read_value_offsets(&nk)?;
        let (reg_type, raw_data) = RegType::encode_value(val);

        let mut replace_idx = None;
        for (i, &off) in val_offsets.iter().enumerate() {
            if self.read_vk_name(off)?.eq_ignore_ascii_case(name) {
                replace_idx = Some(i);
                break;
            }
        }

        let new_vk = self.alloc_vk(name, reg_type, &raw_data)?;
        if let Some(idx) = replace_idx {
            let old_vk = val_offsets[idx];
            self.free_vk(old_vk)?;
            val_offsets[idx] = new_vk;
        } else {
            val_offsets.push(new_vk);
        }
        self.replace_value_list(nk.cell_offset, &val_offsets)?;
        self.modified = true;
        Ok(())
    }

    /// Deletes a single value under `key_path`.
    pub fn delete_value(&mut self, key_path: &str, name: &str) -> Result<()> {
        self.ensure_writable()?;
        let Some(nk) = self.find_key(key_path)? else {
            return Err(CrismError::hive_error(
                &self.label,
                format!("key not found: '{key_path}'"),
            ));
        };
        let mut val_offsets = self.read_value_offsets(&nk)?;
        let Some(pos) = val_offsets.iter().position(|&off| {
            self.read_vk_name(off)
                .map(|n| n.eq_ignore_ascii_case(name))
                .unwrap_or(false)
        }) else {
            return Err(CrismError::hive_error(
                &self.label,
                format!("value '{name}' not found under '{key_path}'"),
            ));
        };
        let removed = val_offsets.remove(pos);
        self.free_vk(removed)?;
        self.replace_value_list(nk.cell_offset, &val_offsets)?;
        self.modified = true;
        Ok(())
    }

    /// Deletes `key_path` and its entire subtree.
    pub fn delete_key(&mut self, key_path: &str) -> Result<()> {
        self.ensure_writable()?;
        let parts = split_key_path(key_path);
        if parts.is_empty() {
            return Err(CrismError::hive_error(
                &self.label,
                "cannot delete root key",
            ));
        }
        let parent_path = parts[..parts.len() - 1].join("\\");
        let target_name = parts[parts.len() - 1];
        let Some(parent_nk) = self.find_key(&parent_path)? else {
            return Err(CrismError::hive_error(
                &self.label,
                format!("parent key not found: '{parent_path}'"),
            ));
        };
        let mut sub_offsets = self.read_subkey_offsets(&parent_nk)?;
        let mut target_idx = None;
        for (i, &off) in sub_offsets.iter().enumerate() {
            if self.read_nk(off)?.name.eq_ignore_ascii_case(target_name) {
                target_idx = Some(i);
                break;
            }
        }
        let Some(idx) = target_idx else {
            return Err(CrismError::hive_error(
                &self.label,
                format!("key not found: '{key_path}'"),
            ));
        };
        let removed_off = sub_offsets.remove(idx);
        let mut visited = BTreeSet::new();
        self.free_key_subtree(removed_off, &mut visited)?;
        self.replace_subkey_list(parent_nk.cell_offset, &sub_offsets)?;
        self.modified = true;
        Ok(())
    }

    /// Assigns a raw self-relative Windows `SECURITY_DESCRIPTOR` verbatim to `key_path`.
    pub fn set_key_security(&mut self, key_path: &str, sd: &[u8]) -> Result<()> {
        self.ensure_writable()?;
        let Some(nk) = self.find_key(key_path)? else {
            return Err(CrismError::hive_error(
                &self.label,
                format!("key not found: '{key_path}'"),
            ));
        };
        let old_sk = nk.security_offset;
        let new_sk = self.find_or_alloc_sk(sd, old_sk)?;
        if new_sk != old_sk {
            self.write_u32_at_cell(nk.cell_offset, 0x2C, new_sk)?;
            self.dec_sk_refcount(old_sk)?;
            self.modified = true;
        }
        Ok(())
    }

    /// Reads the raw self-relative Windows `SECURITY_DESCRIPTOR` assigned to `key_path`.
    pub fn get_key_security(&self, key_path: &str) -> Result<Option<Vec<u8>>> {
        let Some(nk) = self.find_key(key_path)? else {
            return Ok(None);
        };
        if nk.security_offset == INVALID_CELL_OFFSET {
            return Ok(None);
        }
        Ok(Some(self.read_sk_sd(nk.security_offset)?))
    }

    /// Advances `Sequence1` and `Sequence2`, recomputes the XOR-32 base block checksum,
    /// and returns the serialized hive bytes.
    pub fn prepare_commit_bytes(&mut self) -> Result<Vec<u8>> {
        self.ensure_writable()?;
        let next_seq = self.header.sequence1.wrapping_add(1);
        self.refresh_base_block(next_seq, next_seq)?;
        self.modified = false;
        let mut out =
            Vec::with_capacity(BASE_BLOCK_SIZE + self.header.hive_bins_data_size as usize);
        out.extend_from_slice(&self.base_block);
        for hbin in &mut self.hbins {
            out.extend_from_slice(&hbin.data);
            hbin.dirty = false;
        }
        Ok(out)
    }

    /// Serializes the current in-memory hive bytes without advancing sequence numbers.
    pub fn to_bytes_snapshot(&self) -> Vec<u8> {
        let mut out =
            Vec::with_capacity(BASE_BLOCK_SIZE + self.header.hive_bins_data_size as usize);
        out.extend_from_slice(&self.base_block);
        for hbin in &self.hbins {
            out.extend_from_slice(&hbin.data);
        }
        out
    }

    /// Returns the number of `hbin` blocks currently marked dirty.
    #[must_use]
    pub fn dirty_hbin_count(&self) -> usize {
        self.hbins.iter().filter(|h| h.dirty).count()
    }

    fn ensure_writable(&self) -> Result<()> {
        if self.dirty {
            let reason = self
                .dirty_reason
                .as_deref()
                .unwrap_or("hive is marked dirty");
            return Err(CrismError::hive_error(&self.label, reason));
        }
        Ok(())
    }

    fn refresh_base_block(&mut self, seq1: u32, seq2: u32) -> Result<()> {
        let total_bins: u32 = self
            .hbins
            .iter()
            .try_fold(0u32, |acc, h| acc.checked_add(h.size))
            .ok_or_else(|| CrismError::hive_error(&self.label, "total hbin size overflow"))?;
        let csum = update_base_block_fields(
            &mut self.base_block,
            seq1,
            seq2,
            self.header.root_cell_offset,
            total_bins,
            &self.label,
        )?;
        self.header.sequence1 = seq1;
        self.header.sequence2 = seq2;
        self.header.hive_bins_data_size = total_bins;
        self.header.checksum = csum;
        Ok(())
    }

    // ---- Low-level cell access helpers ----

    fn locate_hbin(&self, rel_offset: u32) -> Result<(usize, usize)> {
        if rel_offset == INVALID_CELL_OFFSET {
            return Err(CrismError::hive_error(
                &self.label,
                "invalid cell offset 0xFFFFFFFF",
            ));
        }
        for (idx, hbin) in self.hbins.iter().enumerate() {
            let end = hbin
                .rel_offset
                .checked_add(hbin.size)
                .ok_or_else(|| CrismError::hive_error(&self.label, "hbin bounds overflow"))?;
            if rel_offset >= hbin.rel_offset && rel_offset < end {
                let inner = (rel_offset - hbin.rel_offset) as usize;
                if inner < HBIN_HEADER_SIZE || inner + 4 > hbin.data.len() {
                    return Err(CrismError::hive_error(
                        &self.label,
                        format!("cell offset 0x{rel_offset:X} falls inside hbin header/border"),
                    ));
                }
                return Ok((idx, inner));
            }
        }
        Err(CrismError::hive_error(
            &self.label,
            format!("cell offset 0x{rel_offset:X} out of bounds"),
        ))
    }

    fn read_cell(&self, rel_offset: u32) -> Result<&[u8]> {
        let (idx, inner) = self.locate_hbin(rel_offset)?;
        let hbin = &self.hbins[idx];
        let raw_size = i32::from_le_bytes([
            hbin.data[inner],
            hbin.data[inner + 1],
            hbin.data[inner + 2],
            hbin.data[inner + 3],
        ]);
        if raw_size >= 0 {
            return Err(CrismError::hive_error(
                &self.label,
                format!("cell at 0x{rel_offset:X} is free (size={raw_size})"),
            ));
        }
        let abs_size = raw_size.unsigned_abs() as usize;
        if abs_size < 8 || abs_size % 8 != 0 {
            return Err(CrismError::hive_error(
                &self.label,
                format!("invalid allocated cell size {abs_size} at 0x{rel_offset:X}"),
            ));
        }
        let end = inner
            .checked_add(abs_size)
            .ok_or_else(|| CrismError::hive_error(&self.label, "cell end overflow"))?;
        let slice = hbin.data.get(inner + 4..end).ok_or_else(|| {
            CrismError::hive_error(&self.label, format!("cell at 0x{rel_offset:X} truncated"))
        })?;
        Ok(slice)
    }

    fn alloc_cell(&mut self, payload: &[u8]) -> Result<u32> {
        let needed = align_up_8(
            payload
                .len()
                .checked_add(4)
                .ok_or_else(|| CrismError::hive_error(&self.label, "cell size overflow"))?,
        )?;
        let needed_i32 = i32::try_from(needed)
            .map_err(|_| CrismError::hive_error(&self.label, "cell exceeds i32::MAX"))?;

        // First-fit scan across existing hbins.
        for hbin in &mut self.hbins {
            let mut cur = HBIN_HEADER_SIZE;
            while cur + 4 <= hbin.data.len() {
                let raw_sz = i32::from_le_bytes([
                    hbin.data[cur],
                    hbin.data[cur + 1],
                    hbin.data[cur + 2],
                    hbin.data[cur + 3],
                ]);
                let abs_sz = raw_sz.unsigned_abs() as usize;
                let Some(next_cur) = cur.checked_add(abs_sz) else {
                    break;
                };
                if abs_sz < 8 || abs_sz % 8 != 0 || next_cur > hbin.data.len() {
                    break;
                }
                if raw_sz > 0 && abs_sz >= needed {
                    let rem = abs_sz - needed;
                    if rem >= 8 {
                        hbin.data[cur..cur + 4].copy_from_slice(&(-needed_i32).to_le_bytes());
                        let rem_i32 = i32::try_from(rem).map_err(|_| {
                            CrismError::hive_error(&self.label, "free cell remainder > i32::MAX")
                        })?;
                        hbin.data[cur + needed..cur + needed + 4]
                            .copy_from_slice(&rem_i32.to_le_bytes());
                    } else {
                        let alloc_sz = -i32::try_from(abs_sz).map_err(|_| {
                            CrismError::hive_error(&self.label, "allocated cell size > i32::MAX")
                        })?;
                        hbin.data[cur..cur + 4].copy_from_slice(&alloc_sz.to_le_bytes());
                    }
                    hbin.data[cur + 4..cur + 4 + payload.len()].copy_from_slice(payload);
                    if needed - 4 > payload.len() {
                        hbin.data[cur + 4 + payload.len()..cur + needed].fill(0);
                    }
                    hbin.dirty = true;
                    return Ok(hbin.rel_offset + cur as u32);
                }
                cur = next_cur;
            }
        }

        // Grow by appending a new 4 KiB-aligned hbin.
        let last_end = self
            .hbins
            .last()
            .map_or(0u32, |h| h.rel_offset.saturating_add(h.size));
        let new_hbin_size = align_up_4k(
            needed
                .checked_add(HBIN_HEADER_SIZE)
                .ok_or_else(|| CrismError::hive_error(&self.label, "new hbin size overflow"))?,
        )?;
        let new_hbin_size_u32 = u32::try_from(new_hbin_size)
            .map_err(|_| CrismError::hive_error(&self.label, "new hbin exceeds u32"))?;
        self.hbins.push(Hbin::new(last_end, new_hbin_size_u32));
        self.header.hive_bins_data_size = last_end
            .checked_add(new_hbin_size_u32)
            .ok_or_else(|| CrismError::hive_error(&self.label, "hive_bins_data_size overflow"))?;
        self.alloc_cell(payload)
    }

    fn free_cell(&mut self, rel_offset: u32) -> Result<()> {
        if rel_offset == INVALID_CELL_OFFSET {
            return Ok(());
        }
        let (idx, inner) = self.locate_hbin(rel_offset)?;
        let hbin = &mut self.hbins[idx];
        let raw_sz = i32::from_le_bytes([
            hbin.data[inner],
            hbin.data[inner + 1],
            hbin.data[inner + 2],
            hbin.data[inner + 3],
        ]);
        if raw_sz >= 0 {
            return Ok(());
        }
        let mut free_sz = raw_sz.unsigned_abs() as usize;
        // Coalesce with immediately following free cell.
        if let Some(next_pos) = inner.checked_add(free_sz) {
            if let Some(next_end_hdr) = next_pos.checked_add(4) {
                if next_end_hdr <= hbin.data.len() {
                    let next_sz = i32::from_le_bytes([
                        hbin.data[next_pos],
                        hbin.data[next_pos + 1],
                        hbin.data[next_pos + 2],
                        hbin.data[next_pos + 3],
                    ]);
                    if next_sz > 0 {
                        let next_sz_u = next_sz as usize;
                        if let Some(next_end) = next_pos.checked_add(next_sz_u) {
                            if next_end <= hbin.data.len() {
                                free_sz = free_sz.checked_add(next_sz_u).ok_or_else(|| {
                                    CrismError::hive_error(&self.label, "coalesce size overflow")
                                })?;
                            }
                        }
                    }
                }
            }
        }
        let free_i32 = i32::try_from(free_sz)
            .map_err(|_| CrismError::hive_error(&self.label, "freed cell size exceeds i32::MAX"))?;
        hbin.data[inner..inner + 4].copy_from_slice(&free_i32.to_le_bytes());
        hbin.dirty = true;
        Ok(())
    }

    fn write_u32_at_cell(&mut self, rel_offset: u32, payload_off: usize, val: u32) -> Result<()> {
        let (idx, inner) = self.locate_hbin(rel_offset)?;
        let hbin = &mut self.hbins[idx];
        let pos = inner
            .checked_add(4)
            .and_then(|n| n.checked_add(payload_off))
            .ok_or_else(|| CrismError::hive_error(&self.label, "cell write offset overflow"))?;
        if pos + 4 > hbin.data.len() {
            return Err(CrismError::hive_error(
                &self.label,
                "cell write out of bounds",
            ));
        }
        hbin.data[pos..pos + 4].copy_from_slice(&val.to_le_bytes());
        hbin.dirty = true;
        Ok(())
    }

    // ---- Record parsers / writers ----

    fn read_nk(&self, rel_offset: u32) -> Result<RegKey> {
        let cell = self.read_cell(rel_offset)?;
        if cell.len() < 0x4C || &cell[0x00..0x02] != b"nk" {
            return Err(CrismError::hive_error(
                &self.label,
                format!("invalid nk cell at 0x{rel_offset:X}"),
            ));
        }
        let flags = u16::from_le_bytes([cell[0x02], cell[0x03]]);
        let lwt = u64::from_le_bytes([
            cell[0x04], cell[0x05], cell[0x06], cell[0x07], cell[0x08], cell[0x09], cell[0x0A],
            cell[0x0B],
        ]);
        let parent_offset = read_u32(cell, 0x10)?;
        let subkey_count = read_u32(cell, 0x14)?;
        let subkey_list_offset = read_u32(cell, 0x1C)?;
        let value_count = read_u32(cell, 0x24)?;
        let value_list_offset = read_u32(cell, 0x28)?;
        let security_offset = read_u32(cell, 0x2C)?;
        let name_len = u16::from_le_bytes([cell[0x48], cell[0x49]]) as usize;
        let name_bytes = cell
            .get(0x4C..0x4C + name_len)
            .ok_or_else(|| CrismError::hive_error(&self.label, "nk name truncated"))?;
        let name = decode_name(name_bytes, (flags & NK_FLAG_COMP_NAME) != 0);
        Ok(RegKey {
            cell_offset: rel_offset,
            flags,
            last_write_time: FileTime(lwt),
            parent_offset,
            subkey_count,
            subkey_list_offset,
            value_count,
            value_list_offset,
            security_offset,
            name,
        })
    }

    fn alloc_nk(
        &mut self,
        name: &str,
        extra_flags: u16,
        parent: u32,
        sk_offset: u32,
        last_write: FileTime,
    ) -> Result<u32> {
        let (flags_comp, name_bytes) = encode_name(name);
        let flags = extra_flags | if flags_comp { NK_FLAG_COMP_NAME } else { 0 };
        let mut buf = vec![0u8; 0x4C + name_bytes.len()];
        buf[0x00..0x02].copy_from_slice(b"nk");
        buf[0x02..0x04].copy_from_slice(&flags.to_le_bytes());
        buf[0x04..0x0C].copy_from_slice(&last_write.0.to_le_bytes());
        buf[0x10..0x14].copy_from_slice(&parent.to_le_bytes());
        buf[0x1C..0x20].copy_from_slice(&INVALID_CELL_OFFSET.to_le_bytes());
        buf[0x20..0x24].copy_from_slice(&INVALID_CELL_OFFSET.to_le_bytes());
        buf[0x28..0x2C].copy_from_slice(&INVALID_CELL_OFFSET.to_le_bytes());
        buf[0x2C..0x30].copy_from_slice(&sk_offset.to_le_bytes());
        buf[0x30..0x34].copy_from_slice(&INVALID_CELL_OFFSET.to_le_bytes());
        buf[0x48..0x4A].copy_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        buf[0x4C..].copy_from_slice(&name_bytes);
        self.alloc_cell(&buf)
    }

    fn read_subkey_offsets(&self, nk: &RegKey) -> Result<Vec<u32>> {
        if nk.subkey_count == 0 || nk.subkey_list_offset == INVALID_CELL_OFFSET {
            return Ok(Vec::new());
        }
        let mut visited = BTreeSet::new();
        let mut out = Vec::new();
        self.collect_subkey_list(nk.subkey_list_offset, &mut visited, &mut out)?;
        Ok(out)
    }

    fn collect_subkey_list(
        &self,
        list_off: u32,
        visited: &mut BTreeSet<u32>,
        out: &mut Vec<u32>,
    ) -> Result<()> {
        if !visited.insert(list_off) {
            return Err(CrismError::hive_error(
                &self.label,
                format!("cyclic subkey list reference at 0x{list_off:X}"),
            ));
        }
        let cell = self.read_cell(list_off)?;
        if cell.len() < 4 {
            return Err(CrismError::hive_error(
                &self.label,
                "subkey list cell truncated",
            ));
        }
        let sig = &cell[0x00..0x02];
        let count = u16::from_le_bytes([cell[0x02], cell[0x03]]) as usize;
        match sig {
            b"lf" | b"lh" => {
                let need = 4usize
                    .checked_add(count.checked_mul(8).ok_or_else(|| {
                        CrismError::hive_error(&self.label, "lf/lh count overflow")
                    })?)
                    .ok_or_else(|| CrismError::hive_error(&self.label, "lf/lh end overflow"))?;
                if cell.len() < need {
                    return Err(CrismError::hive_error(&self.label, "lf/lh list truncated"));
                }
                for i in 0..count {
                    out.push(read_u32(cell, 4 + i * 8)?);
                }
            }
            b"li" => {
                let need =
                    4usize
                        .checked_add(count.checked_mul(4).ok_or_else(|| {
                            CrismError::hive_error(&self.label, "li count overflow")
                        })?)
                        .ok_or_else(|| CrismError::hive_error(&self.label, "li end overflow"))?;
                if cell.len() < need {
                    return Err(CrismError::hive_error(&self.label, "li list truncated"));
                }
                for i in 0..count {
                    out.push(read_u32(cell, 4 + i * 4)?);
                }
            }
            b"ri" => {
                let need =
                    4usize
                        .checked_add(count.checked_mul(4).ok_or_else(|| {
                            CrismError::hive_error(&self.label, "ri count overflow")
                        })?)
                        .ok_or_else(|| CrismError::hive_error(&self.label, "ri end overflow"))?;
                if cell.len() < need {
                    return Err(CrismError::hive_error(&self.label, "ri list truncated"));
                }
                for i in 0..count {
                    let child_list = read_u32(cell, 4 + i * 4)?;
                    self.collect_subkey_list(child_list, visited, out)?;
                }
            }
            _ => {
                return Err(CrismError::hive_error(
                    &self.label,
                    format!("unknown subkey list signature at 0x{list_off:X}"),
                ));
            }
        }
        Ok(())
    }

    fn replace_subkey_list(&mut self, nk_off: u32, offsets: &[u32]) -> Result<()> {
        let old_nk = self.read_nk(nk_off)?;
        if old_nk.subkey_list_offset != INVALID_CELL_OFFSET {
            let mut visited = BTreeSet::new();
            let _ = self.free_subkey_list_cells(old_nk.subkey_list_offset, &mut visited);
        }

        if offsets.is_empty() {
            self.write_u32_at_cell(nk_off, 0x14, 0)?;
            self.write_u32_at_cell(nk_off, 0x1C, INVALID_CELL_OFFSET)?;
            return Ok(());
        }

        // Collect (lowercase name, hash, offset) and sort case-insensitively.
        let mut items: Vec<(String, u32, u32)> = Vec::with_capacity(offsets.len());
        for &off in offsets {
            let name = self.read_nk(off)?.name;
            let hash = lh_hash(&name);
            items.push((name.to_ascii_lowercase(), hash, off));
        }
        items.sort_by(|a, b| a.0.cmp(&b.0));

        let count_u16 = u16::try_from(items.len()).map_err(|_| {
            CrismError::hive_error(&self.label, "subkey list count exceeds u16::MAX")
        })?;
        let mut buf = Vec::with_capacity(4 + items.len() * 8);
        buf.extend_from_slice(b"lh");
        buf.extend_from_slice(&count_u16.to_le_bytes());
        for (_, hash, off) in &items {
            buf.extend_from_slice(&off.to_le_bytes());
            buf.extend_from_slice(&hash.to_le_bytes());
        }
        let list_off = self.alloc_cell(&buf)?;
        self.write_u32_at_cell(nk_off, 0x14, items.len() as u32)?;
        self.write_u32_at_cell(nk_off, 0x1C, list_off)?;
        Ok(())
    }

    fn free_subkey_list_cells(&mut self, list_off: u32, visited: &mut BTreeSet<u32>) -> Result<()> {
        if !visited.insert(list_off) {
            return Ok(());
        }
        let children = {
            let cell = self.read_cell(list_off)?;
            if cell.len() >= 4 && &cell[0..2] == b"ri" {
                let count = u16::from_le_bytes([cell[2], cell[3]]) as usize;
                let mut v = Vec::new();
                for i in 0..count {
                    if let Ok(off) = read_u32(cell, 4 + i * 4) {
                        v.push(off);
                    }
                }
                v
            } else {
                Vec::new()
            }
        };
        for c in children {
            let _ = self.free_subkey_list_cells(c, visited);
        }
        self.free_cell(list_off)
    }

    fn free_key_subtree(&mut self, nk_off: u32, visited: &mut BTreeSet<u32>) -> Result<()> {
        if !visited.insert(nk_off) {
            return Err(CrismError::hive_error(
                &self.label,
                "cyclic key tree detected",
            ));
        }
        let nk = self.read_nk(nk_off)?;
        for sub in self.read_subkey_offsets(&nk)? {
            self.free_key_subtree(sub, visited)?;
        }
        if nk.subkey_list_offset != INVALID_CELL_OFFSET {
            let mut lvis = BTreeSet::new();
            let _ = self.free_subkey_list_cells(nk.subkey_list_offset, &mut lvis);
        }
        for val in self.read_value_offsets(&nk)? {
            self.free_vk(val)?;
        }
        if nk.value_list_offset != INVALID_CELL_OFFSET {
            let _ = self.free_cell(nk.value_list_offset);
        }
        if nk.security_offset != INVALID_CELL_OFFSET {
            let _ = self.dec_sk_refcount(nk.security_offset);
        }
        self.free_cell(nk_off)
    }

    fn read_value_offsets(&self, nk: &RegKey) -> Result<Vec<u32>> {
        if nk.value_count == 0 || nk.value_list_offset == INVALID_CELL_OFFSET {
            return Ok(Vec::new());
        }
        let cell = self.read_cell(nk.value_list_offset)?;
        let need = (nk.value_count as usize)
            .checked_mul(4)
            .ok_or_else(|| CrismError::hive_error(&self.label, "value list overflow"))?;
        if cell.len() < need {
            return Err(CrismError::hive_error(&self.label, "value list truncated"));
        }
        let mut out = Vec::with_capacity(nk.value_count as usize);
        for i in 0..nk.value_count as usize {
            out.push(read_u32(cell, i * 4)?);
        }
        Ok(out)
    }

    fn replace_value_list(&mut self, nk_off: u32, offsets: &[u32]) -> Result<()> {
        let old_nk = self.read_nk(nk_off)?;
        if old_nk.value_list_offset != INVALID_CELL_OFFSET {
            self.free_cell(old_nk.value_list_offset)?;
        }
        if offsets.is_empty() {
            self.write_u32_at_cell(nk_off, 0x24, 0)?;
            self.write_u32_at_cell(nk_off, 0x28, INVALID_CELL_OFFSET)?;
            return Ok(());
        }
        let mut buf = Vec::with_capacity(offsets.len() * 4);
        for &off in offsets {
            buf.extend_from_slice(&off.to_le_bytes());
        }
        let list_off = self.alloc_cell(&buf)?;
        self.write_u32_at_cell(nk_off, 0x24, offsets.len() as u32)?;
        self.write_u32_at_cell(nk_off, 0x28, list_off)?;
        Ok(())
    }

    fn read_vk_name(&self, vk_off: u32) -> Result<String> {
        let cell = self.read_cell(vk_off)?;
        if cell.len() < 0x14 || &cell[0x00..0x02] != b"vk" {
            return Err(CrismError::hive_error(
                &self.label,
                format!("invalid vk cell at 0x{vk_off:X}"),
            ));
        }
        let name_len = u16::from_le_bytes([cell[0x02], cell[0x03]]) as usize;
        if name_len == 0 {
            return Ok(String::new());
        }
        let flags = u16::from_le_bytes([cell[0x10], cell[0x11]]);
        let name_bytes = cell
            .get(0x14..0x14 + name_len)
            .ok_or_else(|| CrismError::hive_error(&self.label, "vk name truncated"))?;
        Ok(decode_name(name_bytes, (flags & VK_FLAG_COMP_NAME) != 0))
    }

    fn read_vk_value(&self, vk_off: u32) -> Result<RegValue> {
        let cell = self.read_cell(vk_off)?;
        if cell.len() < 0x14 || &cell[0x00..0x02] != b"vk" {
            return Err(CrismError::hive_error(
                &self.label,
                format!("invalid vk cell at 0x{vk_off:X}"),
            ));
        }
        let raw_len = read_u32(cell, 0x04)?;
        let reg_type = read_u32(cell, 0x0C)?;
        let is_inline = (raw_len & VK_DATA_INLINE_FLAG) != 0;
        let data_len = (raw_len & !VK_DATA_INLINE_FLAG) as usize;

        let raw_data = if is_inline {
            let take = data_len.min(4);
            cell[0x08..0x08 + take].to_vec()
        } else if data_len == 0 {
            Vec::new()
        } else {
            let data_off = read_u32(cell, 0x08)?;
            self.read_value_data(data_off, data_len)?
        };
        Ok(RegType::decode_value(reg_type, raw_data))
    }

    fn read_value_data(&self, data_off: u32, data_len: usize) -> Result<Vec<u8>> {
        let cell = self.read_cell(data_off)?;
        if cell.len() >= 8 && &cell[0x00..0x02] == b"db" && data_len > BIG_DATA_SEGMENT_MAX {
            let seg_count = u16::from_le_bytes([cell[0x02], cell[0x03]]) as usize;
            let list_off = read_u32(cell, 0x04)?;
            let list_cell = self.read_cell(list_off)?;
            if list_cell.len() < seg_count * 4 {
                return Err(CrismError::hive_error(
                    &self.label,
                    "db segment list truncated",
                ));
            }
            let mut out = Vec::with_capacity(data_len);
            for i in 0..seg_count {
                let seg_off = read_u32(list_cell, i * 4)?;
                let seg = self.read_cell(seg_off)?;
                let remaining = data_len.saturating_sub(out.len());
                let take = remaining.min(BIG_DATA_SEGMENT_MAX).min(seg.len());
                out.extend_from_slice(&seg[..take]);
            }
            if out.len() != data_len {
                return Err(CrismError::hive_error(
                    &self.label,
                    format!(
                        "db payload length mismatch: got {}, expected {data_len}",
                        out.len()
                    ),
                ));
            }
            Ok(out)
        } else {
            let slice = cell
                .get(..data_len)
                .ok_or_else(|| CrismError::hive_error(&self.label, "value data truncated"))?;
            Ok(slice.to_vec())
        }
    }

    fn alloc_vk(&mut self, name: &str, reg_type: u32, data: &[u8]) -> Result<u32> {
        let (comp_name, name_bytes) = encode_name(name);
        let flags = if comp_name { VK_FLAG_COMP_NAME } else { 0 };
        let (len_field, data_field) = if data.len() <= 4 {
            let mut inline = [0u8; 4];
            inline[..data.len()].copy_from_slice(data);
            (VK_DATA_INLINE_FLAG | (data.len() as u32), inline)
        } else if data.len() > BIG_DATA_SEGMENT_MAX {
            let db_off = self.alloc_big_data(data)?;
            (data.len() as u32, db_off.to_le_bytes())
        } else {
            let cell_off = self.alloc_cell(data)?;
            (data.len() as u32, cell_off.to_le_bytes())
        };

        let mut buf = vec![0u8; 0x14 + name_bytes.len()];
        buf[0x00..0x02].copy_from_slice(b"vk");
        buf[0x02..0x04].copy_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        buf[0x04..0x08].copy_from_slice(&len_field.to_le_bytes());
        buf[0x08..0x0C].copy_from_slice(&data_field);
        buf[0x0C..0x10].copy_from_slice(&reg_type.to_le_bytes());
        buf[0x10..0x12].copy_from_slice(&flags.to_le_bytes());
        buf[0x14..].copy_from_slice(&name_bytes);
        self.alloc_cell(&buf)
    }

    fn alloc_big_data(&mut self, data: &[u8]) -> Result<u32> {
        let mut seg_offsets = Vec::new();
        for chunk in data.chunks(BIG_DATA_SEGMENT_MAX) {
            seg_offsets.push(self.alloc_cell(chunk)?);
        }
        let mut list_buf = Vec::with_capacity(seg_offsets.len() * 4);
        for &off in &seg_offsets {
            list_buf.extend_from_slice(&off.to_le_bytes());
        }
        let list_off = self.alloc_cell(&list_buf)?;
        let mut db_buf = [0u8; 8];
        db_buf[0x00..0x02].copy_from_slice(b"db");
        db_buf[0x02..0x04].copy_from_slice(&(seg_offsets.len() as u16).to_le_bytes());
        db_buf[0x04..0x08].copy_from_slice(&list_off.to_le_bytes());
        self.alloc_cell(&db_buf)
    }

    fn free_vk(&mut self, vk_off: u32) -> Result<()> {
        let (raw_len, data_off) = {
            let cell = self.read_cell(vk_off)?;
            if cell.len() < 0x14 || &cell[0x00..0x02] != b"vk" {
                return self.free_cell(vk_off);
            }
            (read_u32(cell, 0x04)?, read_u32(cell, 0x08)?)
        };
        if (raw_len & VK_DATA_INLINE_FLAG) == 0 && raw_len > 0 {
            let data_len = (raw_len & !VK_DATA_INLINE_FLAG) as usize;
            let db_info = {
                let dcell = self.read_cell(data_off)?;
                if dcell.len() >= 8
                    && &dcell[0x00..0x02] == b"db"
                    && data_len > BIG_DATA_SEGMENT_MAX
                {
                    let cnt = u16::from_le_bytes([dcell[0x02], dcell[0x03]]) as usize;
                    let loff = read_u32(dcell, 0x04)?;
                    Some((cnt, loff))
                } else {
                    None
                }
            };
            if let Some((cnt, loff)) = db_info {
                let segs: Vec<u32> = {
                    let lcell = self.read_cell(loff)?;
                    (0..cnt)
                        .filter_map(|i| read_u32(lcell, i * 4).ok())
                        .collect()
                };
                for s in segs {
                    let _ = self.free_cell(s);
                }
                let _ = self.free_cell(loff);
            }
            let _ = self.free_cell(data_off);
        }
        self.free_cell(vk_off)
    }

    // ---- Security descriptor (`sk`) helpers ----

    fn read_sk_sd(&self, sk_off: u32) -> Result<Vec<u8>> {
        let cell = self.read_cell(sk_off)?;
        if cell.len() < 0x14 || &cell[0x00..0x02] != b"sk" {
            return Err(CrismError::hive_error(
                &self.label,
                format!("invalid sk cell at 0x{sk_off:X}"),
            ));
        }
        let sd_len = read_u32(cell, 0x10)? as usize;
        let sd_end = 0x14usize
            .checked_add(sd_len)
            .ok_or_else(|| CrismError::hive_error(&self.label, "sk SD length overflow"))?;
        let sd = cell
            .get(0x14..sd_end)
            .ok_or_else(|| CrismError::hive_error(&self.label, "sk SD truncated"))?;
        Ok(sd.to_vec())
    }

    fn alloc_sk(&mut self, sd: &[u8], flink: u32, blink: u32) -> Result<u32> {
        let mut buf = vec![0u8; 0x14 + sd.len()];
        buf[0x00..0x02].copy_from_slice(b"sk");
        buf[0x04..0x08].copy_from_slice(&flink.to_le_bytes());
        buf[0x08..0x0C].copy_from_slice(&blink.to_le_bytes());
        buf[0x0C..0x10].copy_from_slice(&1u32.to_le_bytes());
        buf[0x10..0x14].copy_from_slice(&(sd.len() as u32).to_le_bytes());
        buf[0x14..].copy_from_slice(sd);
        self.alloc_cell(&buf)
    }

    fn find_or_alloc_sk(&mut self, sd: &[u8], start_sk: u32) -> Result<u32> {
        if start_sk != INVALID_CELL_OFFSET {
            let mut cur = start_sk;
            let mut visited = BTreeSet::new();
            while visited.insert(cur) {
                if self.read_sk_sd(cur)? == sd {
                    self.inc_sk_refcount(cur)?;
                    return Ok(cur);
                }
                let cell = self.read_cell(cur)?;
                let next = read_u32(cell, 0x04)?;
                if next == INVALID_CELL_OFFSET {
                    break;
                }
                cur = next;
            }
            let flink = {
                let cell = self.read_cell(start_sk)?;
                read_u32(cell, 0x04)?
            };
            let new_sk = self.alloc_sk(sd, flink, start_sk)?;
            self.write_u32_at_cell(start_sk, 0x04, new_sk)?;
            if flink != INVALID_CELL_OFFSET {
                self.write_u32_at_cell(flink, 0x08, new_sk)?;
            }
            return Ok(new_sk);
        }
        let new_sk = self.alloc_sk(sd, INVALID_CELL_OFFSET, INVALID_CELL_OFFSET)?;
        self.write_u32_at_cell(new_sk, 0x04, new_sk)?;
        self.write_u32_at_cell(new_sk, 0x08, new_sk)?;
        Ok(new_sk)
    }

    fn inc_sk_refcount(&mut self, sk_off: u32) -> Result<()> {
        if sk_off == INVALID_CELL_OFFSET {
            return Ok(());
        }
        let rc = {
            let cell = self.read_cell(sk_off)?;
            read_u32(cell, 0x0C)?
        };
        self.write_u32_at_cell(sk_off, 0x0C, rc.saturating_add(1))
    }

    fn dec_sk_refcount(&mut self, sk_off: u32) -> Result<()> {
        if sk_off == INVALID_CELL_OFFSET {
            return Ok(());
        }
        let (rc, flink, blink) = {
            let cell = self.read_cell(sk_off)?;
            (
                read_u32(cell, 0x0C)?,
                read_u32(cell, 0x04)?,
                read_u32(cell, 0x08)?,
            )
        };
        if rc <= 1 {
            if flink != sk_off && flink != INVALID_CELL_OFFSET && blink != INVALID_CELL_OFFSET {
                let _ = self.write_u32_at_cell(blink, 0x04, flink);
                let _ = self.write_u32_at_cell(flink, 0x08, blink);
                let _ = self.free_cell(sk_off);
            }
            Ok(())
        } else {
            self.write_u32_at_cell(sk_off, 0x0C, rc - 1)
        }
    }

    /// Helper for integration tests to build a raw `lf` or `li` or `ri` cell inside this hive.
    pub fn alloc_raw_cell_for_test(&mut self, payload: &[u8]) -> Result<u32> {
        self.alloc_cell(payload)
    }

    /// Helper for integration tests to override a key's subkey list offset/count.
    pub fn set_key_subkey_list_for_test(
        &mut self,
        nk_off: u32,
        count: u32,
        list_off: u32,
    ) -> Result<()> {
        self.write_u32_at_cell(nk_off, 0x14, count)?;
        self.write_u32_at_cell(nk_off, 0x1C, list_off)
    }
}

fn split_key_path(path: &str) -> Vec<&str> {
    path.split(['\\', '/'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect()
}

/// Computes the Windows REGF `lh` subkey hash using UTF-16LE code units and
/// invariant `$UpCase` (`ERRATA_26H2.md #9`).
///
/// NOTE: Turkish dotless `'ı'` (`U+0131`) is preserved verbatim as `0x0131`
/// (unlike locale-sensitive or standard Unicode `.to_uppercase()`).
#[must_use]
pub fn lh_hash(name: &str) -> u32 {
    let mut hash = 0u32;
    for cu in name.encode_utf16() {
        hash = hash
            .wrapping_mul(37)
            .wrapping_add(u32::from(invariant_upcase_u16(cu)));
    }
    hash
}

fn invariant_upcase_u16(cu: u16) -> u16 {
    if cu == 0x0131 {
        return 0x0131;
    }
    if let Some(c) = char::from_u32(u32::from(cu)) {
        let mut up = c.to_uppercase();
        if let (Some(first), None) = (up.next(), up.next()) {
            if let Ok(val) = u16::try_from(first as u32) {
                return val;
            }
        }
    }
    cu
}

fn encode_name(name: &str) -> (bool, Vec<u8>) {
    if name.is_ascii() {
        (true, name.as_bytes().to_vec())
    } else {
        let mut out = Vec::with_capacity(name.len() * 2);
        for u in name.encode_utf16() {
            out.extend_from_slice(&u.to_le_bytes());
        }
        (false, out)
    }
}

fn decode_name(bytes: &[u8], compressed_ascii: bool) -> String {
    if compressed_ascii {
        String::from_utf8_lossy(bytes).into_owned()
    } else {
        let mut u16s = Vec::with_capacity(bytes.len() / 2);
        for c in bytes.chunks_exact(2) {
            u16s.push(u16::from_le_bytes([c[0], c[1]]));
        }
        String::from_utf16_lossy(&u16s)
    }
}

fn encode_utf16_nul(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity((s.len() + 1) * 2);
    for u in s.encode_utf16() {
        out.extend_from_slice(&u.to_le_bytes());
    }
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn decode_utf16_nul(bytes: &[u8]) -> String {
    let mut u16s = Vec::with_capacity(bytes.len() / 2);
    for c in bytes.chunks_exact(2) {
        let u = u16::from_le_bytes([c[0], c[1]]);
        if u == 0 {
            break;
        }
        u16s.push(u);
    }
    String::from_utf16_lossy(&u16s)
}

fn decode_multi_utf16(bytes: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = Vec::new();
    for c in bytes.chunks_exact(2) {
        let u = u16::from_le_bytes([c[0], c[1]]);
        if u == 0 {
            if cur.is_empty() {
                break;
            }
            out.push(String::from_utf16_lossy(&cur));
            cur.clear();
        } else {
            cur.push(u);
        }
    }
    if !cur.is_empty() {
        out.push(String::from_utf16_lossy(&cur));
    }
    out
}

fn align_up_8(n: usize) -> Result<usize> {
    let rem = n % 8;
    if rem == 0 {
        Ok(n)
    } else {
        n.checked_add(8 - rem)
            .ok_or_else(|| CrismError::hive_error("REGF", "8-byte alignment overflow"))
    }
}

fn align_up_4k(n: usize) -> Result<usize> {
    let rem = n % BASE_BLOCK_SIZE;
    if rem == 0 {
        Ok(n)
    } else {
        n.checked_add(BASE_BLOCK_SIZE - rem)
            .ok_or_else(|| CrismError::hive_error("REGF", "4 KiB alignment overflow"))
    }
}

fn read_u32(data: &[u8], off: usize) -> Result<u32> {
    let end = off
        .checked_add(4)
        .ok_or_else(|| CrismError::hive_error("REGF", "u32 offset overflow"))?;
    let s = data
        .get(off..end)
        .ok_or_else(|| CrismError::hive_error("REGF", "unexpected EOF reading u32"))?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

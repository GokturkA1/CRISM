//! Classic VHD (v1) reader, writer, and differencing merger.
//!
//! Reference: `specs_26H2/04_ffu_vhd.md` §2.1.
//! All multi-byte header/footer/BAT fields are **Big-Endian (BE)**.

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use crism_types::{BlockDevice, CrismError, Guid, Result};

/// VHD footer cookie (`"conectix"`).
pub const VHD_COOKIE: &[u8; 8] = b"conectix";
/// VHD dynamic disk header cookie (`"cxsparse"`).
pub const VHD_DYNAMIC_COOKIE: &[u8; 8] = b"cxsparse";
/// Required VHD Features bit (`0x0000_0002`).
pub const VHD_FEATURES_RESERVED: u32 = 0x0000_0002;
/// VHD format version 1.0 (`0x0001_0000`).
pub const VHD_VERSION_1: u32 = 0x0001_0000;
/// `DataOffset` sentinel for Fixed disks.
pub const VHD_FIXED_DATA_OFFSET: u64 = u64::MAX;
/// Unallocated BAT entry sentinel.
pub const VHD_BAT_UNALLOCATED: u32 = 0xFFFF_FFFF;
/// Standard VHD sector size (`512` bytes).
pub const VHD_SECTOR_SIZE: u32 = 512;
/// Footer size (`512` bytes).
pub const VHD_FOOTER_SIZE: usize = 512;
/// Dynamic header size (`1024` bytes).
pub const VHD_DYNAMIC_HEADER_SIZE: usize = 1024;
/// Default dynamic/differencing block size (`2 MiB`).
pub const VHD_DEFAULT_BLOCK_SIZE: u32 = 2 * 1024 * 1024;

/// VHD v1 disk types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VhdDiskType {
    /// Pre-allocated fixed disk (`2`).
    Fixed = 2,
    /// Dynamically expanding disk (`3`).
    Dynamic = 3,
    /// Differencing disk referencing a parent VHD (`4`).
    Differencing = 4,
}

impl VhdDiskType {
    fn from_u32(val: u32) -> Result<Self> {
        match val {
            2 => Ok(Self::Fixed),
            3 => Ok(Self::Dynamic),
            4 => Ok(Self::Differencing),
            other => Err(CrismError::bad_format(
                "VHD",
                format!("unsupported VHD disk type {other}"),
            )),
        }
    }
}

/// Parsed 512-byte Big-Endian VHD v1 footer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VhdFooter {
    /// Features bitfield (`0x0000_0002`).
    pub features: u32,
    /// Format version (`0x0001_0000`).
    pub version: u32,
    /// Offset to dynamic header (`u64::MAX` for Fixed).
    pub data_offset: u64,
    /// Seconds since 2000-01-01 00:00:00 UTC.
    pub timestamp: u32,
    /// Original virtual disk size in bytes.
    pub original_size: u64,
    /// Current virtual disk size in bytes.
    pub current_size: u64,
    /// CHS geometry (`C: u16, H: u8, S: u8`).
    pub geometry: (u16, u8, u8),
    /// Disk type (`Fixed`, `Dynamic`, `Differencing`).
    pub disk_type: VhdDiskType,
    /// One's-complement checksum (`+0x40..+0x43`).
    pub checksum: u32,
    /// Unique disk identifier GUID.
    pub unique_id: Guid,
}

impl VhdFooter {
    /// Parses and validates a 512-byte VHD footer.
    pub fn parse(buf: &[u8]) -> Result<Self> {
        if buf.len() < VHD_FOOTER_SIZE {
            return Err(CrismError::bad_format(
                "VHD",
                format!("footer truncated: {} < {VHD_FOOTER_SIZE}", buf.len()),
            ));
        }
        let s = &buf[..VHD_FOOTER_SIZE];
        if &s[0x00..0x08] != VHD_COOKIE {
            return Err(CrismError::bad_format("VHD", "invalid footer cookie"));
        }
        let features = read_u32_be(s, 0x08)?;
        if (features & VHD_FEATURES_RESERVED) == 0 {
            return Err(CrismError::bad_format(
                "VHD",
                format!("missing required VHD reserved feature bit: 0x{features:08X}"),
            ));
        }
        let version = read_u32_be(s, 0x0C)?;
        if version != VHD_VERSION_1 {
            return Err(CrismError::bad_format(
                "VHD",
                format!("unsupported VHD version 0x{version:08X}"),
            ));
        }
        let data_offset = read_u64_be(s, 0x10)?;
        let timestamp = read_u32_be(s, 0x18)?;
        let original_size = read_u64_be(s, 0x28)?;
        let current_size = read_u64_be(s, 0x30)?;
        let cylinders = read_u16_be(s, 0x38)?;
        let heads = s[0x3A];
        let sectors = s[0x3B];
        let disk_type = VhdDiskType::from_u32(read_u32_be(s, 0x3C)?)?;
        let checksum = read_u32_be(s, 0x40)?;
        let computed = ones_complement_checksum(s, 0x40, 4);
        if checksum != computed {
            return Err(CrismError::invalid_data(
                "VHD",
                format!(
                    "CorruptVirtualDisk: footer checksum mismatch (stored 0x{checksum:08X}, computed 0x{computed:08X})"
                ),
            ));
        }
        let mut guid_bytes = [0u8; 16];
        guid_bytes.copy_from_slice(&s[0x44..0x54]);

        Ok(Self {
            features,
            version,
            data_offset,
            timestamp,
            original_size,
            current_size,
            geometry: (cylinders, heads, sectors),
            disk_type,
            checksum,
            unique_id: Guid::from_bytes_le(guid_bytes),
        })
    }

    /// Serializes this footer with a freshly computed one's-complement checksum.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; VHD_FOOTER_SIZE] {
        let mut out = [0u8; VHD_FOOTER_SIZE];
        out[0x00..0x08].copy_from_slice(VHD_COOKIE);
        out[0x08..0x0C].copy_from_slice(&self.features.to_be_bytes());
        out[0x0C..0x10].copy_from_slice(&self.version.to_be_bytes());
        out[0x10..0x18].copy_from_slice(&self.data_offset.to_be_bytes());
        out[0x18..0x1C].copy_from_slice(&self.timestamp.to_be_bytes());
        out[0x1C..0x20].copy_from_slice(b"crsm");
        out[0x20..0x24].copy_from_slice(&0x0001_0000u32.to_be_bytes());
        out[0x24..0x28].copy_from_slice(b"Wi2k");
        out[0x28..0x30].copy_from_slice(&self.original_size.to_be_bytes());
        out[0x30..0x38].copy_from_slice(&self.current_size.to_be_bytes());
        out[0x38..0x3A].copy_from_slice(&self.geometry.0.to_be_bytes());
        out[0x3A] = self.geometry.1;
        out[0x3B] = self.geometry.2;
        out[0x3C..0x40].copy_from_slice(&(self.disk_type as u32).to_be_bytes());
        out[0x44..0x54].copy_from_slice(self.unique_id.as_bytes());
        let csum = ones_complement_checksum(&out, 0x40, 4);
        out[0x40..0x44].copy_from_slice(&csum.to_be_bytes());
        out
    }
}

/// Parsed 1024-byte Big-Endian VHD Dynamic / Differencing header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VhdDynamicHeader {
    /// Absolute offset to the Block Allocation Table (`BAT`).
    pub table_offset: u64,
    /// Number of entries in the BAT.
    pub max_table_entries: u32,
    /// Size of each payload block in bytes (default `2 MiB`).
    pub block_size: u32,
    /// Stored checksum (`+0x24..+0x27`).
    pub checksum: u32,
    /// Parent unique ID (Differencing disks).
    pub parent_unique_id: Guid,
    /// Parent timestamp (Differencing disks).
    pub parent_timestamp: u32,
    /// Parent UTF-16BE file name (Differencing disks).
    pub parent_name: String,
    /// Optional relative/absolute UTF-8 parent locator path written by `crism`.
    pub parent_path: Option<PathBuf>,
}

impl VhdDynamicHeader {
    /// Parses and validates a 1024-byte dynamic header.
    pub fn parse(buf: &[u8]) -> Result<Self> {
        if buf.len() < VHD_DYNAMIC_HEADER_SIZE {
            return Err(CrismError::bad_format(
                "VHD",
                "dynamic header truncated before 1024 bytes",
            ));
        }
        let s = &buf[..VHD_DYNAMIC_HEADER_SIZE];
        if &s[0x00..0x08] != VHD_DYNAMIC_COOKIE {
            return Err(CrismError::bad_format(
                "VHD",
                "invalid dynamic header cookie (expected \"cxsparse\")",
            ));
        }
        let table_offset = read_u64_be(s, 0x10)?;
        let header_ver = read_u32_be(s, 0x18)?;
        if header_ver != VHD_VERSION_1 {
            return Err(CrismError::bad_format(
                "VHD",
                format!("unsupported dynamic header version 0x{header_ver:08X}"),
            ));
        }
        let max_table_entries = read_u32_be(s, 0x1C)?;
        let block_size = read_u32_be(s, 0x20)?;
        if block_size == 0 || !block_size.is_power_of_two() || block_size < VHD_SECTOR_SIZE {
            return Err(CrismError::invalid_data(
                "VHD",
                format!("invalid dynamic block_size {block_size}"),
            ));
        }
        let checksum = read_u32_be(s, 0x24)?;
        let computed = ones_complement_checksum(s, 0x24, 4);
        if checksum != computed {
            return Err(CrismError::invalid_data(
                "VHD",
                format!(
                    "CorruptVirtualDisk: dynamic header checksum mismatch (stored 0x{checksum:08X}, computed 0x{computed:08X})"
                ),
            ));
        }
        let mut pguid = [0u8; 16];
        pguid.copy_from_slice(&s[0x28..0x38]);
        let parent_timestamp = read_u32_be(s, 0x38)?;
        let mut name_units = Vec::new();
        for chunk in s[0x40..0x240].chunks_exact(2) {
            let u = u16::from_be_bytes([chunk[0], chunk[1]]);
            if u == 0 {
                break;
            }
            name_units.push(u);
        }
        let parent_name = String::from_utf16_lossy(&name_units);
        let parent_path = if parent_name.is_empty() {
            None
        } else {
            Some(PathBuf::from(&parent_name))
        };

        Ok(Self {
            table_offset,
            max_table_entries,
            block_size,
            checksum,
            parent_unique_id: Guid::from_bytes_le(pguid),
            parent_timestamp,
            parent_name,
            parent_path,
        })
    }

    /// Serializes this dynamic header into 1024 BE bytes.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; VHD_DYNAMIC_HEADER_SIZE] {
        let mut out = [0u8; VHD_DYNAMIC_HEADER_SIZE];
        out[0x00..0x08].copy_from_slice(VHD_DYNAMIC_COOKIE);
        out[0x08..0x10].copy_from_slice(&u64::MAX.to_be_bytes());
        out[0x10..0x18].copy_from_slice(&self.table_offset.to_be_bytes());
        out[0x18..0x1C].copy_from_slice(&VHD_VERSION_1.to_be_bytes());
        out[0x1C..0x20].copy_from_slice(&self.max_table_entries.to_be_bytes());
        out[0x20..0x24].copy_from_slice(&self.block_size.to_be_bytes());
        out[0x28..0x38].copy_from_slice(self.parent_unique_id.as_bytes());
        out[0x38..0x3C].copy_from_slice(&self.parent_timestamp.to_be_bytes());
        let units: Vec<u16> = self.parent_name.encode_utf16().collect();
        for (i, &u) in units.iter().take(255).enumerate() {
            let off = 0x40 + i * 2;
            out[off..off + 2].copy_from_slice(&u.to_be_bytes());
        }
        let csum = ones_complement_checksum(&out, 0x24, 4);
        out[0x24..0x28].copy_from_slice(&csum.to_be_bytes());
        out
    }
}

/// Classic VHD v1 image supporting Fixed, Dynamic, and Differencing modes.
#[derive(Debug, Clone)]
pub struct VhdImage {
    /// Backing file path (if opened/created from a file).
    pub path: Option<PathBuf>,
    /// Raw file bytes.
    data: Vec<u8>,
    /// Validated footer.
    pub footer: VhdFooter,
    /// Dynamic/differencing header (absent for Fixed).
    pub dynamic_header: Option<VhdDynamicHeader>,
    /// Decoded BAT sector offsets (absent for Fixed).
    pub bat: Vec<u32>,
    /// Optional opened parent VHD (Differencing disks).
    pub parent: Option<Box<VhdImage>>,
}

impl VhdImage {
    /// Creates a pre-allocated Fixed VHD v1 image.
    pub fn create_fixed(virtual_size: u64, unique_id: Guid) -> Result<Self> {
        validate_virtual_size(virtual_size)?;
        let size_usize = usize::try_from(virtual_size)
            .map_err(|_| CrismError::invalid_data("VHD", "virtual size exceeds memory"))?;
        let footer = VhdFooter {
            features: VHD_FEATURES_RESERVED,
            version: VHD_VERSION_1,
            data_offset: VHD_FIXED_DATA_OFFSET,
            timestamp: 0,
            original_size: virtual_size,
            current_size: virtual_size,
            geometry: compute_chs(virtual_size),
            disk_type: VhdDiskType::Fixed,
            checksum: 0,
            unique_id,
        };
        let mut data = vec![0u8; size_usize];
        data.extend_from_slice(&footer.to_bytes());
        Ok(Self {
            path: None,
            data,
            footer,
            dynamic_header: None,
            bat: Vec::new(),
            parent: None,
        })
    }

    /// Creates a dynamically expanding VHD v1 image.
    pub fn create_dynamic(virtual_size: u64, block_size: u32, unique_id: Guid) -> Result<Self> {
        Self::create_sparse(
            virtual_size,
            block_size,
            unique_id,
            VhdDiskType::Dynamic,
            None,
        )
    }

    /// Creates a differencing VHD v1 image referencing `parent`.
    pub fn create_differencing(
        parent: VhdImage,
        parent_path: impl AsRef<Path>,
        block_size: u32,
        unique_id: Guid,
    ) -> Result<Self> {
        let vsize = parent.footer.current_size;
        let pinfo = (
            parent.footer.unique_id,
            parent_path.as_ref().to_path_buf(),
            Box::new(parent),
        );
        Self::create_sparse(
            vsize,
            block_size,
            unique_id,
            VhdDiskType::Differencing,
            Some(pinfo),
        )
    }

    fn create_sparse(
        virtual_size: u64,
        block_size: u32,
        unique_id: Guid,
        disk_type: VhdDiskType,
        parent_info: Option<(Guid, PathBuf, Box<VhdImage>)>,
    ) -> Result<Self> {
        validate_virtual_size(virtual_size)?;
        if block_size == 0 || !block_size.is_power_of_two() || block_size < VHD_SECTOR_SIZE {
            return Err(CrismError::invalid_argument(
                "VHD block_size must be a power of two >= 512",
            ));
        }
        let max_entries = virtual_size.div_ceil(u64::from(block_size));
        let max_entries_u32 = u32::try_from(max_entries)
            .map_err(|_| CrismError::invalid_data("VHD", "MaxTableEntries exceeds u32"))?;

        let footer = VhdFooter {
            features: VHD_FEATURES_RESERVED,
            version: VHD_VERSION_1,
            data_offset: VHD_FOOTER_SIZE as u64,
            timestamp: 0,
            original_size: virtual_size,
            current_size: virtual_size,
            geometry: compute_chs(virtual_size),
            disk_type,
            checksum: 0,
            unique_id,
        };

        let table_offset = (VHD_FOOTER_SIZE + VHD_DYNAMIC_HEADER_SIZE) as u64;
        let (parent_uid, parent_name, parent_box) = match parent_info {
            Some((uid, ppath, pimg)) => (uid, ppath.to_string_lossy().into_owned(), Some(pimg)),
            None => (Guid::NIL, String::new(), None),
        };
        let dyn_hdr = VhdDynamicHeader {
            table_offset,
            max_table_entries: max_entries_u32,
            block_size,
            checksum: 0,
            parent_unique_id: parent_uid,
            parent_timestamp: 0,
            parent_name,
            parent_path: None,
        };

        let bat_bytes_len = align_up_512((max_entries_u32 as usize) * 4)?;
        let mut data = Vec::with_capacity(
            VHD_FOOTER_SIZE + VHD_DYNAMIC_HEADER_SIZE + bat_bytes_len + VHD_FOOTER_SIZE,
        );
        let footer_bytes = footer.to_bytes();
        data.extend_from_slice(&footer_bytes);
        data.extend_from_slice(&dyn_hdr.to_bytes());
        data.resize(data.len() + bat_bytes_len, 0xFF);
        data.extend_from_slice(&footer_bytes);

        let bat = vec![VHD_BAT_UNALLOCATED; max_entries_u32 as usize];
        Ok(Self {
            path: None,
            data,
            footer,
            dynamic_header: Some(dyn_hdr),
            bat,
            parent: parent_box,
        })
    }

    /// Opens a VHD v1 file from disk, automatically resolving any differencing parent chain.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let p = path.as_ref();
        let data = fs::read(p)?;
        let mut img = Self::from_bytes(data, None)?;
        img.path = Some(p.to_path_buf());

        if img.footer.disk_type == VhdDiskType::Differencing {
            let parent_name = img
                .dynamic_header
                .as_ref()
                .map(|h| h.parent_name.clone())
                .unwrap_or_default();
            if parent_name.is_empty() {
                return Err(CrismError::file_not_found(
                    "MissingParentDisk: differencing VHD has empty parent locator",
                ));
            }
            let cand = PathBuf::from(&parent_name);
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

    /// Parses a VHD v1 image from raw bytes (with optional pre-loaded parent).
    pub fn from_bytes(data: Vec<u8>, parent: Option<Box<VhdImage>>) -> Result<Self> {
        if data.len() < VHD_FOOTER_SIZE {
            return Err(CrismError::bad_format("VHD", "file shorter than 512 bytes"));
        }
        let footer = VhdFooter::parse(&data[data.len() - VHD_FOOTER_SIZE..])?;

        match footer.disk_type {
            VhdDiskType::Fixed => {
                let expected = footer
                    .current_size
                    .checked_add(VHD_FOOTER_SIZE as u64)
                    .ok_or_else(|| CrismError::invalid_data("VHD", "fixed size overflow"))?;
                if (data.len() as u64) < expected {
                    return Err(CrismError::invalid_data(
                        "VHD",
                        format!("fixed VHD truncated: {} < {expected}", data.len()),
                    ));
                }
                Ok(Self {
                    path: None,
                    data,
                    footer,
                    dynamic_header: None,
                    bat: Vec::new(),
                    parent: None,
                })
            }
            VhdDiskType::Dynamic | VhdDiskType::Differencing => {
                // Verify primary header copy at 0x000.
                let _head_copy = VhdFooter::parse(&data[..VHD_FOOTER_SIZE])?;
                let dyn_off = usize::try_from(footer.data_offset)
                    .map_err(|_| CrismError::invalid_data("VHD", "data_offset overflow"))?;
                let dyn_end = dyn_off
                    .checked_add(VHD_DYNAMIC_HEADER_SIZE)
                    .ok_or_else(|| CrismError::invalid_data("VHD", "dyn header end overflow"))?;
                let dyn_slice = data
                    .get(dyn_off..dyn_end)
                    .ok_or_else(|| CrismError::bad_format("VHD", "dynamic header out of bounds"))?;
                let dyn_hdr = VhdDynamicHeader::parse(dyn_slice)?;

                let bat_off = usize::try_from(dyn_hdr.table_offset)
                    .map_err(|_| CrismError::invalid_data("VHD", "table_offset overflow"))?;
                let bat_bytes = (dyn_hdr.max_table_entries as usize)
                    .checked_mul(4)
                    .ok_or_else(|| CrismError::invalid_data("VHD", "BAT size overflow"))?;
                let bat_end = bat_off
                    .checked_add(bat_bytes)
                    .ok_or_else(|| CrismError::invalid_data("VHD", "BAT end overflow"))?;
                let bat_slice = data
                    .get(bat_off..bat_end)
                    .ok_or_else(|| CrismError::bad_format("VHD", "BAT exceeds file length"))?;
                let mut bat = Vec::with_capacity(dyn_hdr.max_table_entries as usize);
                for chunk in bat_slice.chunks_exact(4) {
                    bat.push(u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
                }

                Ok(Self {
                    path: None,
                    data,
                    footer,
                    dynamic_header: Some(dyn_hdr),
                    bat,
                    parent,
                })
            }
        }
    }

    /// Saves this VHD image atomically to `path`.
    pub fn save_to_path(&mut self, path: impl AsRef<Path>) -> Result<()> {
        let p = path.as_ref();
        atomic_write_vhd(p, &self.data)?;
        self.path = Some(p.to_path_buf());
        Ok(())
    }

    /// Flattens a differencing chain into a new standalone Fixed VHD image.
    pub fn merge_to_fixed(&self, unique_id: Guid) -> Result<Self> {
        let mut merged = Self::create_fixed(self.footer.current_size, unique_id)?;
        let mut buf = vec![0u8; VHD_SECTOR_SIZE as usize];
        let mut off = 0u64;
        while off < self.footer.current_size {
            self.read_at(off, &mut buf)?;
            merged.write_at(off, &buf)?;
            off = off.saturating_add(VHD_SECTOR_SIZE as u64);
        }
        Ok(merged)
    }

    /// Returns the raw VHD file bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.data
    }

    fn bitmap_size_bytes(block_size: u32) -> Result<usize> {
        let sectors = block_size / VHD_SECTOR_SIZE;
        let raw_bytes = sectors.div_ceil(8) as usize;
        align_up_512(raw_bytes)
    }

    fn allocate_block(&mut self, block_idx: usize) -> Result<u32> {
        let block_size = self
            .dynamic_header
            .as_ref()
            .ok_or_else(|| CrismError::invalid_data("VHD", "missing dynamic header"))?
            .block_size;
        let table_off = self
            .dynamic_header
            .as_ref()
            .ok_or_else(|| CrismError::invalid_data("VHD", "missing dynamic header"))?
            .table_offset as usize;
        let bitmap_bytes = Self::bitmap_size_bytes(block_size)?;
        let footer_bytes = self.footer.to_bytes();

        // New block replaces trailing footer; footer is re-appended afterwards.
        let new_block_off = self
            .data
            .len()
            .checked_sub(VHD_FOOTER_SIZE)
            .ok_or_else(|| CrismError::invalid_data("VHD", "missing trailing footer"))?;
        let sector_off = u32::try_from(new_block_off / VHD_SECTOR_SIZE as usize)
            .map_err(|_| CrismError::invalid_data("VHD", "BAT sector offset exceeds u32"))?;

        self.data.truncate(new_block_off);
        self.data
            .resize(new_block_off + bitmap_bytes + block_size as usize, 0);
        self.data.extend_from_slice(&footer_bytes);

        let bat_slot = self
            .bat
            .get_mut(block_idx)
            .ok_or_else(|| CrismError::invalid_data("VHD", "BAT index out of bounds"))?;
        *bat_slot = sector_off;
        let entry_pos = table_off + block_idx * 4;
        self.data[entry_pos..entry_pos + 4].copy_from_slice(&sector_off.to_be_bytes());
        Ok(sector_off)
    }
}

impl BlockDevice for VhdImage {
    fn sector_size(&self) -> u32 {
        VHD_SECTOR_SIZE
    }

    fn len_bytes(&self) -> u64 {
        self.footer.current_size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or_else(|| CrismError::invalid_data("VHD", "read offset overflow"))?;
        if end > self.footer.current_size {
            return Err(CrismError::invalid_data(
                "VHD",
                format!(
                    "read out of bounds: {offset}..{end} (size {})",
                    self.footer.current_size
                ),
            ));
        }

        if self.footer.disk_type == VhdDiskType::Fixed {
            let start = usize::try_from(offset)
                .map_err(|_| CrismError::invalid_data("VHD", "read offset overflow"))?;
            buf.copy_from_slice(&self.data[start..start + buf.len()]);
            return Ok(());
        }

        let dyn_hdr = self
            .dynamic_header
            .as_ref()
            .ok_or_else(|| CrismError::invalid_data("VHD", "missing dynamic header"))?;
        let block_size = u64::from(dyn_hdr.block_size);
        let bitmap_bytes = Self::bitmap_size_bytes(dyn_hdr.block_size)?;
        let mut remaining = buf.len();
        let mut cur_off = offset;
        let mut out_pos = 0usize;

        while remaining > 0 {
            let blk_idx = (cur_off / block_size) as usize;
            let in_blk = (cur_off % block_size) as usize;
            let sector_in_blk = in_blk / VHD_SECTOR_SIZE as usize;
            let in_sector = in_blk % VHD_SECTOR_SIZE as usize;
            let step = remaining.min(VHD_SECTOR_SIZE as usize - in_sector);

            let bat_val = *self.bat.get(blk_idx).unwrap_or(&VHD_BAT_UNALLOCATED);
            let mut present = false;
            let mut block_base = 0usize;
            if bat_val != VHD_BAT_UNALLOCATED {
                block_base = (bat_val as usize)
                    .checked_mul(VHD_SECTOR_SIZE as usize)
                    .ok_or_else(|| CrismError::invalid_data("VHD", "block offset overflow"))?;
                let bm_byte = block_base + (sector_in_blk / 8);
                let bm_bit = 7 - (sector_in_blk % 8);
                if let Some(&b) = self.data.get(bm_byte) {
                    present = ((b >> bm_bit) & 1) != 0;
                }
            }

            if present {
                let data_pos = block_base + bitmap_bytes + in_blk;
                let slice = self
                    .data
                    .get(data_pos..data_pos + step)
                    .ok_or_else(|| CrismError::invalid_data("VHD", "block data out of bounds"))?;
                buf[out_pos..out_pos + step].copy_from_slice(slice);
            } else if let Some(ref parent) = self.parent {
                parent.read_at(cur_off, &mut buf[out_pos..out_pos + step])?;
            } else {
                buf[out_pos..out_pos + step].fill(0);
            }

            cur_off += step as u64;
            out_pos += step;
            remaining -= step;
        }
        Ok(())
    }

    fn write_at(&mut self, offset: u64, buf: &[u8]) -> Result<()> {
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or_else(|| CrismError::invalid_data("VHD", "write offset overflow"))?;
        if end > self.footer.current_size {
            return Err(CrismError::invalid_data(
                "VHD",
                format!(
                    "write out of bounds: {offset}..{end} (size {})",
                    self.footer.current_size
                ),
            ));
        }

        if self.footer.disk_type == VhdDiskType::Fixed {
            let start = usize::try_from(offset)
                .map_err(|_| CrismError::invalid_data("VHD", "write offset overflow"))?;
            self.data[start..start + buf.len()].copy_from_slice(buf);
            return Ok(());
        }

        let block_size = self
            .dynamic_header
            .as_ref()
            .ok_or_else(|| CrismError::invalid_data("VHD", "missing dynamic header"))?
            .block_size;
        let block_size_u64 = u64::from(block_size);
        let bitmap_bytes = Self::bitmap_size_bytes(block_size)?;
        let mut remaining = buf.len();
        let mut cur_off = offset;
        let mut in_pos = 0usize;

        while remaining > 0 {
            let blk_idx = (cur_off / block_size_u64) as usize;
            let in_blk = (cur_off % block_size_u64) as usize;
            let sector_in_blk = in_blk / VHD_SECTOR_SIZE as usize;
            let in_sector = in_blk % VHD_SECTOR_SIZE as usize;
            let step = remaining.min(VHD_SECTOR_SIZE as usize - in_sector);

            let mut bat_val = *self.bat.get(blk_idx).unwrap_or(&VHD_BAT_UNALLOCATED);
            if bat_val == VHD_BAT_UNALLOCATED {
                bat_val = self.allocate_block(blk_idx)?;
            }

            let block_base = (bat_val as usize)
                .checked_mul(VHD_SECTOR_SIZE as usize)
                .ok_or_else(|| CrismError::invalid_data("VHD", "block offset overflow"))?;
            let data_pos = block_base + bitmap_bytes + in_blk;
            if data_pos + step > self.data.len() {
                return Err(CrismError::invalid_data("VHD", "write beyond block end"));
            }
            self.data[data_pos..data_pos + step].copy_from_slice(&buf[in_pos..in_pos + step]);

            let bm_byte = block_base + (sector_in_blk / 8);
            let bm_bit = 7 - (sector_in_blk % 8);
            self.data[bm_byte] |= 1u8 << bm_bit;

            cur_off += step as u64;
            in_pos += step;
            remaining -= step;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<()> {
        if let Some(path) = self.path.clone() {
            atomic_write_vhd(&path, &self.data)?;
        }
        Ok(())
    }
}

fn validate_virtual_size(size: u64) -> Result<()> {
    if size == 0 || size % u64::from(VHD_SECTOR_SIZE) != 0 {
        return Err(CrismError::invalid_argument(format!(
            "VHD virtual size must be a non-zero multiple of 512, got {size}"
        )));
    }
    Ok(())
}

fn compute_chs(size: u64) -> (u16, u8, u8) {
    let total_sectors = (size / u64::from(VHD_SECTOR_SIZE)).min(65535 * 16 * 255);
    let (sectors_per_track, heads, cylinder_times_heads) = if total_sectors >= 65535 * 16 * 63 {
        (255u64, 16u64, total_sectors / 255)
    } else {
        let spt = 17u64;
        let mut cth = total_sectors / spt;
        let mut h = cth.div_ceil(1024);
        if h < 4 {
            h = 4;
        }
        if cth >= h * 1024 || h > 16 {
            let spt2 = 31u64;
            h = 16;
            cth = total_sectors / spt2;
            if cth >= h * 1024 {
                return ((total_sectors / (63 * 16)).min(65535) as u16, 16, 63);
            }
            return ((cth / h).min(65535) as u16, h as u8, spt2 as u8);
        }
        (spt, h, cth)
    };
    let cyl = (cylinder_times_heads / heads).min(65535) as u16;
    (cyl, heads as u8, sectors_per_track as u8)
}

fn ones_complement_checksum(buf: &[u8], zero_off: usize, zero_len: usize) -> u32 {
    let mut sum = 0u32;
    for (i, &b) in buf.iter().enumerate() {
        if i >= zero_off && i < zero_off + zero_len {
            continue;
        }
        sum = sum.wrapping_add(u32::from(b));
    }
    !sum
}

fn align_up_512(n: usize) -> Result<usize> {
    let rem = n % 512;
    if rem == 0 {
        Ok(n)
    } else {
        n.checked_add(512 - rem)
            .ok_or_else(|| CrismError::invalid_data("VHD", "512-byte alignment overflow"))
    }
}

fn read_u16_be(data: &[u8], off: usize) -> Result<u16> {
    let end = off
        .checked_add(2)
        .ok_or_else(|| CrismError::invalid_data("VHD", "u16 offset overflow"))?;
    let s = data
        .get(off..end)
        .ok_or_else(|| CrismError::bad_format("VHD", "EOF reading u16 BE"))?;
    Ok(u16::from_be_bytes([s[0], s[1]]))
}

fn read_u32_be(data: &[u8], off: usize) -> Result<u32> {
    let end = off
        .checked_add(4)
        .ok_or_else(|| CrismError::invalid_data("VHD", "u32 offset overflow"))?;
    let s = data
        .get(off..end)
        .ok_or_else(|| CrismError::bad_format("VHD", "EOF reading u32 BE"))?;
    Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_be(data: &[u8], off: usize) -> Result<u64> {
    let end = off
        .checked_add(8)
        .ok_or_else(|| CrismError::invalid_data("VHD", "u64 offset overflow"))?;
    let s = data
        .get(off..end)
        .ok_or_else(|| CrismError::bad_format("VHD", "EOF reading u64 BE"))?;
    Ok(u64::from_be_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn atomic_write_vhd(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    if !parent.as_os_str().is_empty() {
        fs::create_dir_all(parent)?;
    }
    let fname = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "disk.vhd".to_string());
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

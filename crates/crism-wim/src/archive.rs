//! High-level WIM / solid ESD reader and atomic writer.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use crism_types::{CrismError, Guid, Result};

use crate::header::{
    WimCompression, WimHeader, WIM_HEADER_SIZE, WIM_VERSION_V0_14_SOLID, WIM_VERSION_V1_13,
};
use crate::integrity::{IntegrityTable, DEFAULT_INTEGRITY_CHUNK_SIZE};
use crate::lookup::{LookupEntry, LookupTable};
use crate::metadata::{DirEntry, MetadataStream};
use crate::resource::{
    compress_resource, decompress_resource, sha1_digest, ResHdr, RES_FLAG_COMPRESSED,
    RES_FLAG_METADATA,
};
use crate::solid::{encode_solid_region, SolidRegionReader, DEFAULT_SOLID_CACHE_BYTES};
use crate::xml::WimXml;

/// Atomically writes `bytes` to `path` via a sibling temporary file,
/// `flush`, `sync_all`, and `rename`. On failure, `path` is left untouched.
pub fn atomic_write_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "crism-out.wim".to_string());
    let tmp_path: PathBuf = parent.join(format!(".{file_name}.crism.tmp"));

    let write_res = (|| -> Result<()> {
        let mut file = File::create(&tmp_path)?;
        file.write_all(bytes)?;
        file.flush()?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    // Replace the target via a synced sibling temp file. On error, leave the
    // existing target file untouched and remove only the temporary file.
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CrismError::from(err));
    }

    Ok(())
}

/// Reader over an in-memory or file-backed WIM / solid ESD archive.
#[derive(Debug)]
pub struct WimReader {
    /// Parsed 208-byte header.
    pub header: WimHeader,
    /// Parsed lookup table.
    pub lookup: LookupTable,
    /// Parsed UTF-16LE XML metadata.
    pub xml: WimXml,
    /// Raw XML bytes stored in the file (preserving exact original bytes).
    pub raw_xml_bytes: Vec<u8>,
    /// Optional parsed integrity table (`rhIntegrity`).
    pub integrity: Option<IntegrityTable>,
    /// Non-fatal warnings detected while opening (e.g. `WRITE_IN_PROGRESS`).
    pub warnings: Vec<String>,
    data: Vec<u8>,
    solid_cache_bytes: usize,
    solid_reader: Option<SolidRegionReader>,
}

impl WimReader {
    /// Opens and validates a WIM / ESD file from disk.
    pub fn open(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Err(CrismError::file_not_found(path.display()));
        }
        let data = fs::read(path)?;
        Self::from_bytes(data, &path.display().to_string(), DEFAULT_SOLID_CACHE_BYTES)
    }

    /// Opens and validates a WIM / ESD file with a custom solid LRU cache budget.
    pub fn open_with_cache(path: &Path, solid_cache_bytes: usize) -> Result<Self> {
        if !path.exists() {
            return Err(CrismError::file_not_found(path.display()));
        }
        let data = fs::read(path)?;
        Self::from_bytes(data, &path.display().to_string(), solid_cache_bytes)
    }

    /// Parses and validates a WIM / ESD from raw bytes.
    pub fn from_bytes(data: Vec<u8>, label: &str, solid_cache_bytes: usize) -> Result<Self> {
        let file_len = data.len() as u64;
        let header = WimHeader::parse(&data, file_len, label)?;

        let mut warnings = Vec::new();
        if header.write_in_progress() {
            warnings.push(
                "WRITE_IN_PROGRESS (0x40) flag is set; opening in read-only recovery mode"
                    .to_string(),
            );
        }

        let lt_slice = slice_res(&data, header.offset_table, "rhOffsetTable")?;
        let lt_bytes = decompress_resource(
            lt_slice,
            header.offset_table,
            header.compression,
            header.compression_size,
        )?;
        let lookup = LookupTable::parse(&lt_bytes, header.part_number, header.image_count)?;

        let xml_slice = slice_res(&data, header.xml_data, "rhXmlData")?;
        let raw_xml_bytes = xml_slice.to_vec();
        let xml = WimXml::parse_utf16le(&raw_xml_bytes)?;

        let integrity = if !header.integrity.is_zero() {
            let int_slice = slice_res(&data, header.integrity, "rhIntegrity")?;
            Some(IntegrityTable::parse(int_slice, header.integrity)?)
        } else {
            None
        };

        // Initialize solid region reader if present.
        let solid_reader = if let Some(&solid_idx) = lookup.solid_indices.first() {
            let solid_entry = &lookup.entries[solid_idx];
            let region_slice = slice_res(&data, solid_entry.res_hdr, "solid_region")?;
            Some(SolidRegionReader::new(
                region_slice.to_vec(),
                solid_cache_bytes,
            )?)
        } else {
            None
        };

        Ok(Self {
            header,
            lookup,
            xml,
            raw_xml_bytes,
            integrity,
            warnings,
            data,
            solid_cache_bytes,
            solid_reader,
        })
    }

    /// Returns a reference to the backing raw archive bytes.
    #[must_use]
    pub fn raw_bytes(&self) -> &[u8] {
        &self.data
    }

    /// Verifies `rhIntegrity` SHA-1 digests over
    /// `[header.cb_size .. rh_offset_table.offset + rh_offset_table.size)`
    /// (excluding `rhXmlData` and `rhIntegrity`, verified against live Windows 11 26H2 DISM).
    pub fn verify_integrity(&self) -> Result<()> {
        let Some(ref table) = self.integrity else {
            return Err(CrismError::invalid_data(
                "rhIntegrity",
                "container does not contain an integrity table",
            ));
        };
        let start = self.header.cb_size as usize;
        let lt_end = self
            .header
            .offset_table
            .offset
            .checked_add(self.header.offset_table.size)
            .ok_or_else(|| CrismError::invalid_data("rhIntegrity", "offset_table end overflow"))?;
        let end = usize::try_from(lt_end)
            .map_err(|_| CrismError::invalid_data("rhIntegrity", "covered end exceeds usize"))?;
        let covered = self.data.get(start..end).ok_or_else(|| {
            CrismError::invalid_data("rhIntegrity", "covered byte range out of bounds")
        })?;
        table.verify(covered)
    }

    /// Reads and parses the metadata stream for the given 1-based image index.
    pub fn read_image_metadata(&self, image_index: u32) -> Result<MetadataStream> {
        if image_index == 0 || image_index > self.header.image_count {
            return Err(CrismError::invalid_argument(format!(
                "image index {image_index} out of range 1..={}",
                self.header.image_count
            )));
        }
        let target_idx = (image_index - 1) as usize;
        let meta_entry = self
            .lookup
            .metadata_entries()
            .nth(target_idx)
            .ok_or_else(|| {
                CrismError::invalid_data(
                    "metadata",
                    format!("missing metadata for image {image_index}"),
                )
            })?;
        let raw = self.read_lookup_entry(meta_entry)?;
        MetadataStream::parse(&raw)
    }

    /// Lists all paths in an image using `crism-wim`'s native tree walker.
    pub fn list_image_paths(&self, image_index: u32) -> Result<Vec<String>> {
        let meta = self.read_image_metadata(image_index)?;
        Ok(meta.root.walk().into_iter().map(|(p, _)| p).collect())
    }

    /// Reads an uncompressed stream payload by its 20-byte SHA-1 hash.
    pub fn read_resource_by_hash(&mut self, hash: &[u8; 20]) -> Result<Vec<u8>> {
        if *hash == [0u8; 20] {
            return Ok(Vec::new());
        }
        if let Some(entry) = self.lookup.find_by_hash(hash).copied() {
            if entry.res_hdr.is_solid() && !entry.has_zero_hash() {
                // Solid virtual file (`ERRATA_26H2.md #14`): `offset` is logical offset
                // inside the decompressed solid stream and `size` is uncompressed length.
                return self.read_solid_range(entry.res_hdr.offset, entry.res_hdr.size);
            }
            return self.read_lookup_entry(&entry);
        }
        Err(CrismError::file_not_found(format!(
            "resource with SHA-1 {}",
            crism_types::vectors::bytes_to_hex_lower(hash)
        )))
    }

    /// Reads and decompresses a specific lookup entry from this part.
    pub fn read_lookup_entry(&self, entry: &LookupEntry) -> Result<Vec<u8>> {
        let stored = slice_res(&self.data, entry.res_hdr, "resource")?;
        decompress_resource(
            stored,
            entry.res_hdr,
            self.header.compression,
            self.header.compression_size,
        )
    }

    /// Reads a logical byte slice from the first solid ESD region (if present).
    pub fn read_solid_range(&mut self, offset: u64, len: u64) -> Result<Vec<u8>> {
        let cache_budget = self.solid_cache_bytes;
        if self.solid_reader.is_none() {
            if let Some(&solid_idx) = self.lookup.solid_indices.first() {
                let solid_entry = &self.lookup.entries[solid_idx];
                let region_slice = slice_res(&self.data, solid_entry.res_hdr, "solid_region")?;
                self.solid_reader =
                    Some(SolidRegionReader::new(region_slice.to_vec(), cache_budget)?);
            }
        }
        let reader = self.solid_reader.as_mut().ok_or_else(|| {
            CrismError::invalid_data("solid_region", "container has no solid ESD region")
        })?;
        reader.read_range(offset, len)
    }
}

/// Builder for creating classic WIM v1.13, 26H2 multi-instance, or solid ESD v0.14 containers.
#[derive(Debug, Clone)]
pub struct WimWriter {
    /// Target header configuration.
    pub header: WimHeader,
    /// XML metadata document to write.
    pub xml: WimXml,
    /// Whether to append a SHA-1 `rhIntegrity` table.
    pub write_integrity: bool,
    /// Integrity table chunk size (`10 MiB` default).
    pub integrity_chunk_size: u32,
    images: Vec<MetadataStream>,
    resources: BTreeMap<[u8; 20], Vec<u8>>,
    ref_counts: BTreeMap<[u8; 20], u32>,
}

impl WimWriter {
    /// Creates a new classic WIM v1.13 writer.
    #[must_use]
    pub fn new(compression: WimCompression, chunk_size: u32, guid: Guid) -> Self {
        let cs = if compression == WimCompression::None {
            0
        } else if chunk_size == 0 {
            compression.default_chunk_size()
        } else {
            chunk_size
        };
        Self {
            header: WimHeader::new(WIM_VERSION_V1_13, compression, cs, guid, 0),
            xml: WimXml::default(),
            write_integrity: false,
            integrity_chunk_size: DEFAULT_INTEGRITY_CHUNK_SIZE,
            images: Vec::new(),
            resources: BTreeMap::new(),
            ref_counts: BTreeMap::new(),
        }
    }

    /// Creates a new solid ESD v0.14 (`LZMS`) writer.
    #[must_use]
    pub fn new_solid_esd(chunk_size: u32, guid: Guid) -> Self {
        let cs = if chunk_size == 0 { 0x8000 } else { chunk_size };
        Self {
            header: WimHeader::new(WIM_VERSION_V0_14_SOLID, WimCompression::Lzms, cs, guid, 0),
            xml: WimXml::default(),
            write_integrity: false,
            integrity_chunk_size: DEFAULT_INTEGRITY_CHUNK_SIZE,
            images: Vec::new(),
            resources: BTreeMap::new(),
            ref_counts: BTreeMap::new(),
        }
    }

    /// Creates a writer initialized from an existing [`WimHeader`] (preserving
    /// 26H2 multi-instance versions, `multi_instance_flags_hi`, and `unused` bytes).
    #[must_use]
    pub fn with_header(header: WimHeader) -> Self {
        Self {
            header,
            xml: WimXml::default(),
            write_integrity: false,
            integrity_chunk_size: DEFAULT_INTEGRITY_CHUNK_SIZE,
            images: Vec::new(),
            resources: BTreeMap::new(),
            ref_counts: BTreeMap::new(),
        }
    }

    /// Registers a file or stream resource with SHA-1 single-instancing and returns its SHA-1.
    pub fn add_resource(&mut self, data: Vec<u8>) -> [u8; 20] {
        if data.is_empty() {
            return [0u8; 20];
        }
        let hash = sha1_digest(&data);
        *self.ref_counts.entry(hash).or_insert(0) += 1;
        self.resources.entry(hash).or_insert(data);
        hash
    }

    /// Adds a complete image metadata stream to the container and returns its 1-based index.
    pub fn add_image(&mut self, metadata: MetadataStream) -> u32 {
        self.images.push(metadata);
        let idx = self.images.len() as u32;
        self.header.image_count = idx;
        idx
    }

    /// Enables or disables SHA-1 `rhIntegrity` generation.
    pub fn set_write_integrity(&mut self, enabled: bool) {
        self.write_integrity = enabled;
    }

    /// Serializes the entire WIM container to bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut header = self.header.clone();
        header.image_count = self.images.len() as u32;
        header.part_number = 1;
        header.total_parts = 1;

        let mut body = vec![0u8; WIM_HEADER_SIZE];
        let mut lookup_entries = Vec::new();

        // Write non-metadata file/stream resources.
        for (&hash, data) in &self.resources {
            let offset = body.len() as u64;
            let (stored, is_comp) =
                compress_resource(data, header.compression, header.compression_size)?;
            body.extend_from_slice(&stored);
            let flags = if is_comp { RES_FLAG_COMPRESSED } else { 0 };
            lookup_entries.push(LookupEntry {
                res_hdr: ResHdr {
                    size: stored.len() as u64,
                    flags,
                    offset,
                    original_size: data.len() as u64,
                },
                part_number: 1,
                ref_count: self.ref_counts.get(&hash).copied().unwrap_or(1),
                hash,
            });
        }

        // Write image metadata streams.
        let mut boot_meta_hdr = ResHdr::ZERO;
        for (i, meta) in self.images.iter().enumerate() {
            let raw_meta = meta.to_bytes()?;
            let meta_hash = sha1_digest(&raw_meta);
            let offset = body.len() as u64;
            let (stored, is_comp) =
                compress_resource(&raw_meta, header.compression, header.compression_size)?;
            body.extend_from_slice(&stored);
            let flags = RES_FLAG_METADATA | if is_comp { RES_FLAG_COMPRESSED } else { 0 };
            let res_hdr = ResHdr {
                size: stored.len() as u64,
                flags,
                offset,
                original_size: raw_meta.len() as u64,
            };
            if header.boot_index == (i as u32 + 1) {
                boot_meta_hdr = res_hdr;
            }
            lookup_entries.push(LookupEntry {
                res_hdr,
                part_number: 1,
                ref_count: 1,
                hash: meta_hash,
            });
        }
        header.boot_metadata = boot_meta_hdr;

        // Write lookup table.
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

        // Write UTF-16LE BOM XML (populate `<WIM><TOTALBYTES>` to `xml_offset` to match DISM).
        let xml_offset = body.len() as u64;
        let mut xml_doc = self.xml.clone();
        if xml_doc.total_bytes.is_none() {
            xml_doc.total_bytes = Some(xml_offset);
        }
        let xml_bytes = xml_doc.to_utf16le_bytes()?;
        body.extend_from_slice(&xml_bytes);
        header.xml_data = ResHdr {
            size: xml_bytes.len() as u64,
            flags: RES_FLAG_METADATA,
            offset: xml_offset,
            original_size: xml_bytes.len() as u64,
        };

        // Optional SHA-1 integrity table over `[header.cb_size .. lt_end)` (excludes XML and integrity table).
        if self.write_integrity {
            let int_offset = body.len() as u64;
            let table = IntegrityTable::compute(
                &body[WIM_HEADER_SIZE..xml_offset as usize],
                self.integrity_chunk_size,
            );
            let int_bytes = table.to_bytes();
            body.extend_from_slice(&int_bytes);
            header.integrity = ResHdr {
                size: int_bytes.len() as u64,
                flags: 0,
                offset: int_offset,
                original_size: int_bytes.len() as u64,
            };
        } else {
            header.integrity = ResHdr::ZERO;
        }

        body[0..WIM_HEADER_SIZE].copy_from_slice(&header.to_bytes());
        Ok(body)
    }

    /// Serializes a solid ESD v0.14 container storing `solid_payload` in one
    /// `ALT_CHUNK_HEADER` LZMS solid region (with `original_size = 0x1_0000_0000`
    /// container sentinel per `ERRATA_26H2.md #14` and `ERRATA_26H2_ADDENDUM.md §2.3`).
    pub fn to_solid_esd_bytes(&self, solid_payload: &[u8]) -> Result<Vec<u8>> {
        self.serialize_solid_esd(solid_payload, &[])
    }

    /// Packs all registered `resources` into a single solid LZMS region and emits
    /// both the container sentinel record (`bHash == 0`, `liOriginalSize == 0x1_0000_0000`)
    /// and per-resource virtual file records (`bHash != 0`, `liOffset` = stream offset,
    /// `liSize` = uncompressed length, `liOriginalSize == 0`).
    pub fn to_solid_esd_auto_bytes(&self) -> Result<Vec<u8>> {
        let mut solid_payload = Vec::new();
        let mut virtual_entries = Vec::with_capacity(self.resources.len());
        for (&hash, data) in &self.resources {
            let stream_offset = solid_payload.len() as u64;
            solid_payload.extend_from_slice(data);
            virtual_entries.push(LookupEntry {
                res_hdr: ResHdr {
                    size: data.len() as u64,
                    flags: crate::resource::RES_FLAG_SOLID,
                    offset: stream_offset,
                    original_size: 0,
                },
                part_number: 1,
                ref_count: self.ref_counts.get(&hash).copied().unwrap_or(1),
                hash,
            });
        }
        self.serialize_solid_esd(&solid_payload, &virtual_entries)
    }

    /// Atomically writes a solid ESD v0.14 container containing all registered
    /// resources to `path`.
    pub fn write_solid_esd_to_path(&self, path: &Path) -> Result<()> {
        let bytes = self.to_solid_esd_auto_bytes()?;
        atomic_write_file(path, &bytes)
    }

    fn serialize_solid_esd(
        &self,
        solid_payload: &[u8],
        virtual_entries: &[LookupEntry],
    ) -> Result<Vec<u8>> {
        let mut header = self.header.clone();
        header.version = WIM_VERSION_V0_14_SOLID;
        header.version_kind = crate::header::WimVersionKind::V0_14Solid;
        header.compression = WimCompression::Lzms;
        header.image_count = self.images.len() as u32;
        header.part_number = 1;
        header.total_parts = 1;

        let mut body = vec![0u8; WIM_HEADER_SIZE];
        let mut lookup_entries = Vec::with_capacity(virtual_entries.len() + self.images.len() + 1);

        // Single solid ESD LZMS region (`flags = 0x10`, `hash = 0`, `original_size = 4 GiB` sentinel).
        if !solid_payload.is_empty() {
            let region_bytes = encode_solid_region(solid_payload, header.compression_size)?;
            let region_offset = body.len() as u64;
            body.extend_from_slice(&region_bytes);
            lookup_entries.push(LookupEntry {
                res_hdr: ResHdr {
                    size: region_bytes.len() as u64,
                    flags: crate::resource::RES_FLAG_SOLID,
                    offset: region_offset,
                    original_size: 0x0000_0001_0000_0000,
                },
                part_number: 1,
                ref_count: 1,
                hash: [0u8; 20],
            });
        }

        // Solid virtual file lookup records (`ERRATA_26H2_ADDENDUM.md §2.3`).
        lookup_entries.extend_from_slice(virtual_entries);

        // Write image metadata streams (uncompressed for deterministic ESD metadata access).
        for meta in &self.images {
            let raw_meta = meta.to_bytes()?;
            let meta_hash = sha1_digest(&raw_meta);
            let offset = body.len() as u64;
            body.extend_from_slice(&raw_meta);
            lookup_entries.push(LookupEntry {
                res_hdr: ResHdr {
                    size: raw_meta.len() as u64,
                    flags: RES_FLAG_METADATA,
                    offset,
                    original_size: raw_meta.len() as u64,
                },
                part_number: 1,
                ref_count: 1,
                hash: meta_hash,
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
        let mut xml_doc = self.xml.clone();
        if xml_doc.total_bytes.is_none() {
            xml_doc.total_bytes = Some(xml_offset);
        }
        let xml_bytes = xml_doc.to_utf16le_bytes()?;
        body.extend_from_slice(&xml_bytes);
        header.xml_data = ResHdr {
            size: xml_bytes.len() as u64,
            flags: RES_FLAG_METADATA,
            offset: xml_offset,
            original_size: xml_bytes.len() as u64,
        };

        if self.write_integrity {
            let int_offset = body.len() as u64;
            let table = IntegrityTable::compute(
                &body[WIM_HEADER_SIZE..xml_offset as usize],
                self.integrity_chunk_size,
            );
            let int_bytes = table.to_bytes();
            body.extend_from_slice(&int_bytes);
            header.integrity = ResHdr {
                size: int_bytes.len() as u64,
                flags: 0,
                offset: int_offset,
                original_size: int_bytes.len() as u64,
            };
        } else {
            header.integrity = ResHdr::ZERO;
        }

        body[0..WIM_HEADER_SIZE].copy_from_slice(&header.to_bytes());
        Ok(body)
    }

    /// Atomically writes the serialized WIM container to `path`.
    pub fn write_to_path(&self, path: &Path) -> Result<()> {
        let bytes = self.to_bytes()?;
        atomic_write_file(path, &bytes)
    }
}

/// Convenience helper for creating a minimal root [`MetadataStream`].
#[must_use]
pub fn empty_metadata_stream() -> MetadataStream {
    MetadataStream {
        security_block: crate::metadata::SecurityBlock::default(),
        root: DirEntry {
            attributes: crate::metadata::FILE_ATTR_DIRECTORY,
            ..DirEntry::default()
        },
    }
}

fn slice_res<'a>(data: &'a [u8], hdr: ResHdr, label: &str) -> Result<&'a [u8]> {
    let start = usize::try_from(hdr.offset)
        .map_err(|_| CrismError::invalid_data(label, "offset exceeds usize"))?;
    let len = usize::try_from(hdr.size)
        .map_err(|_| CrismError::invalid_data(label, "size exceeds usize"))?;
    let end = start
        .checked_add(len)
        .ok_or_else(|| CrismError::invalid_data(label, "offset + size overflow"))?;
    data.get(start..end)
        .ok_or_else(|| CrismError::invalid_data(label, "resource range out of bounds"))
}

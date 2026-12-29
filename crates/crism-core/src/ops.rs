//! High-level operations facade invoked by `crism-cli` and library embedders.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crism_mount::{MountRegistry, VirtualMountBackend};
use crism_ntfs::{ApplyOptions, ApplyPipeline, SidecarFsBackend};
use crism_types::{
    CrismError, Guid, ImageHandle, MountBackend, MountId, MountOptions, MountRecord, Result,
};
use crism_wim::{SwmReader, WimReader, WimWriter};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::session::CrismSession;

static CAPTURE_GUID_SEQ: AtomicU64 = AtomicU64::new(1);

fn generate_unique_guid(name: &str, out_wim: &Path) -> Guid {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id();
    let seq = CAPTURE_GUID_SEQ.fetch_add(1, Ordering::Relaxed);
    let mut hasher = Sha256::new();
    hasher.update(b"crism-wim-guid-v1");
    hasher.update(nanos.to_le_bytes());
    hasher.update(pid.to_le_bytes());
    hasher.update(seq.to_le_bytes());
    hasher.update(name.as_bytes());
    hasher.update(out_wim.to_string_lossy().as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    // Set RFC 4122 version 4 (in mixed-endian Data3 high byte) and variant 1 bits.
    bytes[7] = (bytes[7] & 0x0F) | 0x40;
    bytes[8] = (bytes[8] & 0x3F) | 0x80;
    Guid::from_bytes_le(bytes)
}

/// Summary returned by `image_info`.
#[derive(Debug, Clone, Serialize)]
pub struct ImageInfoSummary {
    /// Source archive path.
    pub path: String,
    /// WIM format version formatted as hex (`0x00010D00`, `0x000200F0`, etc.).
    pub version_hex: String,
    /// Compression algorithm label.
    pub compression: String,
    /// Total number of images inside the archive.
    pub image_count: u32,
    /// Boot index (`0` = not bootable).
    pub boot_index: u32,
    /// Part number / total parts (for `.swm`).
    pub part_number: u16,
    /// Total parts.
    pub total_parts: u16,
    /// Whether `rhIntegrity` is present.
    pub has_integrity_table: bool,
    /// Per-image metadata entries.
    pub images: Vec<ImageEntrySummary>,
}

/// Summary of a single `<IMAGE INDEX="N">` record.
#[derive(Debug, Clone, Serialize)]
pub struct ImageEntrySummary {
    /// 1-based image index.
    pub index: u32,
    /// Image name.
    pub name: Option<String>,
    /// Image description.
    pub description: Option<String>,
    /// Optional 26H2 `<INSTANCE>` count.
    pub instance_count: usize,
}

/// Summary of a single file/directory listed inside an image.
#[derive(Debug, Clone, Serialize)]
pub struct ListedEntry {
    /// Relative path inside the image.
    pub path: String,
    /// `true` for directories.
    pub is_dir: bool,
    /// File attributes bitmask.
    pub attributes: u32,
    /// Number of alternate data streams.
    pub ads_count: usize,
    /// Hardlink group ID if linked.
    pub hardlink_id: Option<u64>,
}

/// Inspects a WIM/ESD/SWM header and XML metadata.
pub fn image_info(path: &Path, check_integrity: bool) -> Result<ImageInfoSummary> {
    if !path.exists() {
        return Err(CrismError::file_not_found(path.display()));
    }
    let reader = WimReader::open(path)?;
    if check_integrity && reader.integrity.is_some() {
        reader.verify_integrity()?;
    }
    let images = reader
        .xml
        .images
        .iter()
        .map(|img| ImageEntrySummary {
            index: img.index,
            name: img.name.clone(),
            description: img.description.clone(),
            instance_count: img.instances.len(),
        })
        .collect();

    Ok(ImageInfoSummary {
        path: path.display().to_string(),
        version_hex: format!("0x{:08X}", reader.header.version),
        compression: format!("{:?}", reader.header.compression),
        image_count: reader.header.image_count,
        boot_index: reader.header.boot_index,
        part_number: reader.header.part_number,
        total_parts: reader.header.total_parts,
        has_integrity_table: reader.integrity.is_some(),
        images,
    })
}

/// Lists all files and directories contained in image `index`.
pub fn image_list(path: &Path, index: u32) -> Result<Vec<ListedEntry>> {
    if !path.exists() {
        return Err(CrismError::file_not_found(path.display()));
    }
    let reader = WimReader::open(path)?;
    let meta = reader.read_image_metadata(index)?;
    let mut out = Vec::new();
    for (rel_path, entry) in meta.root.walk() {
        out.push(ListedEntry {
            path: rel_path,
            is_dir: entry.is_dir(),
            attributes: entry.attributes,
            ads_count: entry.streams.len(),
            hardlink_id: entry.hardlink_id(),
        });
    }
    Ok(out)
}

/// Applies image `index` from `wim_path` into `apply_dir` via `SidecarFsBackend`
/// (lossless cross-platform extraction using the mandatory 9-step apply order).
/// Automatically delegates to [`SwmReader`] if `wim_path` belongs to a multi-part `.swm` set.
pub fn image_apply(
    wim_path: &Path,
    index: u32,
    apply_dir: &Path,
    check_integrity: bool,
    no_rp_fix: bool,
) -> Result<usize> {
    if !wim_path.exists() {
        return Err(CrismError::file_not_found(wim_path.display()));
    }
    let mut reader = WimReader::open(wim_path)?;
    if reader.header.total_parts > 1 {
        return image_apply_swm(wim_path, index, apply_dir, check_integrity, no_rp_fix);
    }
    if check_integrity && reader.integrity.is_some() {
        reader.verify_integrity()?;
    }
    let meta = reader.read_image_metadata(index)?;
    let bridged = crism_mount::BridgedTree::from_wim(&mut reader, &meta)?;
    let mut backend = SidecarFsBackend::new(apply_dir)?;
    let opts = ApplyOptions {
        apply_root: apply_dir.to_string_lossy().into_owned(),
        rp_fix: !no_rp_fix,
        no_rp_fix,
        entry_flags: 0,
    };
    ApplyPipeline::apply(&bridged.tree, &mut backend, &opts, None)?;
    backend.finish()?;
    Ok(bridged.tree.len())
}

/// Applies image `index` from a split `.swm` set (`part1.swm`, `part12.swm`, ...)
/// into `apply_dir` via [`SwmReader`] (`ERRATA_26H2.md #CLI-3`).
pub fn image_apply_swm(
    part1_or_pattern: &Path,
    index: u32,
    apply_dir: &Path,
    check_integrity: bool,
    no_rp_fix: bool,
) -> Result<usize> {
    let base_swm = resolve_swm_base_path(part1_or_pattern)?;
    if !base_swm.exists() {
        return Err(CrismError::file_not_found(base_swm.display()));
    }
    if check_integrity {
        let part1 = WimReader::open(&base_swm)?;
        if part1.integrity.is_some() {
            part1.verify_integrity()?;
        }
    }
    let swm = SwmReader::open(&base_swm)?;
    let meta = swm.read_image_metadata(index)?;
    let bridged = crism_mount::BridgedTree::from_swm(&swm, &meta)?;
    let mut backend = SidecarFsBackend::new(apply_dir)?;
    let opts = ApplyOptions {
        apply_root: apply_dir.to_string_lossy().into_owned(),
        rp_fix: !no_rp_fix,
        no_rp_fix,
        entry_flags: 0,
    };
    ApplyPipeline::apply(&bridged.tree, &mut backend, &opts, None)?;
    backend.finish()?;
    Ok(bridged.tree.len())
}

fn resolve_swm_base_path(input: &Path) -> Result<PathBuf> {
    let raw = input.to_string_lossy();
    if !raw.contains('*') && !raw.contains('?') {
        return Ok(input.to_path_buf());
    }
    let parent = input.parent().unwrap_or_else(|| Path::new("."));
    let pat = input
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| CrismError::invalid_argument("invalid --swm-file pattern"))?;
    let (prefix, suffix) = pat
        .split_once('*')
        .ok_or_else(|| CrismError::invalid_argument("unsupported --swm-file wildcard"))?;
    let prefix_l = prefix.to_ascii_lowercase();
    let suffix_l = suffix.to_ascii_lowercase();
    let candidate = parent.join(format!("{prefix}{suffix}"));
    if candidate.exists() {
        return Ok(candidate);
    }
    let mut matches: Vec<PathBuf> = Vec::new();
    for ent in std::fs::read_dir(parent)? {
        let ent = ent?;
        let fname = ent.file_name().to_string_lossy().into_owned();
        let lower = fname.to_ascii_lowercase();
        if lower.starts_with(&prefix_l) && lower.ends_with(&suffix_l) {
            matches.push(ent.path());
        }
    }
    matches.sort();
    matches
        .into_iter()
        .next()
        .ok_or_else(|| CrismError::file_not_found(input.display()))
}

/// Parses a CLI `--compress` value (`none`, `fast`, `max`, `recovery`).
pub fn parse_compression_mode(mode: &str) -> Result<crism_wim::WimCompression> {
    match mode.to_ascii_lowercase().as_str() {
        "none" => Ok(crism_wim::WimCompression::None),
        // ERRATA_26H2.md #13: DISM `fast` uses XPRESS Huffman (0x0104).
        "fast" | "xpress" => Ok(crism_wim::WimCompression::Xpress),
        "max" | "lzx" => Ok(crism_wim::WimCompression::Lzx),
        "recovery" | "lzms" => Ok(crism_wim::WimCompression::Lzms),
        other => Err(CrismError::invalid_argument(format!(
            "unsupported compression mode '{other}' (expected none|fast|max|recovery)"
        ))),
    }
}

/// Captures `capture_dir` (including optional `.crism-meta` sidecar) into a WIM file
/// using default `Lzx` (`max`) compression.
pub fn image_capture(
    capture_dir: &Path,
    out_wim: &Path,
    name: &str,
    description: Option<&str>,
    append: bool,
) -> Result<u32> {
    image_capture_with_compression(capture_dir, out_wim, name, description, append, "max")
}

/// Captures `capture_dir` (including optional `.crism-meta` sidecar) into a WIM file
/// with explicit `--compress <none|fast|max|recovery>` selection (`ERRATA_26H2.md #CLI-1`).
pub fn image_capture_with_compression(
    capture_dir: &Path,
    out_wim: &Path,
    name: &str,
    description: Option<&str>,
    append: bool,
    compress: &str,
) -> Result<u32> {
    if !capture_dir.exists() {
        return Err(CrismError::file_not_found(capture_dir.display()));
    }
    let compression = parse_compression_mode(compress)?;
    let sidecar_path = capture_dir.join(".crism-meta");
    let tree = if sidecar_path.exists() {
        let store = crism_ntfs::SidecarStore::load(capture_dir)?;
        let mut t = crism_ntfs::VirtualTree::new();
        // ERRATA_ROUND3.md §2: carry raw self-relative SD blobs into SECURITYBLOCK_DISK
        // and clamp any out-of-range security_id to None (0xFFFFFFFF).
        t.security_descriptors = store.security_descriptors();
        let sd_count = t.security_descriptors.len();
        for rec in store.entries() {
            let safe_sd = rec.meta.security_id.filter(|&id| (id as usize) < sd_count);
            if rec.meta.rel_path.is_empty() {
                if let Some(root_node) = t.get_mut("") {
                    root_node.meta.security_id = safe_sd;
                }
                continue;
            }
            let host = capture_dir.join(rec.host_rel_path.as_deref().unwrap_or(&rec.meta.rel_path));
            let content = if (rec.meta.file_attributes & crism_ntfs::FILE_ATTR_DIRECTORY) != 0 {
                None
            } else {
                Some(std::fs::read(&host)?)
            };
            let mut meta = rec.meta.clone();
            meta.security_id = safe_sd;
            t.insert(meta, content)?;
            if let Some(node) = t.get_mut(&rec.meta.rel_path) {
                for s in &rec.meta.streams {
                    if !s.name.is_empty() {
                        if let Some(blob) = store.get_stream_blob(&s.sha1) {
                            node.stream_contents.insert(s.name.clone(), blob.to_vec());
                        }
                    }
                }
            }
        }
        t
    } else {
        crism_ntfs::CapturePipeline::capture_dir(
            capture_dir,
            &crism_ntfs::CaptureOptions::default(),
        )?
    };
    let (dir_count, file_count, total_bytes, hardlink_bytes) = compute_tree_xml_stats(&tree);
    let now_ft = current_filetime();

    let bridged = crism_mount::BridgedTree {
        tree,
        raw_tags: std::collections::BTreeMap::new(),
        raw_links: std::collections::BTreeMap::new(),
        raw_reserved: std::collections::BTreeMap::new(),
    };

    let mut writer = if append && out_wim.exists() {
        let mut existing = WimReader::open(out_wim)?;
        let mut w = WimWriter::with_header(existing.header.clone());
        w.xml = existing.xml.clone();
        for idx in 1..=existing.header.image_count {
            let m = existing.read_image_metadata(idx)?;
            let bt = crism_mount::BridgedTree::from_wim(&mut existing, &m)?;
            let rebuilt = bt.to_wim(&mut w)?;
            w.add_image(rebuilt);
        }
        w
    } else {
        let csz = compression.default_chunk_size();
        let guid = generate_unique_guid(name, out_wim);
        if compression == crism_wim::WimCompression::Lzms {
            WimWriter::new_solid_esd(csz, guid)
        } else {
            WimWriter::new(compression, csz, guid)
        }
    };

    let meta = bridged.to_wim(&mut writer)?;
    let new_idx = writer.add_image(meta);
    writer.xml.images.push(crism_wim::ImageXml {
        index: new_idx,
        dir_count: Some(dir_count),
        file_count: Some(file_count),
        total_bytes: Some(total_bytes),
        hardlink_bytes: Some(hardlink_bytes),
        creation_time: Some(now_ft),
        last_modification_time: Some(now_ft),
        wimboot: Some(false),
        name: Some(name.to_string()),
        description: description.map(ToOwned::to_owned),
        ..crism_wim::ImageXml::default()
    });
    writer.set_write_integrity(true);
    if !append && compression == crism_wim::WimCompression::Lzms {
        writer.write_solid_esd_to_path(out_wim)?;
    } else {
        writer.write_to_path(out_wim)?;
    }
    Ok(new_idx)
}

fn compute_tree_xml_stats(tree: &crism_ntfs::VirtualTree) -> (u64, u64, u64, u64) {
    let mut dirs = 0u64;
    let mut files = 0u64;
    let mut total_bytes = 0u64;
    let mut seen_hl: std::collections::BTreeSet<u64> = std::collections::BTreeSet::new();
    let mut hardlink_bytes = 0u64;
    for node in tree.iter() {
        if node.meta.rel_path.is_empty() {
            continue;
        }
        if node.is_dir() {
            dirs = dirs.saturating_add(1);
        } else {
            files = files.saturating_add(1);
            let sz = node.content.as_ref().map_or(0u64, |c| c.len() as u64);
            total_bytes = total_bytes.saturating_add(sz);
            if let Some(hl) = node.meta.hardlink_group {
                if !seen_hl.insert(hl) {
                    hardlink_bytes = hardlink_bytes.saturating_add(sz);
                }
            }
        }
    }
    (dirs, files, total_bytes, hardlink_bytes)
}

fn current_filetime() -> crism_types::FileTime {
    const EPOCH_DIFF_SECS: u64 = 11_644_473_600;
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let ticks = dur
        .as_secs()
        .saturating_add(EPOCH_DIFF_SECS)
        .saturating_mul(10_000_000)
        .saturating_add(u64::from(dur.subsec_nanos() / 100));
    crism_types::FileTime(ticks)
}

/// Splits a WIM archive into `.swm` parts capped at `max_part_mb` MiB.
pub fn image_split(src_wim: &Path, out_swm: &Path, max_part_mb: u64) -> Result<Vec<PathBuf>> {
    if !src_wim.exists() {
        return Err(CrismError::file_not_found(src_wim.display()));
    }
    let max_bytes = max_part_mb
        .checked_mul(1024 * 1024)
        .ok_or_else(|| CrismError::invalid_argument("file_size_mb overflow"))?;
    let reader = WimReader::open(src_wim)?;
    let paths = crism_wim::split_wim_to_paths(&reader, out_swm, max_bytes)?;
    Ok(paths)
}

/// Verifies a `.swm` set can be opened cleanly across all parts.
pub fn swm_verify(first_part: &Path) -> Result<u32> {
    let reader = SwmReader::open(first_part)?;
    Ok(u32::from(reader.total_parts))
}

/// Exports image `index` from `src_wim` into `dst_wim`.
pub fn image_export(src_wim: &Path, index: u32, dst_wim: &Path) -> Result<u32> {
    if !src_wim.exists() {
        return Err(CrismError::file_not_found(src_wim.display()));
    }
    let mut reader = WimReader::open(src_wim)?;
    let meta = reader.read_image_metadata(index)?;
    let bridged = crism_mount::BridgedTree::from_wim(&mut reader, &meta)?;
    let mut writer = WimWriter::new(
        reader.header.compression,
        reader.header.compression_size,
        reader.header.guid,
    );
    let exported = bridged.to_wim(&mut writer)?;
    let new_idx = writer.add_image(exported);
    if let Some(xml) = reader.xml.images.iter().find(|i| i.index == index) {
        let mut cloned = xml.clone();
        cloned.index = new_idx;
        writer.xml.images.push(cloned);
    }
    writer.write_to_path(dst_wim)?;
    Ok(new_idx)
}

/// Deletes image `index` from `wim_path` atomically.
pub fn image_delete(wim_path: &Path, index: u32) -> Result<u32> {
    if !wim_path.exists() {
        return Err(CrismError::file_not_found(wim_path.display()));
    }
    let mut reader = WimReader::open(wim_path)?;
    if index == 0 || index > reader.header.image_count {
        return Err(CrismError::file_not_found(format!(
            "image index {index} out of range (1..={})",
            reader.header.image_count
        )));
    }
    let mut writer = WimWriter::with_header(reader.header.clone());
    writer.xml.images.clear();
    let mut kept = 0u32;
    for idx in 1..=reader.header.image_count {
        if idx == index {
            continue;
        }
        let m = reader.read_image_metadata(idx)?;
        let bt = crism_mount::BridgedTree::from_wim(&mut reader, &m)?;
        let rebuilt = bt.to_wim(&mut writer)?;
        let new_idx = writer.add_image(rebuilt);
        if let Some(xml) = reader.xml.images.iter().find(|i| i.index == idx) {
            let mut cloned = xml.clone();
            cloned.index = new_idx;
            writer.xml.images.push(cloned);
        }
        kept = new_idx;
    }
    writer.write_to_path(wim_path)?;
    Ok(kept)
}

/// Opens a persistent mount registry rooted under `scratch_dir` (or temp dir).
pub fn open_mount_backend(session: &CrismSession) -> Result<VirtualMountBackend> {
    let base = session
        .config
        .scratch_dir
        .clone()
        .unwrap_or_else(|| std::env::temp_dir().join("crism"));
    let reg = MountRegistry::open(base.join("mounts.json"))?;
    Ok(VirtualMountBackend::new(reg))
}

/// Mounts an image via the pure-Rust [`VirtualMountBackend`].
pub fn image_mount(
    session: &CrismSession,
    source_path: &Path,
    index: u32,
    mount_dir: &Path,
    read_only: bool,
    check_integrity: bool,
) -> Result<MountId> {
    let mut backend = open_mount_backend(session)?;
    let handle = ImageHandle {
        source_path: source_path.to_path_buf(),
        image_index: index,
    };
    let opts = MountOptions {
        read_only,
        check_integrity,
        solid_cache_bytes: None,
        scratch_dir: session.config.scratch_dir.clone(),
    };
    backend.mount(&handle, mount_dir, &opts)
}

/// Lists persisted mount records.
pub fn image_list_mounts(session: &CrismSession) -> Result<Vec<MountRecord>> {
    let backend = open_mount_backend(session)?;
    backend.list_mounts()
}

/// Cleans up stale/failed mount records.
pub fn image_cleanup_mounts(session: &CrismSession) -> Result<Vec<MountId>> {
    let mut backend = open_mount_backend(session)?;
    backend.cleanup()
}

/// Unmounts a registered mount point.
pub fn image_unmount(
    session: &CrismSession,
    mount_dir: &Path,
    commit: bool,
    append: bool,
) -> Result<()> {
    let mut backend = open_mount_backend(session)?;
    backend.unmount(mount_dir, commit, append)
}

/// Feature-gated FFU inspection helper.
#[cfg(feature = "ffu")]
pub fn ffu_info(path: &Path, verify_integrity: bool) -> Result<String> {
    let reader = crism_disk::FfuReader::open(path)?;
    if verify_integrity {
        reader.verify_integrity()?;
    }
    Ok(format!(
        "FFU v{}.{} (FullFlash {}.{}, chunk={} KiB, entries={}, warnings={})",
        reader.store_header.major_version,
        reader.store_header.minor_version,
        reader.store_header.full_flash_major_version,
        reader.store_header.full_flash_minor_version,
        reader.security_header.chunk_size_kb,
        reader.write_entries.len(),
        reader.warnings.len(),
    ))
}

/// Fallback returning `Unsupported` (`50`) when `ffu` feature is disabled.
#[cfg(not(feature = "ffu"))]
pub fn ffu_info(_path: &Path, _verify_integrity: bool) -> Result<String> {
    Err(CrismError::unsupported(
        "FFU support is disabled in this build (compile with --features ffu)",
    ))
}

/// Feature-gated FFU raw `.sfu` splitter helper.
#[cfg(feature = "ffu")]
pub fn ffu_split(src: &Path, out_dir: &Path, base_name: &str, max_mb: u64) -> Result<Vec<PathBuf>> {
    let max_bytes = max_mb
        .checked_mul(1024 * 1024)
        .ok_or_else(|| CrismError::invalid_argument("file_size_mb overflow"))?;
    crism_disk::FfuSplitter::split(src, out_dir, base_name, max_bytes)
}

/// Fallback returning `Unsupported` (`50`) when `ffu` feature is disabled.
#[cfg(not(feature = "ffu"))]
pub fn ffu_split(
    _src: &Path,
    _out_dir: &Path,
    _base_name: &str,
    _max_mb: u64,
) -> Result<Vec<PathBuf>> {
    Err(CrismError::unsupported(
        "FFU support is disabled in this build (compile with --features ffu)",
    ))
}

/// Feature-gated offline servicing helper check.
#[cfg(feature = "servicing")]
pub fn servicing_available() -> bool {
    true
}

/// Fallback returning `false` when `servicing` feature is disabled.
#[cfg(not(feature = "servicing"))]
pub fn servicing_available() -> bool {
    false
}

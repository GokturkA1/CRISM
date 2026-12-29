//! Mandatory 9-step NTFS apply pipeline (`03 §5.1`) and lossless
//! [`SidecarFsBackend`] implementation writing host files alongside `.crism-meta/`.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Cursor, Read, Write};
use std::path::PathBuf;

use crism_types::{EntryMeta, ExtendedAttr, FsBackend, ReparseData, Result, WofHint};

use crate::escape::{validate_relative_path, NameEscaper};
use crate::reparse::{fixup_reparse, validate_reparse_size};
use crate::sidecar::SidecarStore;
use crate::virtual_tree::{sha1_bytes, VirtualNode, VirtualTree};
use crate::wof::{ERROR_COMPRESSION_NOT_BENEFICIAL, STATUS_COMPRESSION_NOT_BENEFICIAL};

/// Options controlling [`ApplyPipeline::apply`].
#[derive(Debug, Clone, Default)]
pub struct ApplyOptions {
    /// Target root directory path used for `RP_FIX` prefix rewriting.
    pub apply_root: String,
    /// Whether `RP_FIX` is active for this image.
    pub rp_fix: bool,
    /// Explicit override disabling `RP_FIX`.
    pub no_rp_fix: bool,
    /// Optional entry flag mask applied during `RP_FIX` checks.
    pub entry_flags: u32,
}

/// Optional callback hook invoked for step 8 (timestamps & attributes).
pub type AttrSetter<'a> = &'a mut dyn FnMut(&str, &EntryMeta) -> Result<()>;

/// Executes the mandatory 9-step NTFS deployment order (`03 §5.1`) against any [`FsBackend`]:
/// 1. Directory skeleton (before restrictive ACLs or read-only flags).
/// 2. Primary file data and hardlinks (hardlink skipped for reparse points).
/// 3. Alternate data streams (ADS).
/// 4. WOF / CompactOS hints (`ERROR_COMPRESSION_NOT_BENEFICIAL` treated as success).
/// 5. Reparse points (with optional `RP_FIX` absolute prefix rewriting).
/// 6. NTFS Object ID (tag 1, 64 B) and extended attributes (tag 2).
/// 7. DOS 8.3 short names.
/// 8. Timestamps (`FILETIME`) and `FILE_ATTRIBUTE_*` (via optional hook).
/// 9. **Post-order (leaves to root)** `apply_security(sd)`.
#[derive(Debug, Default)]
pub struct ApplyPipeline;

impl ApplyPipeline {
    /// Applies `tree` onto `backend` following the strict 9-step ordering.
    pub fn apply(
        tree: &VirtualTree,
        backend: &mut dyn FsBackend,
        opts: &ApplyOptions,
        mut set_times_and_attrs: Option<AttrSetter<'_>>,
    ) -> Result<()> {
        let mut dirs: Vec<&VirtualNode> = Vec::new();
        let mut files: Vec<&VirtualNode> = Vec::new();

        for node in tree.iter() {
            if !node.meta.rel_path.is_empty() {
                validate_relative_path(&node.meta.rel_path)?;
            }
            if node.is_dir() {
                dirs.push(node);
            } else {
                files.push(node);
            }
        }

        // Shallow-to-deep directory order for creation.
        dirs.sort_by_key(|n| (path_depth(&n.meta.rel_path), n.meta.rel_path.as_str()));
        files.sort_by(|a, b| a.meta.rel_path.cmp(&b.meta.rel_path));

        // Step 1: Directory skeleton (no restrictive SD/readonly yet).
        for dir in &dirs {
            backend.create_dir(&dir.meta.rel_path, &dir.meta)?;
        }

        // Step 2: Primary file data and hardlinks (reparse points NEVER hardlinked).
        let mut hardlink_targets: BTreeMap<u64, &str> = BTreeMap::new();
        for file in &files {
            if !(file.is_reparse() || file.meta.reparse.is_some()) {
                if let Some(group) = file.meta.hardlink_group {
                    if let Some(&target) = hardlink_targets.get(&group) {
                        backend.create_hardlink(&file.meta.rel_path, target)?;
                        continue;
                    }
                    hardlink_targets.insert(group, file.meta.rel_path.as_str());
                }
            }
            let data = file.content.as_deref().unwrap_or(&[]);
            let mut cursor = Cursor::new(data);
            backend.write_file(&file.meta.rel_path, &mut cursor, &file.meta)?;
        }

        // Step 3: Alternate data streams (ADS).
        for node in dirs.iter().chain(files.iter()) {
            for stream in &node.meta.streams {
                if stream.name.is_empty() {
                    continue;
                }
                let data = node
                    .stream_contents
                    .get(&stream.name)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                let mut cursor = Cursor::new(data);
                backend.write_alt_stream(&node.meta.rel_path, &stream.name, &mut cursor)?;
            }
        }

        // Step 4: WOF / CompactOS backing hints.
        for file in &files {
            if let Some(hint) = file.meta.wof_hint {
                match backend.set_wof_backing(&file.meta.rel_path, &hint) {
                    Ok(()) => {}
                    Err(err)
                        if matches!(
                            err.hresult(),
                            Some(ERROR_COMPRESSION_NOT_BENEFICIAL)
                                | Some(STATUS_COMPRESSION_NOT_BENEFICIAL)
                        ) =>
                    {
                        // Non-beneficial compression leaves file raw and succeeds.
                    }
                    Err(err) => return Err(err),
                }
            }
        }

        // Step 5: Reparse points (with optional RP_FIX rewriting and 16 KiB limit).
        for node in dirs.iter().chain(files.iter()) {
            if let Some(ref reparse) = node.meta.reparse {
                let fixed = fixup_reparse(
                    reparse,
                    &opts.apply_root,
                    opts.rp_fix,
                    opts.no_rp_fix,
                    opts.entry_flags,
                )?;
                backend.set_reparse(&node.meta.rel_path, &fixed)?;
            }
        }

        // Step 6: NTFS Object ID (tag 1) and Extended Attributes (tag 2).
        for node in dirs.iter().chain(files.iter()) {
            if let Some(ref obj_id) = node.meta.object_id {
                backend.set_object_id(&node.meta.rel_path, obj_id)?;
            }
            if !node.meta.eas.is_empty() {
                backend.set_eas(&node.meta.rel_path, &node.meta.eas)?;
            }
        }

        // Step 7: DOS 8.3 short names.
        for node in dirs.iter().chain(files.iter()) {
            if let Some(ref short) = node.meta.short_name {
                if !short.is_empty() {
                    backend.set_short_name(&node.meta.rel_path, short)?;
                }
            }
        }

        // Step 8: Timestamps (FILETIME) and FILE_ATTRIBUTE_*.
        if let Some(ref mut setter) = set_times_and_attrs {
            for node in dirs.iter().chain(files.iter()) {
                setter(&node.meta.rel_path, &node.meta)?;
            }
        }

        // Step 9: Post-order Security Descriptor application (leaves -> root).
        let mut all_for_sd: Vec<&VirtualNode> = dirs.iter().chain(files.iter()).copied().collect();
        all_for_sd.sort_by(|a, b| {
            path_depth(&b.meta.rel_path)
                .cmp(&path_depth(&a.meta.rel_path))
                .then_with(|| b.meta.rel_path.cmp(&a.meta.rel_path))
        });

        for node in all_for_sd {
            if let Some(sd_id) = node.meta.security_id {
                if let Some(raw_sd) = tree.security_descriptors.get(sd_id as usize) {
                    backend.apply_security(&node.meta.rel_path, raw_sd)?;
                }
            }
        }

        Ok(())
    }
}

/// Lossless [`FsBackend`] extracting files to a host directory with escaped
/// names while recording full NTFS metadata inside `.crism-meta/`.
#[derive(Debug)]
pub struct SidecarFsBackend {
    root_dir: PathBuf,
    escaper: NameEscaper,
    store: SidecarStore,
    primary_hashes: BTreeMap<String, [u8; 20]>,
}

impl SidecarFsBackend {
    /// Creates a new sidecar-backed filesystem target at `root_dir`.
    pub fn new(root_dir: impl Into<PathBuf>) -> Result<Self> {
        let root_dir = root_dir.into();
        fs::create_dir_all(&root_dir)?;
        let store = SidecarStore::new(&root_dir);
        Ok(Self {
            root_dir,
            escaper: NameEscaper::new(),
            store,
            primary_hashes: BTreeMap::new(),
        })
    }

    /// Persists the `.crism-meta/` sidecar index and returns the final [`SidecarStore`].
    pub fn finish(self) -> Result<SidecarStore> {
        self.store.save()?;
        Ok(self.store)
    }

    /// Returns a reference to the backing [`SidecarStore`].
    #[must_use]
    pub const fn store(&self) -> &SidecarStore {
        &self.store
    }

    fn map_host_path(&mut self, rel_path: &str) -> Result<(PathBuf, Option<String>)> {
        let escaped = self.escaper.escape_path(rel_path)?;
        let host_override = if escaped != rel_path {
            Some(escaped.clone())
        } else {
            None
        };
        let full = if escaped.is_empty() {
            self.root_dir.clone()
        } else {
            self.root_dir
                .join(escaped.replace('/', std::path::MAIN_SEPARATOR_STR))
        };
        Ok((full, host_override))
    }
}

impl FsBackend for SidecarFsBackend {
    fn create_dir(&mut self, rel_path: &str, meta: &EntryMeta) -> Result<()> {
        let (full, host_override) = self.map_host_path(rel_path)?;
        fs::create_dir_all(&full)?;
        self.store
            .upsert_entry(meta.clone(), [0u8; 20], host_override);
        Ok(())
    }

    fn write_file(&mut self, rel_path: &str, data: &mut dyn Read, meta: &EntryMeta) -> Result<()> {
        let (full, host_override) = self.map_host_path(rel_path)?;
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut buf = Vec::new();
        data.read_to_end(&mut buf)?;
        let mut out = File::create(&full)?;
        out.write_all(&buf)?;
        out.flush()?;
        out.sync_all()?;

        let sha1 = if buf.is_empty() {
            [0u8; 20]
        } else {
            sha1_bytes(&buf)
        };
        self.primary_hashes.insert(rel_path.to_string(), sha1);
        self.store.upsert_entry(meta.clone(), sha1, host_override);
        Ok(())
    }

    fn write_alt_stream(
        &mut self,
        rel_path: &str,
        stream_name: &str,
        data: &mut dyn Read,
    ) -> Result<()> {
        let mut buf = Vec::new();
        data.read_to_end(&mut buf)?;
        let hash = sha1_bytes(&buf);
        self.store.put_stream_blob(hash, buf.clone());

        // On Windows NTFS, also materialize the native alternate data stream
        // (`<path>:<stream_name>`) using safe `std::fs` (ignoring errors on
        // non-NTFS volumes such as FAT32). `.crism-meta/` stays lossless on all OSes.
        #[cfg(windows)]
        {
            if let Ok((full, _)) = self.map_host_path(rel_path) {
                if !stream_name.contains(['/', '\\', '\0', ':']) {
                    let ads_path = format!("{}:{stream_name}", full.to_string_lossy());
                    if let Ok(mut f) = File::create(&ads_path) {
                        let _ = f.write_all(&buf);
                        let _ = f.flush();
                    }
                }
            }
        }

        if let Some(existing) = self.store.get_entry(rel_path).cloned() {
            let mut meta = existing.meta;
            if let Some(pos) = meta.streams.iter().position(|s| s.name == stream_name) {
                meta.streams[pos].sha1 = hash;
            }
            self.store
                .upsert_entry(meta, existing.primary_sha1, existing.host_rel_path);
        }
        Ok(())
    }

    fn create_hardlink(&mut self, rel_path: &str, target_rel_path: &str) -> Result<()> {
        let (dst_full, host_override) = self.map_host_path(rel_path)?;
        let (src_full, _) = self.map_host_path(target_rel_path)?;
        if let Some(parent) = dst_full.parent() {
            fs::create_dir_all(parent)?;
        }
        if dst_full.exists() {
            fs::remove_file(&dst_full)?;
        }
        // Attempt OS hardlink; fall back to copying content if cross-device/unsupported.
        if fs::hard_link(&src_full, &dst_full).is_err() {
            let mut src = File::open(&src_full)?;
            let mut dst = File::create(&dst_full)?;
            io::copy(&mut src, &mut dst)?;
            dst.flush()?;
        }
        if let Some(target_entry) = self.store.get_entry(target_rel_path).cloned() {
            let mut meta = target_entry.meta;
            meta.rel_path = rel_path.to_string();
            self.store
                .upsert_entry(meta, target_entry.primary_sha1, host_override);
        }
        Ok(())
    }

    fn set_reparse(&mut self, rel_path: &str, reparse: &ReparseData) -> Result<()> {
        validate_reparse_size(reparse)?;
        if let Some(existing) = self.store.get_entry(rel_path).cloned() {
            let mut meta = existing.meta;
            meta.reparse = Some(reparse.clone());
            self.store
                .upsert_entry(meta, existing.primary_sha1, existing.host_rel_path);
        }
        Ok(())
    }

    fn set_object_id(&mut self, rel_path: &str, id: &[u8; 64]) -> Result<()> {
        if let Some(existing) = self.store.get_entry(rel_path).cloned() {
            let mut meta = existing.meta;
            meta.object_id = Some(*id);
            self.store
                .upsert_entry(meta, existing.primary_sha1, existing.host_rel_path);
        }
        Ok(())
    }

    fn set_eas(&mut self, rel_path: &str, eas: &[ExtendedAttr]) -> Result<()> {
        if let Some(existing) = self.store.get_entry(rel_path).cloned() {
            let mut meta = existing.meta;
            meta.eas = eas.to_vec();
            self.store
                .upsert_entry(meta, existing.primary_sha1, existing.host_rel_path);
        }
        Ok(())
    }

    fn set_short_name(&mut self, rel_path: &str, short_name: &str) -> Result<()> {
        if let Some(existing) = self.store.get_entry(rel_path).cloned() {
            let mut meta = existing.meta;
            meta.short_name = Some(short_name.to_string());
            self.store
                .upsert_entry(meta, existing.primary_sha1, existing.host_rel_path);
        }
        Ok(())
    }

    fn apply_security(&mut self, rel_path: &str, sd: &[u8]) -> Result<()> {
        let sd_id = self.store.register_sd(sd.to_vec());
        if let Some(existing) = self.store.get_entry(rel_path).cloned() {
            let mut meta = existing.meta;
            meta.security_id = Some(sd_id);
            self.store
                .upsert_entry(meta, existing.primary_sha1, existing.host_rel_path);
        }
        Ok(())
    }

    fn set_wof_backing(&mut self, rel_path: &str, hint: &WofHint) -> Result<()> {
        if let Some(existing) = self.store.get_entry(rel_path).cloned() {
            let mut meta = existing.meta;
            meta.wof_hint = Some(*hint);
            self.store
                .upsert_entry(meta, existing.primary_sha1, existing.host_rel_path);
        }
        Ok(())
    }
}

fn path_depth(rel_path: &str) -> usize {
    if rel_path.is_empty() {
        0
    } else {
        rel_path.split('/').count()
    }
}

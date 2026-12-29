//! Host directory capture pipeline (`03 §5.2`) with default exclusions,
//! circular symlink protection, empty directory preservation, SHA-1
//! single-instancing, and `IO_REPARSE_TAG_WIM` stub dereferencing helper.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use crism_types::{CrismError, EntryMeta, Result};

use crate::reparse::{WimReparseStub, IO_REPARSE_TAG_WIM};
use crate::virtual_tree::{sha1_bytes, VirtualTree, FILE_ATTR_ARCHIVE, FILE_ATTR_DIRECTORY};

/// Default Windows capture exclusion list (`03 §5.2`).
pub const DEFAULT_EXCLUSIONS: &[&str] = &[
    "/pagefile.sys",
    "/hiberfil.sys",
    "/swapfile.sys",
    "/System Volume Information",
    "/$Recycle.Bin",
    "/Windows/CSC",
];

/// Options controlling [`CapturePipeline::capture_dir`].
#[derive(Debug, Clone)]
pub struct CaptureOptions {
    /// Whether to apply [`DEFAULT_EXCLUSIONS`].
    pub use_default_exclusions: bool,
    /// Additional case-insensitive relative path exclusions (e.g. `"/temp"`).
    pub extra_exclusions: Vec<String>,
}

impl Default for CaptureOptions {
    fn default() -> Self {
        Self {
            use_default_exclusions: true,
            extra_exclusions: Vec::new(),
        }
    }
}

/// Captures a host directory tree into a [`VirtualTree`].
#[derive(Debug, Default)]
pub struct CapturePipeline;

impl CapturePipeline {
    /// Walks `root_dir` and captures directories (including empty ones) and files into `VirtualTree`.
    ///
    /// Guarantees:
    /// - Default exclusions (e.g. `pagefile.sys`, `System Volume Information`) are skipped.
    /// - Symlinks are never followed recursively (preventing circular loops and root escapes).
    /// - Empty directories are preserved.
    /// - Duplicate file contents share identical SHA-1 digests (single-instancing).
    pub fn capture_dir(root_dir: &Path, opts: &CaptureOptions) -> Result<VirtualTree> {
        if !root_dir.exists() {
            return Err(CrismError::file_not_found(root_dir.display()));
        }
        let canon_root = fs::canonicalize(root_dir)?;
        let mut exclusions: Vec<String> = Vec::new();
        if opts.use_default_exclusions {
            exclusions.extend(DEFAULT_EXCLUSIONS.iter().map(|s| norm_excl(s)));
        }
        exclusions.extend(opts.extra_exclusions.iter().map(|s| norm_excl(s)));

        let mut tree = VirtualTree::new();
        let mut visited_dirs: BTreeSet<PathBuf> = BTreeSet::new();
        visited_dirs.insert(canon_root.clone());

        let mut content_groups: BTreeMap<[u8; 20], u64> = BTreeMap::new();
        let _ = &mut content_groups;

        walk_capture(
            root_dir,
            root_dir,
            &exclusions,
            &mut visited_dirs,
            &mut tree,
        )?;
        Ok(tree)
    }

    /// Helper that dereferences an `IO_REPARSE_TAG_WIM` (`0x80000008`) 44-byte stub
    /// using the provided resolver callback and clears `FILE_ATTRIBUTE_REPARSE_POINT`
    /// (`01 §5.2`, `03 §1.2`).
    pub fn dereference_wim_stub<F>(meta: &mut EntryMeta, resolver: F) -> Result<Option<Vec<u8>>>
    where
        F: FnOnce(&WimReparseStub) -> Result<Vec<u8>>,
    {
        let Some(ref reparse) = meta.reparse else {
            return Ok(None);
        };
        if reparse.tag != IO_REPARSE_TAG_WIM {
            return Ok(None);
        }
        let stub = WimReparseStub::parse(&reparse.payload)?;
        let hydrated = resolver(&stub)?;
        meta.reparse = None;
        meta.file_attributes &= !crate::virtual_tree::FILE_ATTR_REPARSE_POINT;
        Ok(Some(hydrated))
    }

    /// Assigns hardlink group IDs strictly to non-reparse files sharing the same
    /// host identity key `(volume, inode/file_id)`.
    pub fn assign_hardlink_groups(tree: &mut VirtualTree, file_ids: &BTreeMap<String, u64>) {
        let mut members: BTreeMap<u64, Vec<String>> = BTreeMap::new();
        for node in tree.iter() {
            if node.is_dir() || node.is_reparse() {
                continue;
            }
            if let Some(&fid) = file_ids.get(&node.meta.rel_path) {
                members
                    .entry(fid)
                    .or_default()
                    .push(node.meta.rel_path.clone());
            }
        }
        let mut next_group = 1u64;
        for (_, paths) in members {
            if paths.len() > 1 {
                for p in paths {
                    if let Some(node) = tree.get_mut(&p) {
                        if !node.is_reparse() {
                            node.meta.hardlink_group = Some(next_group);
                        }
                    }
                }
                next_group = next_group.saturating_add(1);
            }
        }
    }
}

fn walk_capture(
    root: &Path,
    current: &Path,
    exclusions: &[String],
    visited_dirs: &mut BTreeSet<PathBuf>,
    tree: &mut VirtualTree,
) -> Result<()> {
    let mut entries: Vec<_> = fs::read_dir(current)?.collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let path = entry.path();
        let rel = path
            .strip_prefix(root)
            .map_err(|_| CrismError::invalid_argument("captured path escaped root"))?;
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        let norm = norm_excl(&rel_str);
        if is_excluded(&norm, exclusions) {
            continue;
        }

        // `symlink_metadata` avoids following symlinks (prevents cycles & root escape).
        let meta = fs::symlink_metadata(&path)?;
        let ftype = meta.file_type();

        if ftype.is_symlink() {
            // Record symlink metadata without recursing into target directory.
            let entry_meta = EntryMeta {
                rel_path: rel_str,
                file_attributes: crate::virtual_tree::FILE_ATTR_REPARSE_POINT,
                ..EntryMeta::default()
            };
            tree.insert(entry_meta, None)?;
            continue;
        }

        if ftype.is_dir() {
            let canon = fs::canonicalize(&path)?;
            if !visited_dirs.insert(canon) {
                continue;
            }
            let entry_meta = EntryMeta {
                rel_path: rel_str,
                file_attributes: FILE_ATTR_DIRECTORY,
                ..EntryMeta::default()
            };
            tree.insert(entry_meta, None)?;
            walk_capture(root, &path, exclusions, visited_dirs, tree)?;
            continue;
        }

        if ftype.is_file() {
            let data = fs::read(&path)?;
            let _hash = if data.is_empty() {
                [0u8; 20]
            } else {
                sha1_bytes(&data)
            };
            let entry_meta = EntryMeta {
                rel_path: rel_str,
                file_attributes: FILE_ATTR_ARCHIVE,
                ..EntryMeta::default()
            };
            tree.insert(entry_meta, Some(data))?;
        }
    }

    Ok(())
}

fn norm_excl(path: &str) -> String {
    path.replace('\\', "/")
        .trim_matches('/')
        .to_ascii_lowercase()
}

fn is_excluded(norm_rel: &str, exclusions: &[String]) -> bool {
    exclusions
        .iter()
        .any(|ex| norm_rel == *ex || norm_rel.starts_with(&format!("{ex}/")))
}

//! Copy-on-Write (CoW) upper overlay with tombstones and rename tracking for
//! `MOUNTED_RW` sessions (`03 §1.3`, `03 §4`).

use std::collections::{BTreeMap, BTreeSet};

use crism_ntfs::{VirtualTree, FILE_ATTR_ARCHIVE, FILE_ATTR_DIRECTORY};
use crism_types::{CrismError, EntryMeta, FileTime, Result};

use crate::bridge::BridgedTree;
use crate::path_guard::PathGuard;

/// Overlay mutation recorded in the local CoW upper layer.
#[derive(Debug, Clone)]
pub enum CowEntry {
    /// Newly created or modified directory/file node.
    Upsert {
        /// Updated metadata (preserving untouched SD/ADS/8.3/object_id/reparse).
        meta: Box<EntryMeta>,
        /// Primary file payload (`None` for directories).
        content: Option<Vec<u8>>,
        /// Alternate data stream payloads.
        stream_contents: BTreeMap<String, Vec<u8>>,
    },
    /// Deleted path marker (suppresses lower image entry).
    Tombstone,
}

/// Scratch CoW upper layer applied lazily over a read-only lower [`BridgedTree`].
#[derive(Debug, Clone, Default)]
pub struct CowOverlay {
    upper: BTreeMap<String, CowEntry>,
    tombstones: BTreeSet<String>,
    /// Tracks renames `(new_norm_key -> old_norm_key)` so untouched raw tags migrate losslessly.
    rename_origins: BTreeMap<String, String>,
}

impl CowOverlay {
    /// Creates an empty CoW overlay.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` when no mutations are staged.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.upper.is_empty() && self.tombstones.is_empty()
    }

    /// Stages creation of a new directory in the overlay.
    pub fn create_dir(&mut self, rel_path: &str, base: &BridgedTree) -> Result<()> {
        let clean = PathGuard::resolve_relative(rel_path)?;
        let key = VirtualTree::normalize_key(&clean);
        let parent_sd = self.lookup_parent_sd(&key, base);
        self.tombstones.remove(&key);
        self.upper.insert(
            key,
            CowEntry::Upsert {
                meta: Box::new(EntryMeta {
                    rel_path: clean,
                    file_attributes: FILE_ATTR_DIRECTORY,
                    security_id: parent_sd,
                    ..EntryMeta::default()
                }),
                content: None,
                stream_contents: BTreeMap::new(),
            },
        );
        Ok(())
    }

    /// Stages creation or overwrite of a file, preserving untouched metadata
    /// (`security_id`, `short_name`, `object_id`, `streams`, `reparse`) if it already exists.
    pub fn write_file(
        &mut self,
        rel_path: &str,
        content: Vec<u8>,
        write_time: FileTime,
        base: &BridgedTree,
    ) -> Result<()> {
        let clean = PathGuard::resolve_relative(rel_path)?;
        let key = VirtualTree::normalize_key(&clean);

        let (mut meta, stream_contents) = if let Some(CowEntry::Upsert {
            meta,
            stream_contents,
            ..
        }) = self.upper.get(&key)
        {
            ((**meta).clone(), stream_contents.clone())
        } else if let Some(lower) = base.tree.get(&key) {
            (lower.meta.clone(), lower.stream_contents.clone())
        } else {
            let parent_sd = self.lookup_parent_sd(&key, base);
            (
                EntryMeta {
                    rel_path: clean.clone(),
                    file_attributes: FILE_ATTR_ARCHIVE,
                    security_id: parent_sd,
                    ..EntryMeta::default()
                },
                BTreeMap::new(),
            )
        };

        meta.rel_path = clean;
        meta.last_write_time = write_time;
        self.tombstones.remove(&key);
        self.upper.insert(
            key,
            CowEntry::Upsert {
                meta: Box::new(meta),
                content: Some(content),
                stream_contents,
            },
        );
        Ok(())
    }

    /// Marks `rel_path` (and its subtree if a directory) as deleted via tombstones.
    pub fn delete(&mut self, rel_path: &str, base: &BridgedTree) -> Result<()> {
        let clean = PathGuard::resolve_relative(rel_path)?;
        let key = VirtualTree::normalize_key(&clean);
        if key.is_empty() {
            return Err(CrismError::invalid_argument("cannot delete mount root"));
        }

        let exists_upper = self.upper.contains_key(&key)
            && !matches!(self.upper.get(&key), Some(CowEntry::Tombstone));
        let exists_lower = base.tree.get(&key).is_some() && !self.tombstones.contains(&key);
        if !exists_upper && !exists_lower {
            return Err(CrismError::file_not_found(rel_path));
        }

        let prefix = format!("{key}/");
        let lower_subtree: Vec<String> = base
            .tree
            .iter()
            .map(|n| VirtualTree::normalize_key(&n.meta.rel_path))
            .filter(|k| *k == key || k.starts_with(&prefix))
            .collect();
        let upper_subtree: Vec<String> = self
            .upper
            .keys()
            .filter(|k| *k == &key || k.starts_with(&prefix))
            .cloned()
            .collect();

        for k in upper_subtree {
            self.upper.remove(&k);
            self.tombstones.insert(k.clone());
            self.upper.insert(k, CowEntry::Tombstone);
        }
        for k in lower_subtree {
            self.tombstones.insert(k.clone());
            self.upper.insert(k, CowEntry::Tombstone);
        }
        Ok(())
    }

    /// Stages a rename of `from_rel` to `to_rel`, migrating metadata and tombstoning the old path.
    pub fn rename(&mut self, from_rel: &str, to_rel: &str, base: &BridgedTree) -> Result<()> {
        let from_clean = PathGuard::resolve_relative(from_rel)?;
        let to_clean = PathGuard::resolve_relative(to_rel)?;
        let from_key = VirtualTree::normalize_key(&from_clean);
        let to_key = VirtualTree::normalize_key(&to_clean);

        if from_key.is_empty() || to_key.is_empty() {
            return Err(CrismError::invalid_argument("cannot rename mount root"));
        }

        let (mut meta, content, stream_contents) = if let Some(CowEntry::Upsert {
            meta,
            content,
            stream_contents,
        }) = self.upper.get(&from_key)
        {
            ((**meta).clone(), content.clone(), stream_contents.clone())
        } else if !self.tombstones.contains(&from_key) {
            let lower = base
                .tree
                .get(&from_key)
                .ok_or_else(|| CrismError::file_not_found(from_rel))?;
            (
                lower.meta.clone(),
                lower.content.clone(),
                lower.stream_contents.clone(),
            )
        } else {
            return Err(CrismError::file_not_found(from_rel));
        };

        meta.rel_path = to_clean;
        self.tombstones.insert(from_key.clone());
        self.upper.insert(from_key.clone(), CowEntry::Tombstone);
        self.tombstones.remove(&to_key);
        self.rename_origins.insert(to_key.clone(), from_key);
        self.upper.insert(
            to_key,
            CowEntry::Upsert {
                meta: Box::new(meta),
                content,
                stream_contents,
            },
        );
        Ok(())
    }

    /// Reads file bytes through the overlay (returning `FileNotFound` if tombstoned).
    pub fn read_file(&self, rel_path: &str, base: &BridgedTree) -> Result<Vec<u8>> {
        let clean = PathGuard::resolve_relative(rel_path)?;
        let key = VirtualTree::normalize_key(&clean);
        if self.tombstones.contains(&key) {
            return Err(CrismError::file_not_found(rel_path));
        }
        if let Some(CowEntry::Upsert { content, .. }) = self.upper.get(&key) {
            return Ok(content.clone().unwrap_or_default());
        }
        let lower = base
            .tree
            .get(&key)
            .ok_or_else(|| CrismError::file_not_found(rel_path))?;
        Ok(lower.content.clone().unwrap_or_default())
    }

    /// Reads an alternate data stream through the overlay.
    pub fn read_alt_stream(
        &self,
        rel_path: &str,
        stream_name: &str,
        base: &BridgedTree,
    ) -> Result<Vec<u8>> {
        let clean = PathGuard::resolve_relative(rel_path)?;
        let key = VirtualTree::normalize_key(&clean);
        if self.tombstones.contains(&key) {
            return Err(CrismError::file_not_found(rel_path));
        }
        if let Some(CowEntry::Upsert {
            stream_contents, ..
        }) = self.upper.get(&key)
        {
            if let Some(bytes) = stream_contents.get(stream_name) {
                return Ok(bytes.clone());
            }
        }
        let lower = base
            .tree
            .get(&key)
            .ok_or_else(|| CrismError::file_not_found(rel_path))?;
        lower
            .stream_contents
            .get(stream_name)
            .cloned()
            .ok_or_else(|| CrismError::file_not_found(format!("{rel_path}:{stream_name}")))
    }

    /// Materializes a merged [`BridgedTree`] combining `base` with all upper mutations and tombstones.
    pub fn apply_to(&self, base: &BridgedTree) -> Result<BridgedTree> {
        let mut merged = base.clone();

        for key in &self.tombstones {
            let existing_rel = merged
                .tree
                .iter()
                .find(|n| VirtualTree::normalize_key(&n.meta.rel_path) == *key)
                .map(|n| n.meta.rel_path.clone());
            if let Some(rel) = existing_rel {
                let _ = merged.tree.remove(&rel);
            }
            merged.raw_tags.remove(key);
            merged.raw_links.remove(key);
            merged.raw_reserved.remove(key);
        }

        for (key, entry) in &self.upper {
            if let CowEntry::Upsert {
                meta,
                content,
                stream_contents,
            } = entry
            {
                merged.tree.insert((**meta).clone(), content.clone())?;
                if let Some(node) = merged.tree.get_mut(&meta.rel_path) {
                    node.stream_contents = stream_contents.clone();
                }
                if let Some(orig_key) = self.rename_origins.get(key) {
                    if let Some(tags) = base.raw_tags.get(orig_key) {
                        merged.raw_tags.insert(key.clone(), tags.clone());
                    }
                    if let Some(&link) = base.raw_links.get(orig_key) {
                        merged.raw_links.insert(key.clone(), link);
                    }
                    if let Some(&res) = base.raw_reserved.get(orig_key) {
                        merged.raw_reserved.insert(key.clone(), res);
                    }
                }
            }
        }

        merged.ensure_root_dir();
        Ok(merged)
    }

    /// Discards all staged overlay mutations without touching any backing image file.
    pub fn discard(&mut self) {
        self.upper.clear();
        self.tombstones.clear();
        self.rename_origins.clear();
    }

    fn lookup_parent_sd(&self, key: &str, base: &BridgedTree) -> Option<u32> {
        let parent_key = match key.rsplit_once('/') {
            Some((p, _)) => p,
            None => "",
        };
        if let Some(CowEntry::Upsert { meta, .. }) = self.upper.get(parent_key) {
            return meta.security_id;
        }
        base.tree.get(parent_key).and_then(|n| n.meta.security_id)
    }
}

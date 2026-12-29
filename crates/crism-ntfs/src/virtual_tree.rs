//! Host-independent in-image virtual NTFS tree preserving untouched
//! `SECURITY_DESCRIPTOR` blobs byte-for-byte.

use std::collections::BTreeMap;

use crism_types::{CrismError, EntryMeta, FileTime, Result};
use sha1::{Digest, Sha1};

/// Windows `FILE_ATTRIBUTE_DIRECTORY`.
pub const FILE_ATTR_DIRECTORY: u32 = 0x0000_0010;
/// Windows `FILE_ATTRIBUTE_ARCHIVE`.
pub const FILE_ATTR_ARCHIVE: u32 = 0x0000_0020;
/// Windows `FILE_ATTRIBUTE_REPARSE_POINT`.
pub const FILE_ATTR_REPARSE_POINT: u32 = 0x0000_0400;

/// Single node inside [`VirtualTree`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirtualNode {
    /// Normalized metadata for this entry (`rel_path` preserved with original casing).
    pub meta: EntryMeta,
    /// Optional primary stream SHA-1 (empty files hold `[0; 20]`).
    pub primary_sha1: [u8; 20],
    /// Optional inline/staged primary content bytes.
    pub content: Option<Vec<u8>>,
    /// Staged alternate data stream payloads keyed by stream name.
    pub stream_contents: BTreeMap<String, Vec<u8>>,
}

impl VirtualNode {
    /// Returns `true` when this node represents a directory.
    #[must_use]
    pub const fn is_dir(&self) -> bool {
        (self.meta.file_attributes & FILE_ATTR_DIRECTORY) != 0
    }

    /// Returns `true` when this node represents a reparse point.
    #[must_use]
    pub const fn is_reparse(&self) -> bool {
        (self.meta.file_attributes & FILE_ATTR_REPARSE_POINT) != 0
    }
}

/// Host-independent virtual NTFS tree keyed by case-insensitive normalized path.
#[derive(Debug, Clone, Default)]
pub struct VirtualTree {
    /// Self-relative Windows `SECURITY_DESCRIPTOR` blobs preserved verbatim.
    pub security_descriptors: Vec<Vec<u8>>,
    nodes: BTreeMap<String, VirtualNode>,
}

impl VirtualTree {
    /// Creates an empty virtual tree with a root directory entry (`""`).
    #[must_use]
    pub fn new() -> Self {
        let mut tree = Self::default();
        tree.nodes.insert(
            String::new(),
            VirtualNode {
                meta: EntryMeta {
                    rel_path: String::new(),
                    file_attributes: FILE_ATTR_DIRECTORY,
                    ..EntryMeta::default()
                },
                primary_sha1: [0u8; 20],
                content: None,
                stream_contents: BTreeMap::new(),
            },
        );
        tree
    }

    /// Normalizes a relative NTFS path to a case-insensitive lookup key with `/` separators.
    #[must_use]
    pub fn normalize_key(rel_path: &str) -> String {
        let unified = rel_path.replace('\\', "/");
        let trimmed = unified.trim_matches('/');
        trimmed.to_ascii_lowercase()
    }

    /// Inserts or replaces a raw security descriptor blob and returns its 0-based index.
    ///
    /// Existing identical blobs are deduplicated without canonicalizing or modifying bytes.
    pub fn register_sd(&mut self, raw_sd: Vec<u8>) -> u32 {
        if let Some(idx) = self.security_descriptors.iter().position(|b| b == &raw_sd) {
            return idx as u32;
        }
        let idx = self.security_descriptors.len() as u32;
        self.security_descriptors.push(raw_sd);
        idx
    }

    /// Adds a directory or file node to the tree.
    ///
    /// When `meta.security_id` is `None` and the parent directory carries a `security_id`,
    /// the child inherits the parent's `security_id` (`03 §3.2`).
    pub fn insert(&mut self, mut meta: EntryMeta, content: Option<Vec<u8>>) -> Result<()> {
        let key = Self::normalize_key(&meta.rel_path);
        meta.rel_path = meta
            .rel_path
            .replace('\\', "/")
            .trim_matches('/')
            .to_string();

        if meta.security_id.is_none() && !key.is_empty() {
            let parent_key = parent_of(&key);
            if let Some(parent) = self.nodes.get(&parent_key) {
                meta.security_id = parent.meta.security_id;
            }
        }

        let primary_sha1 = match content.as_ref() {
            Some(bytes) if !bytes.is_empty() => sha1_bytes(bytes),
            _ => [0u8; 20],
        };

        self.nodes.insert(
            key,
            VirtualNode {
                meta,
                primary_sha1,
                content,
                stream_contents: BTreeMap::new(),
            },
        );
        Ok(())
    }

    /// Updates a file's primary content and `last_write_time` while preserving all
    /// untouched metadata (`security_id`, `short_name`, `object_id`, `streams`, `reparse`).
    pub fn update_file_content(
        &mut self,
        rel_path: &str,
        new_content: Vec<u8>,
        write_time: FileTime,
    ) -> Result<()> {
        let key = Self::normalize_key(rel_path);
        let node = self
            .nodes
            .get_mut(&key)
            .ok_or_else(|| CrismError::file_not_found(rel_path))?;
        if node.is_dir() {
            return Err(CrismError::invalid_argument(format!(
                "cannot update file content on directory '{rel_path}'"
            )));
        }
        node.primary_sha1 = if new_content.is_empty() {
            [0u8; 20]
        } else {
            sha1_bytes(&new_content)
        };
        node.content = Some(new_content);
        node.meta.last_write_time = write_time;
        Ok(())
    }

    /// Removes an entry (and its subtree if it is a directory) and updates hardlink group state.
    pub fn remove(&mut self, rel_path: &str) -> Result<usize> {
        let key = Self::normalize_key(rel_path);
        if key.is_empty() {
            return Err(CrismError::invalid_argument("cannot remove root entry"));
        }
        let prefix = format!("{key}/");
        let to_remove: Vec<String> = self
            .nodes
            .keys()
            .filter(|k| *k == &key || k.starts_with(&prefix))
            .cloned()
            .collect();
        if to_remove.is_empty() {
            return Err(CrismError::file_not_found(rel_path));
        }
        for k in &to_remove {
            self.nodes.remove(k);
        }
        self.prune_singleton_hardlinks();
        Ok(to_remove.len())
    }

    /// Atomically renames/moves an entry (and its descendants if directory).
    pub fn rename(&mut self, from_rel: &str, to_rel: &str) -> Result<()> {
        let from_key = Self::normalize_key(from_rel);
        let to_clean = to_rel.replace('\\', "/").trim_matches('/').to_string();
        let to_key = Self::normalize_key(&to_clean);
        if from_key.is_empty() || to_key.is_empty() {
            return Err(CrismError::invalid_argument("cannot rename root entry"));
        }
        if !self.nodes.contains_key(&from_key) {
            return Err(CrismError::file_not_found(from_rel));
        }
        if self.nodes.contains_key(&to_key) && to_key != from_key {
            return Err(CrismError::already_exists(to_rel));
        }

        let from_prefix = format!("{from_key}/");
        let moving: Vec<String> = self
            .nodes
            .keys()
            .filter(|k| *k == &from_key || k.starts_with(&from_prefix))
            .cloned()
            .collect();

        let mut moved = Vec::with_capacity(moving.len());
        for old_k in moving {
            if let Some(mut node) = self.nodes.remove(&old_k) {
                if old_k == from_key {
                    node.meta.rel_path = to_clean.clone();
                    moved.push((to_key.clone(), node));
                } else {
                    let suffix = node
                        .meta
                        .rel_path
                        .split_once('/')
                        .map(|(_, rest)| rest.to_string())
                        .unwrap_or_default();
                    let rel_suffix = old_k.strip_prefix(&from_prefix).unwrap_or_default();
                    let new_k = format!("{to_key}/{rel_suffix}");
                    let original_suffix = if node.meta.rel_path.len() > from_key.len() + 1 {
                        &node.meta.rel_path[from_key.len() + 1..]
                    } else {
                        &suffix
                    };
                    node.meta.rel_path = format!("{to_clean}/{original_suffix}");
                    moved.push((new_k, node));
                }
            }
        }
        for (k, node) in moved {
            self.nodes.insert(k, node);
        }
        Ok(())
    }

    /// Gets a node by relative path (case-insensitive).
    #[must_use]
    pub fn get(&self, rel_path: &str) -> Option<&VirtualNode> {
        self.nodes.get(&Self::normalize_key(rel_path))
    }

    /// Gets a mutable node by relative path (case-insensitive).
    pub fn get_mut(&mut self, rel_path: &str) -> Option<&mut VirtualNode> {
        self.nodes.get_mut(&Self::normalize_key(rel_path))
    }

    /// Iterates over all nodes in deterministic normalized key order.
    pub fn iter(&self) -> impl Iterator<Item = &VirtualNode> {
        self.nodes.values()
    }

    /// Total number of nodes (including root).
    #[must_use]
    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    /// Returns `true` when the tree contains no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Clears `hardlink_group` on any group whose remaining member count dropped to `<= 1`.
    fn prune_singleton_hardlinks(&mut self) {
        let mut counts: BTreeMap<u64, usize> = BTreeMap::new();
        for node in self.nodes.values() {
            if let Some(group) = node.meta.hardlink_group {
                *counts.entry(group).or_insert(0) += 1;
            }
        }
        for node in self.nodes.values_mut() {
            if let Some(group) = node.meta.hardlink_group {
                if counts.get(&group).copied().unwrap_or(0) <= 1 {
                    node.meta.hardlink_group = None;
                }
            }
        }
    }
}

/// Computes the 20-byte SHA-1 digest of `data`.
#[must_use]
pub fn sha1_bytes(data: &[u8]) -> [u8; 20] {
    let mut hasher = Sha1::new();
    hasher.update(data);
    let d = hasher.finalize();
    let mut out = [0u8; 20];
    out.copy_from_slice(&d);
    out
}

fn parent_of(key: &str) -> String {
    match key.rsplit_once('/') {
        Some((parent, _)) => parent.to_string(),
        None => String::new(),
    }
}

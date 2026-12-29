//! Pure-Rust lossless NTFS metadata sidecar store (`.crism-meta/`, schema `crism_meta_v1`).
//!
//! Layout inside `<root>/.crism-meta/`:
//! - `entries.jsonl`: deterministic JSON Lines index sorted by normalized key.
//! - `sd/<sha256>.bin`: SHA-256 deduplicated raw self-relative `SECURITY_DESCRIPTOR` blobs.
//! - `streams/<sha1>.bin`: alternate data stream payloads indexed by SHA-1.
//!
//! Zero C dependencies (no `rusqlite`); all writes are atomic via `.tmp` + `flush` + `sync_all` + `rename`.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use crism_types::vectors::bytes_to_hex_lower;
use crism_types::{CrismError, EntryMeta, FileTime, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::virtual_tree::{sha1_bytes, FILE_ATTR_ARCHIVE, FILE_ATTR_DIRECTORY};

/// Sidecar directory name placed alongside extracted trees.
pub const SIDECAR_DIR_NAME: &str = ".crism-meta";
/// Current sidecar schema version.
pub const SIDECAR_SCHEMA_VERSION: u32 = 1;
const ENTRIES_FILE_NAME: &str = "entries.jsonl";
const SD_SUBDIR: &str = "sd";
const STREAMS_SUBDIR: &str = "streams";

/// Single record persisted in `entries.jsonl` (`crism_meta_v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SidecarEntry {
    /// Schema revision (`1`).
    pub schema_version: u32,
    /// Optional escaped host path when different from `meta.rel_path`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_rel_path: Option<String>,
    /// Primary unnamed stream SHA-1 digest (all zero for directories/empty files).
    #[serde(default)]
    pub primary_sha1: [u8; 20],
    /// Complete normalized NTFS metadata entry.
    #[serde(flatten)]
    pub meta: EntryMeta,
}

/// Security descriptor registry entry mapped by 0-based `security_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SdManifestRecord {
    id: u32,
    sha256: String,
}

/// Pure-Rust lossless metadata sidecar store.
#[derive(Debug, Clone)]
pub struct SidecarStore {
    root_dir: PathBuf,
    entries: BTreeMap<String, SidecarEntry>,
    /// 0-based SD index -> SHA-256 hex digest.
    sd_index: Vec<String>,
    /// SHA-256 hex digest -> raw self-relative SD bytes (never canonicalized).
    sd_blobs: BTreeMap<String, Vec<u8>>,
    /// SHA-1 hex digest -> ADS raw bytes.
    stream_blobs: BTreeMap<String, Vec<u8>>,
}

impl SidecarStore {
    /// Creates a new empty sidecar store targeting `root_dir/.crism-meta/`.
    #[must_use]
    pub fn new(root_dir: impl Into<PathBuf>) -> Self {
        Self {
            root_dir: root_dir.into(),
            entries: BTreeMap::new(),
            sd_index: Vec::new(),
            sd_blobs: BTreeMap::new(),
            stream_blobs: BTreeMap::new(),
        }
    }

    /// Returns the path to `.crism-meta/` under `root_dir`.
    #[must_use]
    pub fn meta_dir(&self) -> PathBuf {
        self.root_dir.join(SIDECAR_DIR_NAME)
    }

    /// Inserts or replaces a raw self-relative `SECURITY_DESCRIPTOR` blob using
    /// SHA-256 deduplication and returns its 0-based `security_id`.
    pub fn register_sd(&mut self, raw_sd: Vec<u8>) -> u32 {
        let digest = sha256_hex(&raw_sd);
        if let Some(id) = self.sd_index.iter().position(|h| h == &digest) {
            return id as u32;
        }
        let id = self.sd_index.len() as u32;
        self.sd_index.push(digest.clone());
        self.sd_blobs.entry(digest).or_insert(raw_sd);
        id
    }

    /// Returns the exact raw bytes for a given 0-based `security_id`.
    #[must_use]
    pub fn get_sd(&self, security_id: u32) -> Option<&[u8]> {
        let digest = self.sd_index.get(security_id as usize)?;
        self.sd_blobs.get(digest).map(Vec::as_slice)
    }

    /// Returns all raw self-relative `SECURITY_DESCRIPTOR` blobs in `0..sd_index.len()`
    /// order, preserved byte-for-byte for WIM `SECURITYBLOCK_DISK` serialization.
    #[must_use]
    pub fn security_descriptors(&self) -> Vec<Vec<u8>> {
        self.sd_index
            .iter()
            .filter_map(|digest| self.sd_blobs.get(digest).cloned())
            .collect()
    }

    /// Stores an alternate data stream payload keyed by its SHA-1 digest.
    pub fn put_stream_blob(&mut self, sha1: [u8; 20], data: Vec<u8>) {
        self.stream_blobs
            .entry(bytes_to_hex_lower(&sha1))
            .or_insert(data);
    }

    /// Retrieves an alternate data stream payload by its SHA-1 digest.
    #[must_use]
    pub fn get_stream_blob(&self, sha1: &[u8; 20]) -> Option<&[u8]> {
        self.stream_blobs
            .get(&bytes_to_hex_lower(sha1))
            .map(Vec::as_slice)
    }

    /// Adds or replaces an entry. New entries without a `security_id` inherit their
    /// parent directory's `security_id` (`03 §3.2`).
    pub fn upsert_entry(
        &mut self,
        mut meta: EntryMeta,
        primary_sha1: [u8; 20],
        host_rel_path: Option<String>,
    ) {
        let key = norm_key(&meta.rel_path);
        meta.rel_path = meta
            .rel_path
            .replace('\\', "/")
            .trim_matches('/')
            .to_string();

        if meta.security_id.is_none() && !key.is_empty() {
            let parent_key = parent_key(&key);
            if let Some(parent) = self.entries.get(&parent_key) {
                meta.security_id = parent.meta.security_id;
            }
        }
        if meta.file_attributes == 0 && !key.is_empty() {
            meta.file_attributes = FILE_ATTR_ARCHIVE;
        }

        self.entries.insert(
            key,
            SidecarEntry {
                schema_version: SIDECAR_SCHEMA_VERSION,
                host_rel_path,
                primary_sha1,
                meta,
            },
        );
    }

    /// Updates a modified file's content hash and `last_write_time` while preserving
    /// `security_id`, `short_name`, `object_id`, `streams`, and `reparse` (`03 §3.2`).
    pub fn record_file_modification(
        &mut self,
        rel_path: &str,
        new_content: &[u8],
        write_time: FileTime,
    ) -> Result<()> {
        let key = norm_key(rel_path);
        let entry = self
            .entries
            .get_mut(&key)
            .ok_or_else(|| CrismError::file_not_found(rel_path))?;
        if (entry.meta.file_attributes & FILE_ATTR_DIRECTORY) != 0 {
            return Err(CrismError::invalid_argument(format!(
                "'{rel_path}' is a directory"
            )));
        }
        entry.primary_sha1 = if new_content.is_empty() {
            [0u8; 20]
        } else {
            sha1_bytes(new_content)
        };
        entry.meta.last_write_time = write_time;
        Ok(())
    }

    /// Removes an entry (and its subtree if a directory) and prunes singleton hardlink groups.
    pub fn delete_entry(&mut self, rel_path: &str) -> Result<usize> {
        let key = norm_key(rel_path);
        let prefix = format!("{key}/");
        let keys: Vec<String> = self
            .entries
            .keys()
            .filter(|k| *k == &key || k.starts_with(&prefix))
            .cloned()
            .collect();
        if keys.is_empty() {
            return Err(CrismError::file_not_found(rel_path));
        }
        for k in &keys {
            self.entries.remove(k);
        }
        self.prune_singleton_hardlinks();
        Ok(keys.len())
    }

    /// Atomically renames an entry (and descendants if directory).
    pub fn rename_entry(&mut self, from_rel: &str, to_rel: &str) -> Result<()> {
        let from_key = norm_key(from_rel);
        let to_clean = to_rel.replace('\\', "/").trim_matches('/').to_string();
        let to_key = norm_key(&to_clean);
        if !self.entries.contains_key(&from_key) {
            return Err(CrismError::file_not_found(from_rel));
        }
        if self.entries.contains_key(&to_key) && to_key != from_key {
            return Err(CrismError::already_exists(to_rel));
        }
        let from_prefix = format!("{from_key}/");
        let keys: Vec<String> = self
            .entries
            .keys()
            .filter(|k| *k == &from_key || k.starts_with(&from_prefix))
            .cloned()
            .collect();
        let mut moved = Vec::with_capacity(keys.len());
        for old_k in keys {
            if let Some(mut entry) = self.entries.remove(&old_k) {
                if old_k == from_key {
                    entry.meta.rel_path = to_clean.clone();
                    moved.push((to_key.clone(), entry));
                } else {
                    let rel_suffix = old_k.strip_prefix(&from_prefix).unwrap_or_default();
                    let orig_suffix = if entry.meta.rel_path.len() > from_key.len() + 1 {
                        entry.meta.rel_path[from_key.len() + 1..].to_string()
                    } else {
                        rel_suffix.to_string()
                    };
                    entry.meta.rel_path = format!("{to_clean}/{orig_suffix}");
                    moved.push((format!("{to_key}/{rel_suffix}"), entry));
                }
            }
        }
        for (k, entry) in moved {
            self.entries.insert(k, entry);
        }
        Ok(())
    }

    /// Looks up a sidecar entry by case-insensitive normalized relative path.
    #[must_use]
    pub fn get_entry(&self, rel_path: &str) -> Option<&SidecarEntry> {
        self.entries.get(&norm_key(rel_path))
    }

    /// Iterates over all stored entries in deterministic sorted order.
    pub fn entries(&self) -> impl Iterator<Item = &SidecarEntry> {
        self.entries.values()
    }

    /// Atomically persists `.crism-meta/` (`entries.jsonl`, `sd/`, `streams/`).
    pub fn save(&self) -> Result<()> {
        let meta_dir = self.meta_dir();
        let sd_dir = meta_dir.join(SD_SUBDIR);
        let streams_dir = meta_dir.join(STREAMS_SUBDIR);
        fs::create_dir_all(&sd_dir)?;
        fs::create_dir_all(&streams_dir)?;

        // Write deduplicated raw security descriptor blobs.
        for (hash, blob) in &self.sd_blobs {
            let path = sd_dir.join(format!("{hash}.bin"));
            if !path.exists() {
                atomic_write(&path, blob)?;
            }
        }

        // Write SD index mapping.
        let sd_manifest: Vec<SdManifestRecord> = self
            .sd_index
            .iter()
            .enumerate()
            .map(|(i, h)| SdManifestRecord {
                id: i as u32,
                sha256: h.clone(),
            })
            .collect();
        let sd_json = serde_json::to_vec_pretty(&sd_manifest).map_err(|err| {
            CrismError::invalid_data("sidecar", format!("SD index serialize error: {err}"))
        })?;
        atomic_write(&meta_dir.join("sd_index.json"), &sd_json)?;

        // Write ADS payloads.
        for (hash, blob) in &self.stream_blobs {
            let path = streams_dir.join(format!("{hash}.bin"));
            if !path.exists() {
                atomic_write(&path, blob)?;
            }
        }

        // Write deterministic JSONL entries index.
        let mut jsonl = Vec::new();
        for entry in self.entries.values() {
            let line = serde_json::to_vec(entry).map_err(|err| {
                CrismError::invalid_data("sidecar", format!("entry serialize error: {err}"))
            })?;
            jsonl.extend_from_slice(&line);
            jsonl.push(b'\n');
        }
        atomic_write(&meta_dir.join(ENTRIES_FILE_NAME), &jsonl)?;

        Ok(())
    }

    /// Loads an existing `.crism-meta/` store from `root_dir`.
    pub fn load(root_dir: impl Into<PathBuf>) -> Result<Self> {
        let root_dir = root_dir.into();
        let meta_dir = root_dir.join(SIDECAR_DIR_NAME);
        let entries_path = meta_dir.join(ENTRIES_FILE_NAME);
        if !entries_path.exists() {
            return Err(CrismError::file_not_found(entries_path.display()));
        }

        let mut store = Self::new(root_dir);

        // Load SD index and raw blobs.
        let sd_index_path = meta_dir.join("sd_index.json");
        if sd_index_path.exists() {
            let raw_idx = fs::read(&sd_index_path)?;
            let mut records: Vec<SdManifestRecord> =
                serde_json::from_slice(&raw_idx).map_err(|err| {
                    CrismError::invalid_data("sidecar", format!("SD index parse error: {err}"))
                })?;
            records.sort_by_key(|r| r.id);
            let sd_dir = meta_dir.join(SD_SUBDIR);
            for rec in records {
                if (rec.id as usize) != store.sd_index.len() {
                    return Err(CrismError::invalid_data(
                        sd_index_path.display(),
                        format!(
                            "non-contiguous SD index id {} (expected {})",
                            rec.id,
                            store.sd_index.len()
                        ),
                    ));
                }
                let blob_path = sd_dir.join(format!("{}.bin", rec.sha256));
                if !blob_path.exists() {
                    return Err(CrismError::file_not_found(blob_path.display()));
                }
                let blob = fs::read(&blob_path)?;
                let actual = sha256_hex(&blob);
                if actual != rec.sha256 {
                    return Err(CrismError::invalid_data(
                        blob_path.display(),
                        format!(
                            "SD blob SHA-256 mismatch: expected {}, got {actual}",
                            rec.sha256
                        ),
                    ));
                }
                store.sd_index.push(rec.sha256.clone());
                store.sd_blobs.insert(rec.sha256, blob);
            }
        }

        // Load entries JSONL.
        let content = fs::read_to_string(&entries_path)?;
        let streams_dir = meta_dir.join(STREAMS_SUBDIR);
        for (line_no, line) in content.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let entry: SidecarEntry = serde_json::from_str(line).map_err(|err| {
                CrismError::invalid_data(
                    entries_path.display(),
                    format!("JSONL parse error on line {}: {err}", line_no + 1),
                )
            })?;
            if entry.schema_version != SIDECAR_SCHEMA_VERSION {
                return Err(CrismError::bad_format(
                    entries_path.display(),
                    format!(
                        "unsupported sidecar schema_version {}; expected {SIDECAR_SCHEMA_VERSION}",
                        entry.schema_version
                    ),
                ));
            }
            for s in &entry.meta.streams {
                let hex = bytes_to_hex_lower(&s.sha1);
                let spath = streams_dir.join(format!("{hex}.bin"));
                if spath.exists() {
                    let sblob = fs::read(&spath)?;
                    store.stream_blobs.entry(hex).or_insert(sblob);
                }
            }
            store.entries.insert(norm_key(&entry.meta.rel_path), entry);
        }

        Ok(store)
    }

    fn prune_singleton_hardlinks(&mut self) {
        let mut counts: BTreeMap<u64, usize> = BTreeMap::new();
        for entry in self.entries.values() {
            if let Some(g) = entry.meta.hardlink_group {
                *counts.entry(g).or_insert(0) += 1;
            }
        }
        for entry in self.entries.values_mut() {
            if let Some(g) = entry.meta.hardlink_group {
                if counts.get(&g).copied().unwrap_or(0) <= 1 {
                    entry.meta.hardlink_group = None;
                }
            }
        }
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    bytes_to_hex_lower(&h.finalize())
}

fn norm_key(rel: &str) -> String {
    rel.replace('\\', "/")
        .trim_matches('/')
        .to_ascii_lowercase()
}

fn parent_key(key: &str) -> String {
    match key.rsplit_once('/') {
        Some((p, _)) => p.to_string(),
        None => String::new(),
    }
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let fname = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "meta.bin".to_string());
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

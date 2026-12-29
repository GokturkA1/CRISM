//! Reusable verification harness for synthetic golden test vectors defined in
//! `specs_26H2/vectors/manifest.json`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{CrismError, Result};

/// Expected manifest schema version.
pub const MANIFEST_SCHEMA_VERSION: u32 = 1;
/// Manifest filename located inside the vectors directory.
pub const MANIFEST_FILE_NAME: &str = "manifest.json";

/// Deserialized root structure of `vectors/manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VectorManifest {
    /// Schema revision (must be `1`).
    pub schema_version: u32,
    /// Human-readable description of the synthetic vector pack.
    pub description: String,
    /// Ordered list of vector entries.
    pub vectors: Vec<VectorEntry>,
}

/// Raw entry inside [`VectorManifest::vectors`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VectorEntry {
    /// Unique vector name.
    pub name: String,
    /// Format identifier (e.g. `xpress_plain`, `lzx_15_32k`, `msdelta_pa30`).
    pub format: String,
    /// Format-specific metadata parameters.
    #[serde(default)]
    pub params: serde_json::Value,

    /// Codec pair raw filename.
    pub raw_file: Option<String>,
    /// Codec pair raw size in bytes.
    pub raw_size: Option<u64>,
    /// Codec pair raw SHA-256 hex digest.
    pub raw_sha256: Option<String>,
    /// Codec pair compressed filename.
    pub comp_file: Option<String>,
    /// Codec pair compressed size in bytes.
    pub comp_size: Option<u64>,
    /// Codec pair compressed SHA-256 hex digest.
    pub comp_sha256: Option<String>,

    /// Delta triple source filename.
    pub source_file: Option<String>,
    /// Delta triple source size in bytes.
    pub source_size: Option<u64>,
    /// Delta triple source SHA-256 hex digest.
    pub source_sha256: Option<String>,
    /// Delta triple target filename.
    pub target_file: Option<String>,
    /// Delta triple target size in bytes.
    pub target_size: Option<u64>,
    /// Delta triple target SHA-256 hex digest.
    pub target_sha256: Option<String>,
    /// Delta triple patch filename.
    pub delta_file: Option<String>,
    /// Delta triple patch size in bytes.
    pub delta_size: Option<u64>,
    /// Delta triple patch SHA-256 hex digest.
    pub delta_sha256: Option<String>,

    /// Single-file vector filename (e.g. `sample.wim`).
    pub file: Option<String>,
    /// Single-file vector size in bytes.
    pub size: Option<u64>,
    /// Single-file vector SHA-256 hex digest.
    pub sha256: Option<String>,
}

/// Role of a binary file referenced by a vector entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VectorFileRole {
    /// Uncompressed input/output payload for codec vectors.
    Raw,
    /// Compressed payload for codec vectors.
    Compressed,
    /// Baseline source input for delta vectors.
    Source,
    /// Expected output target for delta vectors.
    Target,
    /// Delta stream file for delta vectors.
    Delta,
    /// Single-file container fixture (e.g. WIM).
    Container,
}

/// Validated file reference extracted from a [`VectorEntry`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VectorFileRef {
    /// Logical role within its parent vector.
    pub role: VectorFileRole,
    /// Single-segment filename relative to the vectors directory.
    pub file_name: String,
    /// Expected byte length.
    pub size: u64,
    /// Expected SHA-256 digest in lowercase hex.
    pub sha256: String,
}

impl VectorEntry {
    /// Validates and returns the concrete list of files referenced by this vector.
    pub fn file_refs(&self) -> Result<Vec<VectorFileRef>> {
        let has_codec = self.raw_file.is_some()
            || self.raw_size.is_some()
            || self.raw_sha256.is_some()
            || self.comp_file.is_some()
            || self.comp_size.is_some()
            || self.comp_sha256.is_some();
        let has_delta = self.source_file.is_some()
            || self.source_size.is_some()
            || self.source_sha256.is_some()
            || self.target_file.is_some()
            || self.target_size.is_some()
            || self.target_sha256.is_some()
            || self.delta_file.is_some()
            || self.delta_size.is_some()
            || self.delta_sha256.is_some();
        let has_single = self.file.is_some() || self.size.is_some() || self.sha256.is_some();

        let kinds_present =
            usize::from(has_codec) + usize::from(has_delta) + usize::from(has_single);
        if kinds_present != 1 {
            return Err(CrismError::invalid_data(
                &self.name,
                format!("expected exactly one vector file shape (codec/delta/single), found {kinds_present}"),
            ));
        }

        if has_codec {
            return Ok(vec![
                build_ref(
                    &self.name,
                    VectorFileRole::Raw,
                    &self.raw_file,
                    self.raw_size,
                    &self.raw_sha256,
                )?,
                build_ref(
                    &self.name,
                    VectorFileRole::Compressed,
                    &self.comp_file,
                    self.comp_size,
                    &self.comp_sha256,
                )?,
            ]);
        }

        if has_delta {
            return Ok(vec![
                build_ref(
                    &self.name,
                    VectorFileRole::Source,
                    &self.source_file,
                    self.source_size,
                    &self.source_sha256,
                )?,
                build_ref(
                    &self.name,
                    VectorFileRole::Target,
                    &self.target_file,
                    self.target_size,
                    &self.target_sha256,
                )?,
                build_ref(
                    &self.name,
                    VectorFileRole::Delta,
                    &self.delta_file,
                    self.delta_size,
                    &self.delta_sha256,
                )?,
            ]);
        }

        Ok(vec![build_ref(
            &self.name,
            VectorFileRole::Container,
            &self.file,
            self.size,
            &self.sha256,
        )?])
    }
}

/// Summary returned by [`verify_manifest_dir`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationReport {
    /// Manifest schema version.
    pub schema_version: u32,
    /// Number of vectors defined in `manifest.json`.
    pub vector_count: usize,
    /// Number of unique binary vector files verified (after deduplicating shared files).
    pub unique_binary_count: usize,
    /// Total file count in the vectors directory including `manifest.json`.
    pub total_file_count: usize,
    /// Total bytes across all unique verified binary files.
    pub total_binary_bytes: u64,
    /// Parsed vector entries for downstream reuse by codec/container/CLI tests.
    pub vectors: Vec<VectorEntry>,
}

/// Loads and parses `manifest.json` from `vectors_dir`.
pub fn load_manifest(vectors_dir: &Path) -> Result<VectorManifest> {
    let manifest_path = vectors_dir.join(MANIFEST_FILE_NAME);
    if !manifest_path.exists() {
        return Err(CrismError::file_not_found(manifest_path.display()));
    }
    let content = fs::read_to_string(&manifest_path)?;
    let manifest: VectorManifest = serde_json::from_str(&content).map_err(|err| {
        CrismError::invalid_data(manifest_path.display(), format!("JSON parse error: {err}"))
            .with_source(err)
    })?;
    if manifest.schema_version != MANIFEST_SCHEMA_VERSION {
        return Err(CrismError::bad_format(
            manifest_path.display(),
            format!(
                "unsupported manifest schema_version {}; expected {MANIFEST_SCHEMA_VERSION}",
                manifest.schema_version
            ),
        ));
    }
    Ok(manifest)
}

/// Verifies `manifest.json` and every unique binary file inside `vectors_dir`.
///
/// Checks performed:
/// - `manifest.json` exists, parses cleanly, and uses schema version `1`.
/// - Every vector entry has a unique name and a complete file reference shape.
/// - Shared filenames (such as `pa30_sample.source.bin` / `.target.bin`) are
///   deduplicated while asserting their declared size and SHA-256 agree.
/// - Every unique file exists inside `vectors_dir` with exact byte length and
///   SHA-256 digest.
/// - No unexpected stray files exist in `vectors_dir`.
pub fn verify_manifest_dir(vectors_dir: &Path) -> Result<VerificationReport> {
    let manifest = load_manifest(vectors_dir)?;
    let mut seen_names = BTreeSet::<String>::new();
    let mut unique_files = BTreeMap::<String, (u64, String)>::new();

    for entry in &manifest.vectors {
        if !seen_names.insert(entry.name.clone()) {
            return Err(CrismError::invalid_data(
                MANIFEST_FILE_NAME,
                format!("duplicate vector name '{}'", entry.name),
            ));
        }

        for file_ref in entry.file_refs()? {
            if let Some((prev_size, prev_sha)) = unique_files.get(&file_ref.file_name) {
                if *prev_size != file_ref.size || *prev_sha != file_ref.sha256 {
                    return Err(CrismError::invalid_data(
                        &file_ref.file_name,
                        format!(
                            "conflicting metadata across vector references (expected {prev_size} B / {prev_sha}, got {} B / {})",
                            file_ref.size, file_ref.sha256
                        ),
                    ));
                }
            } else {
                unique_files.insert(file_ref.file_name, (file_ref.size, file_ref.sha256));
            }
        }
    }

    let mut total_binary_bytes: u64 = 0;
    for (file_name, (expected_size, expected_sha256)) in &unique_files {
        let full_path = vectors_dir.join(file_name);
        if !full_path.exists() {
            return Err(CrismError::file_not_found(full_path.display()));
        }
        let (actual_size, actual_sha256) = sha256_file(&full_path)?;
        if actual_size != *expected_size {
            return Err(CrismError::invalid_data(
                file_name,
                format!("size mismatch: expected {expected_size} B, got {actual_size} B"),
            ));
        }
        if actual_sha256 != *expected_sha256 {
            return Err(CrismError::invalid_data(
                file_name,
                format!("SHA-256 mismatch: expected {expected_sha256}, got {actual_sha256}"),
            ));
        }
        total_binary_bytes = total_binary_bytes
            .checked_add(actual_size)
            .ok_or_else(|| CrismError::invalid_data(MANIFEST_FILE_NAME, "total size overflow"))?;
    }

    let mut actual_file_count: usize = 0;
    for dir_entry in fs::read_dir(vectors_dir)? {
        let dir_entry = dir_entry?;
        let file_type = dir_entry.file_type()?;
        if !file_type.is_file() {
            return Err(CrismError::invalid_data(
                dir_entry.path().display(),
                "unexpected non-file entry inside vectors directory",
            ));
        }
        let name = dir_entry.file_name().to_string_lossy().into_owned();
        if name != MANIFEST_FILE_NAME && !unique_files.contains_key(&name) {
            return Err(CrismError::invalid_data(
                name,
                "unreferenced stray file present in vectors directory",
            ));
        }
        actual_file_count = actual_file_count.saturating_add(1);
    }

    let unique_binary_count = unique_files.len();
    let expected_total_files = unique_binary_count.saturating_add(1);
    if actual_file_count != expected_total_files {
        return Err(CrismError::invalid_data(
            MANIFEST_FILE_NAME,
            format!(
                "file count mismatch: expected {expected_total_files} ({unique_binary_count} binary + {MANIFEST_FILE_NAME}), found {actual_file_count}"
            ),
        ));
    }

    Ok(VerificationReport {
        schema_version: manifest.schema_version,
        vector_count: manifest.vectors.len(),
        unique_binary_count,
        total_file_count: actual_file_count,
        total_binary_bytes,
        vectors: manifest.vectors,
    })
}

/// Computes the byte length and lowercase hex SHA-256 digest of a file.
pub fn sha256_file(path: &Path) -> Result<(u64, String)> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 16 * 1024];
    let mut total: u64 = 0;

    loop {
        let read = file.read(&mut buf)?;
        if read == 0 {
            break;
        }
        let chunk = buf
            .get(..read)
            .ok_or_else(|| CrismError::invalid_data(path.display(), "read length out of bounds"))?;
        hasher.update(chunk);
        total = total
            .checked_add(read as u64)
            .ok_or_else(|| CrismError::invalid_data(path.display(), "file length overflow"))?;
    }

    Ok((total, bytes_to_hex_lower(&hasher.finalize())))
}

/// Formats arbitrary bytes as lowercase hexadecimal.
#[must_use]
pub fn bytes_to_hex_lower(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &b in bytes {
        out.push(char::from(LUT[(b >> 4) as usize]));
        out.push(char::from(LUT[(b & 0x0F) as usize]));
    }
    out
}

fn build_ref(
    vector_name: &str,
    role: VectorFileRole,
    file_name: &Option<String>,
    size: Option<u64>,
    sha256: &Option<String>,
) -> Result<VectorFileRef> {
    let (Some(name), Some(sz), Some(digest)) = (file_name, size, sha256) else {
        return Err(CrismError::invalid_data(
            vector_name,
            format!("incomplete metadata for role {role:?}"),
        ));
    };

    if name.is_empty() || name.contains('/') || name.contains('\\') || name == ".." || name == "." {
        return Err(CrismError::invalid_data(
            vector_name,
            format!("unsafe or invalid vector filename '{name}'"),
        ));
    }

    let normalized = digest.to_ascii_lowercase();
    if normalized.len() != 64 || !normalized.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CrismError::invalid_data(
            vector_name,
            format!("invalid SHA-256 hex digest for '{name}'"),
        ));
    }

    Ok(VectorFileRef {
        role,
        file_name: name.clone(),
        size: sz,
        sha256: normalized,
    })
}

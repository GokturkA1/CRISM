//! Core cross-crate trait contracts decoupling I/O, signature verification,
//! filesystem/NTFS backends, mount providers, offline registry hives,
//! user-supplied encrypted stream adapters, and block devices.

use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::{CrismError, Result};
use crate::primitives::{FileTime, Guid, ReadSeek, VerifyStatus};

/// Extension hook for catalog/package signature verification.
///
/// Cryptographic signature chain verification is intentionally outside the
/// default `crism` scope; consumers may inject their own verifier.
pub trait SignatureVerifier: Send + Sync {
    /// Inspects an FFU catalog payload and its associated SHA-256 hash table.
    fn verify_ffu_catalog(&self, catalog: &[u8], hash_table: &[u8]) -> Result<VerifyStatus>;

    /// Inspects a driver `.cat` file associated with an `.inf` package.
    fn verify_driver_catalog(&self, cat_bytes: &[u8], inf_path: &Path) -> Result<VerifyStatus>;

    /// Inspects a package archive or provisioning artifact signature.
    fn verify_package_signature(&self, pkg_path: &Path) -> Result<VerifyStatus>;
}

/// Default no-op verifier that skips signature verification and reports
/// [`VerifyStatus::Unverified`].
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopSignatureVerifier;

impl SignatureVerifier for NoopSignatureVerifier {
    fn verify_ffu_catalog(&self, _catalog: &[u8], _hash_table: &[u8]) -> Result<VerifyStatus> {
        Ok(VerifyStatus::Unverified)
    }

    fn verify_driver_catalog(&self, _cat_bytes: &[u8], _inf_path: &Path) -> Result<VerifyStatus> {
        Ok(VerifyStatus::Unverified)
    }

    fn verify_package_signature(&self, _pkg_path: &Path) -> Result<VerifyStatus> {
        Ok(VerifyStatus::Unverified)
    }
}

/// Windows reparse point payload carried in WIM metadata and sidecar records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReparseData {
    /// `IO_REPARSE_TAG_*` value.
    pub tag: u32,
    /// Reserved upper 32-bit field stored alongside the reparse tag in WIM entries.
    pub reserved: u32,
    /// Raw reparse buffer payload (excluding tag header).
    pub payload: Vec<u8>,
}

/// NTFS alternate data stream (ADS) descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AltStream {
    /// Stream name without leading colon.
    pub name: String,
    /// SHA-1 digest of the uncompressed stream contents.
    pub sha1: [u8; 20],
    /// Uncompressed stream byte length.
    pub size: u64,
}

/// Packed NTFS extended attribute (EA) / tagged metadata item 2 entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtendedAttr {
    /// ASCII attribute name (without trailing NUL).
    pub name: String,
    /// NTFS EA flags byte.
    pub flags: u8,
    /// Raw attribute value bytes.
    pub value: Vec<u8>,
}

/// Hint for applying Windows Overlay Filter (WOF) external backing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct WofHint {
    /// `WOF_PROVIDER_WIM` (`1`) or `WOF_PROVIDER_FILE` (`2`).
    pub provider: u32,
    /// Compression algorithm code (for CompactOS: `0`=XPRESS4K, `1`=LZX, `2`=XPRESS8K, `3`=XPRESS16K).
    pub algorithm: u32,
}

/// Normalized NTFS metadata attached to a directory or file entry.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct EntryMeta {
    /// Original relative path using `/` separators (root is `""`).
    pub rel_path: String,
    /// Optional per-directory case sensitivity flag (`DIRENTRY` tag 4).
    pub case_sensitive_dir: Option<bool>,
    /// Windows `FILE_ATTRIBUTE_*` bitmask.
    pub file_attributes: u32,
    /// Creation timestamp (`FILETIME`).
    pub creation_time: FileTime,
    /// Last access timestamp (`FILETIME`).
    pub last_access_time: FileTime,
    /// Last write timestamp (`FILETIME`).
    pub last_write_time: FileTime,
    /// Optional DOS 8.3 short name.
    pub short_name: Option<String>,
    /// Optional index into the security descriptor table.
    pub security_id: Option<u32>,
    /// Optional hardlink group identifier (mutually excluded with reparse).
    pub hardlink_group: Option<u64>,
    /// Optional NTFS Object ID buffer (`DIRENTRY` tag 1, exact 64 bytes).
    #[serde(default, with = "opt_array_64")]
    pub object_id: Option<[u8; 64]>,
    /// Optional reparse point payload.
    pub reparse: Option<ReparseData>,
    /// Alternate data streams attached to this entry.
    pub streams: Vec<AltStream>,
    /// Extended attributes attached to this entry.
    pub eas: Vec<ExtendedAttr>,
    /// Optional WOF / CompactOS backing hint.
    pub wof_hint: Option<WofHint>,
}

mod opt_array_64 {
    use serde::{de, Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(value: &Option<[u8; 64]>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match value {
            Some(bytes) => serializer.serialize_some(bytes.as_slice()),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<[u8; 64]>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let opt = Option::<Vec<u8>>::deserialize(deserializer)?;
        match opt {
            None => Ok(None),
            Some(vec) => {
                let len = vec.len();
                let arr: [u8; 64] = vec
                    .try_into()
                    .map_err(|_| de::Error::invalid_length(len, &"exactly 64 bytes"))?;
                Ok(Some(arr))
            }
        }
    }
}

/// Target-agnostic filesystem backend for applying or persisting NTFS entries.
///
/// Implementations must apply security descriptors post-order (leaves to root)
/// via [`FsBackend::apply_security`] so restrictive parent ACLs never block
/// child creation.
pub trait FsBackend: Send + Sync {
    /// Creates a directory without yet applying restrictive DACL/SACL or read-only flags.
    fn create_dir(&mut self, rel_path: &str, meta: &EntryMeta) -> Result<()>;

    /// Writes the primary data stream of a file.
    fn write_file(&mut self, rel_path: &str, data: &mut dyn Read, meta: &EntryMeta) -> Result<()>;

    /// Writes an alternate data stream (`:<stream_name>`).
    fn write_alt_stream(
        &mut self,
        rel_path: &str,
        stream_name: &str,
        data: &mut dyn Read,
    ) -> Result<()>;

    /// Creates a hardlink from `rel_path` pointing to an already written `target_rel_path`.
    fn create_hardlink(&mut self, rel_path: &str, target_rel_path: &str) -> Result<()>;

    /// Attaches a reparse point payload to `rel_path`.
    fn set_reparse(&mut self, rel_path: &str, reparse: &ReparseData) -> Result<()>;

    /// Sets a 64-byte NTFS Object ID buffer (`FILE_OBJECTID_BUFFER`).
    fn set_object_id(&mut self, rel_path: &str, id: &[u8; 64]) -> Result<()>;

    /// Applies NTFS extended attributes.
    fn set_eas(&mut self, rel_path: &str, eas: &[ExtendedAttr]) -> Result<()>;

    /// Sets a DOS 8.3 short name where supported by the target filesystem.
    fn set_short_name(&mut self, rel_path: &str, short_name: &str) -> Result<()>;

    /// Applies a raw self-relative Windows `SECURITY_DESCRIPTOR` (called post-order!).
    fn apply_security(&mut self, rel_path: &str, sd: &[u8]) -> Result<()>;

    /// Applies WOF/CompactOS external backing hints where supported.
    fn set_wof_backing(&mut self, rel_path: &str, hint: &WofHint) -> Result<()>;
}

/// Opaque handle identifying an opened image source passed to mount backends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageHandle {
    /// Path to the backing WIM/SWM/ESD file.
    pub source_path: PathBuf,
    /// 1-based image index within the container.
    pub image_index: u32,
}

/// Unique identifier for an active or stale mount session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct MountId(pub Guid);

/// Lifecycle states of a mount point.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MountState {
    /// Not mounted.
    Unmounted,
    /// Transitioning into mounted state.
    Mounting,
    /// Mounted read-only.
    MountedRo,
    /// Mounted read-write via CoW upper layer.
    MountedRw,
    /// Atomically committing changes back into the source image.
    Committing,
    /// Unmounting and releasing resources.
    Unmounting,
    /// Mount failed and may require cleanup.
    Failed,
}

/// Options controlling how an image is mounted.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MountOptions {
    /// Mount read-only (disables mutations and commit).
    pub read_only: bool,
    /// Verify container integrity before mounting.
    pub check_integrity: bool,
    /// Optional LRU cache size in bytes for solid ESD chunks (default configured by backend).
    pub solid_cache_bytes: Option<usize>,
    /// Optional scratch directory for CoW upperdir staging.
    pub scratch_dir: Option<PathBuf>,
}

/// Persistent status entry describing a mount session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MountRecord {
    /// Unique mount session ID.
    pub id: MountId,
    /// Backing image path.
    pub source_path: PathBuf,
    /// 1-based image index.
    pub image_index: u32,
    /// Target mount directory.
    pub mount_dir: PathBuf,
    /// Whether the session is read-only.
    pub read_only: bool,
    /// Current state of the mount point.
    pub state: MountState,
}

/// Cross-platform user-space mount lifecycle abstraction.
pub trait MountBackend: Send + Sync {
    /// Mounts an image at `mount_dir`.
    fn mount(
        &mut self,
        source: &ImageHandle,
        mount_dir: &Path,
        opts: &MountOptions,
    ) -> Result<MountId>;

    /// Unmounts `mount_dir`, optionally committing changes (or appending a new image index).
    fn unmount(&mut self, mount_dir: &Path, commit: bool, append: bool) -> Result<()>;

    /// Enumerates known mount records.
    fn list_mounts(&self) -> Result<Vec<MountRecord>>;

    /// Cleans up stale or failed mount registrations and returns their IDs.
    fn cleanup(&mut self) -> Result<Vec<MountId>>;
}

/// Logical offline registry hives handled by `crism`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum HiveName {
    /// `\Windows\System32\config\SOFTWARE`
    Software,
    /// `\Windows\System32\config\SYSTEM`
    System,
    /// `\Windows\System32\config\COMPONENTS`
    Components,
    /// `\Windows\System32\config\DRIVERS`
    Drivers,
    /// `\Windows\System32\config\DEFAULT`
    Default,
    /// `\Users\Default\NTUSER.DAT`
    NtUserDefault,
}

/// Opaque handle representing an opened registry hive within a [`HiveStore`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HiveHandle(pub u64);

/// Typed registry value representation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RegValue {
    /// `REG_NONE` (0).
    None,
    /// `REG_SZ` (1).
    String(String),
    /// `REG_EXPAND_SZ` (2).
    ExpandString(String),
    /// `REG_BINARY` (3).
    Binary(Vec<u8>),
    /// `REG_DWORD` (4).
    Dword(u32),
    /// `REG_MULTI_SZ` (7).
    MultiString(Vec<String>),
    /// `REG_QWORD` (11).
    Qword(u64),
    /// Preserved raw registry value type for unknown or pass-through types.
    Raw {
        /// Original Windows `REG_*` type identifier.
        reg_type: u32,
        /// Raw value payload bytes.
        data: Vec<u8>,
    },
}

/// Offline registry hive abstraction with atomic transaction semantics.
pub trait HiveStore: Send + Sync {
    /// Opens the requested logical hive and returns a session handle.
    fn open_hive(&mut self, name: HiveName) -> Result<HiveHandle>;

    /// Reads a value from `key` (returns `Ok(None)` when absent).
    fn get_value(&self, h: HiveHandle, key: &str, name: &str) -> Result<Option<RegValue>>;

    /// Sets or replaces a value under `key` (creating the key if required by implementation).
    fn set_value(&mut self, h: HiveHandle, key: &str, name: &str, val: RegValue) -> Result<()>;

    /// Deletes a single value under `key`.
    fn delete_value(&mut self, h: HiveHandle, key: &str, name: &str) -> Result<()>;

    /// Creates `key` (and missing parent keys) if it does not already exist.
    fn create_key(&mut self, h: HiveHandle, key: &str) -> Result<()>;

    /// Deletes `key` (and its subtree).
    fn delete_key(&mut self, h: HiveHandle, key: &str) -> Result<()>;

    /// Assigns a raw self-relative Windows `SECURITY_DESCRIPTOR` to `key`.
    fn set_key_security(&mut self, h: HiveHandle, key: &str, sd: &[u8]) -> Result<()>;

    /// Lists immediate subkey names under `key`.
    fn enum_keys(&self, h: HiveHandle, key: &str) -> Result<Vec<String>>;

    /// Lists value names under `key`.
    fn enum_values(&self, h: HiveHandle, key: &str) -> Result<Vec<String>>;

    /// Atomically commits all pending hive mutations (backup + sequence/checksum + rename).
    fn commit_all(&mut self) -> Result<()>;

    /// Discards or restores all pending/failed hive mutations from backup.
    fn rollback_all(&mut self) -> Result<()>;
}

/// User-selected cipher algorithm for [`EncryptedStreamProvider`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CipherAlgorithm {
    /// AES-256 in CBC mode.
    Aes256Cbc,
    /// AES-256 in CTR mode.
    Aes256Ctr,
    /// User-defined algorithm identifier.
    Custom(String),
}

/// Caller-supplied parameters for opening an encrypted stream.
///
/// Key and IV buffers are automatically zeroized on drop and redacted from
/// `Debug` output so secrets never leak into logs. `crism` contains no embedded
/// keys or DRM bypass logic.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct EncryptedStreamParams {
    /// Selected cipher algorithm.
    #[zeroize(skip)]
    pub algorithm: CipherAlgorithm,
    /// User-supplied decryption key bytes (zeroized on drop).
    pub key: Vec<u8>,
    /// Optional IV or nonce bytes (zeroized on drop).
    pub iv_or_nonce: Option<Vec<u8>>,
    /// Byte offset where the encrypted payload begins.
    #[zeroize(skip)]
    pub header_offset: u64,
}

impl fmt::Debug for EncryptedStreamParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedStreamParams")
            .field("algorithm", &self.algorithm)
            .field("key", &"<redacted>")
            .field(
                "iv_or_nonce",
                &self.iv_or_nonce.as_ref().map(|_| "<redacted>"),
            )
            .field("header_offset", &self.header_offset)
            .finish()
    }
}

/// Abstract stream wrapper for user-keyed encrypted archives.
///
/// No embedded key material or DRM circumvention exists in `crism`.
pub trait EncryptedStreamProvider: Send + Sync {
    /// Wraps `src` using caller-provided `params` and returns a decrypted seekable reader.
    fn open(
        &self,
        src: Box<dyn ReadSeek>,
        params: &EncryptedStreamParams,
    ) -> Result<Box<dyn ReadSeek>>;
}

/// Default provider used when no user-supplied decryption provider is configured.
#[derive(Debug, Default, Clone, Copy)]
pub struct UnconfiguredEncryptedStreamProvider;

impl EncryptedStreamProvider for UnconfiguredEncryptedStreamProvider {
    fn open(
        &self,
        _src: Box<dyn ReadSeek>,
        _params: &EncryptedStreamParams,
    ) -> Result<Box<dyn ReadSeek>> {
        Err(CrismError::unsupported(
            "no user-supplied EncryptedStreamProvider configured",
        ))
    }
}

/// Sector- or block-aligned random-access storage abstraction shared by FFU and VHD/VHDX.
pub trait BlockDevice: Send + Sync {
    /// Logical sector size in bytes (typically `512` or `4096`).
    fn sector_size(&self) -> u32;

    /// Total capacity of the device in bytes.
    fn len_bytes(&self) -> u64;

    /// Returns `true` when capacity is zero bytes.
    fn is_empty(&self) -> bool {
        self.len_bytes() == 0
    }

    /// Reads exactly `buf.len()` bytes starting at byte offset `offset`.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()>;

    /// Writes `buf` starting at byte offset `offset`.
    fn write_at(&mut self, offset: u64, buf: &[u8]) -> Result<()>;

    /// Flushes any buffered writes to durable storage.
    fn flush(&mut self) -> Result<()>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn noop_signature_verifier_reports_unverified() -> Result<()> {
        let verifier = NoopSignatureVerifier;
        assert_eq!(
            verifier.verify_ffu_catalog(&[], &[])?,
            VerifyStatus::Unverified
        );
        assert_eq!(
            verifier.verify_driver_catalog(&[], Path::new("test.inf"))?,
            VerifyStatus::Unverified
        );
        assert_eq!(
            verifier.verify_package_signature(Path::new("test.ppkg"))?,
            VerifyStatus::Unverified
        );
        Ok(())
    }

    #[test]
    fn encrypted_stream_params_redacts_secrets_in_debug() {
        let params = EncryptedStreamParams {
            algorithm: CipherAlgorithm::Aes256Ctr,
            key: vec![0xAA; 32],
            iv_or_nonce: Some(vec![0xBB; 16]),
            header_offset: 64,
        };
        let rendered = format!("{params:?}");
        assert!(rendered.contains("<redacted>"));
        assert!(!rendered.contains("170"));
        assert!(!rendered.contains("187"));
    }

    #[test]
    fn unconfigured_encrypted_provider_returns_unsupported() {
        let provider = UnconfiguredEncryptedStreamProvider;
        let params = EncryptedStreamParams {
            algorithm: CipherAlgorithm::Aes256Cbc,
            key: vec![0u8; 32],
            iv_or_nonce: None,
            header_offset: 0,
        };
        let res = provider.open(Box::new(std::io::Cursor::new(Vec::<u8>::new())), &params);
        assert!(res.is_err());
        if let Err(err) = res {
            assert_eq!(err.category(), crate::ErrorCategory::Unsupported);
            assert_eq!(err.dism_exit_code(), 50);
        }
    }

    #[test]
    fn entry_meta_object_id_serde_roundtrip() -> std::result::Result<(), serde_json::Error> {
        let meta = EntryMeta {
            rel_path: "a/b.txt".to_string(),
            object_id: Some([0x5A; 64]),
            ..EntryMeta::default()
        };
        let json = serde_json::to_string(&meta)?;
        let decoded: EntryMeta = serde_json::from_str(&json)?;
        assert_eq!(decoded.object_id, Some([0x5A; 64]));

        let bad_json = r#"{"rel_path":"a","case_sensitive_dir":null,"file_attributes":0,"creation_time":0,"last_access_time":0,"last_write_time":0,"short_name":null,"security_id":null,"hardlink_group":null,"object_id":[1,2,3],"reparse":null,"streams":[],"eas":[],"wof_hint":null}"#;
        assert!(serde_json::from_str::<EntryMeta>(bad_json).is_err());
        Ok(())
    }
}

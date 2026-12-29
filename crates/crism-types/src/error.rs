//! Structured error taxonomy, original `crism` message templates, and
//! DISM-compatible / collision-free POSIX exit code mappings.

use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Convenience result alias used across `crism` crates.
pub type Result<T> = std::result::Result<T, CrismError>;

/// Sub-HRESULT emitted for a missing feature in an offline image.
pub const HRESULT_FEATURE_NOT_FOUND: u32 = 0x800F_080C;
/// Sub-HRESULT emitted when feature dependencies form a cycle.
pub const HRESULT_CYCLIC_DEPENDENCY: u32 = 0x800F_081F;

/// High-level error and completion categories aligned with `crism` exit codes.
///
/// Two explicit exit-code mappings are provided:
/// - [`ErrorCategory::dism_exit_code`] returns the full `u32` DISM-compatible
///   code used for Windows process exits and `--output-format json` reports on
///   all platforms.
/// - [`ErrorCategory::posix_exit_code`] returns a collision-free `u8` code in
///   `0..=117` (staying clear of POSIX reserved signal/shell codes `126..=255`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCategory {
    /// Operation completed successfully.
    Success,
    /// Action staged in `pending.xml` for execution on first boot.
    SuccessPendingReboot,
    /// Image, INF, driver, split part, or target path was not found.
    FileNotFound,
    /// Permission denied or target is read-only.
    AccessDenied,
    /// Unrecognized magic bytes, unsupported version, or malformed header.
    BadFormat,
    /// Bounds overflow, hash/CRC mismatch, or lookup table inconsistency.
    InvalidData,
    /// Operation or format is outside supported scope or disabled by features.
    Unsupported,
    /// Conflicting, missing, or malformed command-line option.
    InvalidArgument,
    /// Insufficient disk space on output or scratch volume.
    DiskFull,
    /// Destination path already exists and overwrite was not requested.
    AlreadyExists,
    /// Elevated privileges are required for direct NTFS/WOF operations.
    ElevationRequired,
    /// Codec stream failure or corrupted compressed chunk.
    CorruptionOrCodec,
    /// Offline registry hive checksum, sequence, or log error.
    HiveError,
    /// Requested feature does not exist in the offline image.
    FeatureNotFound,
    /// Cycle detected while resolving feature parent dependencies.
    CyclicDependency,
}

impl ErrorCategory {
    /// All defined categories in canonical order.
    pub const ALL: &'static [Self] = &[
        Self::Success,
        Self::SuccessPendingReboot,
        Self::FileNotFound,
        Self::AccessDenied,
        Self::BadFormat,
        Self::InvalidData,
        Self::Unsupported,
        Self::InvalidArgument,
        Self::DiskFull,
        Self::AlreadyExists,
        Self::ElevationRequired,
        Self::CorruptionOrCodec,
        Self::HiveError,
        Self::FeatureNotFound,
        Self::CyclicDependency,
    ];

    /// DISM-compatible `u32` exit code used on Windows and in JSON output on all platforms.
    ///
    /// Note that `FeatureNotFound` and `CyclicDependency` both map to process
    /// exit code `1` while carrying their distinct sub-HRESULT codes in
    /// [`ErrorCategory::default_hresult`].
    #[must_use]
    pub const fn dism_exit_code(self) -> u32 {
        match self {
            Self::Success => 0,
            Self::FeatureNotFound | Self::CyclicDependency => 1,
            Self::FileNotFound => 2,
            Self::AccessDenied => 5,
            Self::BadFormat => 11,
            Self::InvalidData => 13,
            Self::Unsupported => 50,
            Self::InvalidArgument => 87,
            Self::DiskFull => 112,
            Self::AlreadyExists => 183,
            Self::ElevationRequired => 740,
            Self::HiveError => 1017,
            Self::CorruptionOrCodec => 1392,
            Self::SuccessPendingReboot => 3010,
        }
    }

    /// Collision-free POSIX `u8` exit code for Linux and macOS process exits.
    ///
    /// Standard codes already within `0..=112` keep their DISM numeric value.
    /// Higher values are remapped sequentially into `113..=117` (and
    /// `CyclicDependency` uses `3`) so that no two categories collide under
    /// 8-bit truncation (for example `1392 & 0xFF == 112` would otherwise
    /// collide with `DiskFull`) and all codes remain below POSIX reserved
    /// shell/signal range `126..=255`.
    #[must_use]
    pub const fn posix_exit_code(self) -> u8 {
        match self {
            Self::Success => 0,
            Self::FeatureNotFound => 1,
            Self::FileNotFound => 2,
            Self::CyclicDependency => 3,
            Self::AccessDenied => 5,
            Self::BadFormat => 11,
            Self::InvalidData => 13,
            Self::Unsupported => 50,
            Self::InvalidArgument => 87,
            Self::DiskFull => 112,
            Self::AlreadyExists => 113,
            Self::ElevationRequired => 114,
            Self::HiveError => 115,
            Self::CorruptionOrCodec => 116,
            Self::SuccessPendingReboot => 117,
        }
    }

    /// Returns the platform-native process exit code (`dism_exit_code` on
    /// Windows, `posix_exit_code` elsewhere).
    #[must_use]
    pub const fn native_exit_code(self) -> u32 {
        #[cfg(windows)]
        {
            self.dism_exit_code()
        }
        #[cfg(not(windows))]
        {
            self.posix_exit_code() as u32
        }
    }

    /// Optional sub-HRESULT associated with this category.
    #[must_use]
    pub const fn default_hresult(self) -> Option<u32> {
        match self {
            Self::FeatureNotFound => Some(HRESULT_FEATURE_NOT_FOUND),
            Self::CyclicDependency => Some(HRESULT_CYCLIC_DEPENDENCY),
            _ => None,
        }
    }
}

/// Serializable error/status report used for `--output-format json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorReport {
    /// Machine-readable category identifier.
    pub category: ErrorCategory,
    /// Full DISM-compatible exit code (`u32`).
    pub dism_exit_code: u32,
    /// Collision-free POSIX exit code (`u8`).
    pub posix_exit_code: u8,
    /// Optional sub-HRESULT code formatted as unsigned 32-bit integer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hresult: Option<u32>,
    /// Original `crism` diagnostic message.
    pub message: String,
}

/// Primary structured error type for all `crism` library crates.
///
/// All message templates are authored originally for `crism`.
#[derive(Error)]
pub struct CrismError {
    category: ErrorCategory,
    hresult: Option<u32>,
    message: String,
    #[source]
    source: Option<Box<dyn std::error::Error + Send + Sync>>,
}

impl fmt::Debug for CrismError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CrismError")
            .field("category", &self.category)
            .field("dism_exit_code", &self.category.dism_exit_code())
            .field("posix_exit_code", &self.category.posix_exit_code())
            .field("hresult", &self.hresult)
            .field("message", &self.message)
            .field("source", &self.source)
            .finish()
    }
}

impl fmt::Display for CrismError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl CrismError {
    /// Constructs a new error with the given category and message.
    #[must_use]
    pub fn new(category: ErrorCategory, message: impl Into<String>) -> Self {
        Self {
            category,
            hresult: category.default_hresult(),
            message: message.into(),
            source: None,
        }
    }

    /// Attaches an underlying source error.
    #[must_use]
    pub fn with_source(mut self, source: impl std::error::Error + Send + Sync + 'static) -> Self {
        self.source = Some(Box::new(source));
        self
    }

    /// Overrides the optional sub-HRESULT code.
    #[must_use]
    pub const fn with_hresult(mut self, hresult: u32) -> Self {
        self.hresult = Some(hresult);
        self
    }

    /// Returns the error category.
    #[must_use]
    pub const fn category(&self) -> ErrorCategory {
        self.category
    }

    /// Returns the optional sub-HRESULT code.
    #[must_use]
    pub const fn hresult(&self) -> Option<u32> {
        self.hresult
    }

    /// Returns the DISM-compatible `u32` exit code.
    #[must_use]
    pub const fn dism_exit_code(&self) -> u32 {
        self.category.dism_exit_code()
    }

    /// Returns the collision-free POSIX `u8` exit code.
    #[must_use]
    pub const fn posix_exit_code(&self) -> u8 {
        self.category.posix_exit_code()
    }

    /// Converts this error into a serializable [`ErrorReport`].
    #[must_use]
    pub fn to_report(&self) -> ErrorReport {
        ErrorReport {
            category: self.category,
            dism_exit_code: self.dism_exit_code(),
            posix_exit_code: self.posix_exit_code(),
            hresult: self.hresult,
            message: self.message.clone(),
        }
    }

    /// Constructs a `SuccessPendingReboot` status descriptor (`pending.xml`).
    #[must_use]
    pub fn pending_reboot(count: usize) -> Self {
        Self::new(
            ErrorCategory::SuccessPendingReboot,
            format!("Staged for first boot: {count} action(s) written to pending.xml"),
        )
    }

    /// Constructs a `FileNotFound` error.
    #[must_use]
    pub fn file_not_found(path: impl fmt::Display) -> Self {
        Self::new(
            ErrorCategory::FileNotFound,
            format!("Path not found: {path}"),
        )
    }

    /// Constructs an `AccessDenied` error.
    #[must_use]
    pub fn access_denied(path: impl fmt::Display) -> Self {
        Self::new(
            ErrorCategory::AccessDenied,
            format!("Permission denied while accessing {path}"),
        )
    }

    /// Constructs a `BadFormat` error.
    #[must_use]
    pub fn bad_format(path: impl fmt::Display, detail: impl fmt::Display) -> Self {
        Self::new(
            ErrorCategory::BadFormat,
            format!("Unsupported or malformed container header in {path}: {detail}"),
        )
    }

    /// Constructs an `InvalidData` error.
    #[must_use]
    pub fn invalid_data(subject: impl fmt::Display, detail: impl fmt::Display) -> Self {
        Self::new(
            ErrorCategory::InvalidData,
            format!("Data integrity check failed for {subject}: {detail}"),
        )
    }

    /// Constructs an `Unsupported` error.
    #[must_use]
    pub fn unsupported(reason: impl fmt::Display) -> Self {
        Self::new(
            ErrorCategory::Unsupported,
            format!("Operation is not supported in this mode: {reason}"),
        )
    }

    /// Constructs an `Unsupported` error specifically for unsupported compression codecs
    /// (for example WIM Codec `6` / `0x00400000`).
    #[must_use]
    pub fn unsupported_compression(detail: impl fmt::Display) -> Self {
        Self::unsupported(format!("unsupported compression codec: {detail}"))
    }

    /// Constructs an `Unsupported` error for unsupported delta versions (for example `PA19`
    /// or `PA31` version > 1).
    #[must_use]
    pub fn unsupported_delta_version(detail: impl fmt::Display) -> Self {
        Self::unsupported(format!("unsupported delta format version: {detail}"))
    }

    /// Constructs an `InvalidArgument` error.
    #[must_use]
    pub fn invalid_argument(detail: impl fmt::Display) -> Self {
        Self::new(
            ErrorCategory::InvalidArgument,
            format!("Invalid option combination: {detail}"),
        )
    }

    /// Constructs a `DiskFull` error.
    #[must_use]
    pub fn disk_full(path: impl fmt::Display) -> Self {
        Self::new(
            ErrorCategory::DiskFull,
            format!("Insufficient free space at {path}"),
        )
    }

    /// Constructs an `AlreadyExists` error.
    #[must_use]
    pub fn already_exists(path: impl fmt::Display) -> Self {
        Self::new(
            ErrorCategory::AlreadyExists,
            format!("Destination already exists: {path}"),
        )
    }

    /// Constructs an `ElevationRequired` error.
    #[must_use]
    pub fn elevation_required(operation: impl fmt::Display) -> Self {
        Self::new(
            ErrorCategory::ElevationRequired,
            format!("Administrator privileges are required for {operation}"),
        )
    }

    /// Constructs a `CorruptionOrCodec` error.
    #[must_use]
    pub fn codec_failure(
        codec: impl fmt::Display,
        chunk_index: u64,
        detail: impl fmt::Display,
    ) -> Self {
        Self::new(
            ErrorCategory::CorruptionOrCodec,
            format!("Decompression failed ({codec}) at chunk {chunk_index}: {detail}"),
        )
    }

    /// Constructs a `HiveError`.
    #[must_use]
    pub fn hive_error(hive: impl fmt::Display, detail: impl fmt::Display) -> Self {
        Self::new(
            ErrorCategory::HiveError,
            format!("Offline registry hive error in {hive}: {detail}"),
        )
    }

    /// Constructs a `FeatureNotFound` error.
    #[must_use]
    pub fn feature_not_found(name: impl fmt::Display) -> Self {
        Self::new(
            ErrorCategory::FeatureNotFound,
            format!("Feature not found in offline image: {name}"),
        )
    }

    /// Constructs a `CyclicDependency` error.
    #[must_use]
    pub fn cyclic_dependency(name: impl fmt::Display) -> Self {
        Self::new(
            ErrorCategory::CyclicDependency,
            format!("Cyclic dependency detected while resolving {name}"),
        )
    }

    /// Constructs an `InvalidData` error for decryption failures without leaking key material.
    #[must_use]
    pub fn decryption_failed(detail: impl fmt::Display) -> Self {
        Self::new(
            ErrorCategory::InvalidData,
            format!("Encrypted stream could not be opened: {detail}"),
        )
    }
}

impl From<std::io::Error> for CrismError {
    fn from(err: std::io::Error) -> Self {
        let category = match err.kind() {
            std::io::ErrorKind::NotFound => ErrorCategory::FileNotFound,
            std::io::ErrorKind::PermissionDenied => ErrorCategory::AccessDenied,
            std::io::ErrorKind::AlreadyExists => ErrorCategory::AlreadyExists,
            std::io::ErrorKind::InvalidInput => ErrorCategory::InvalidArgument,
            std::io::ErrorKind::InvalidData | std::io::ErrorKind::UnexpectedEof => {
                ErrorCategory::InvalidData
            }
            std::io::ErrorKind::Unsupported => ErrorCategory::Unsupported,
            std::io::ErrorKind::StorageFull => ErrorCategory::DiskFull,
            _ => ErrorCategory::InvalidData,
        };
        let msg = format!("I/O error: {err}");
        Self::new(category, msg).with_source(err)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn posix_exit_codes_are_unique_and_below_signal_range() {
        let mut seen = BTreeSet::new();
        for &cat in ErrorCategory::ALL {
            let code = cat.posix_exit_code();
            assert!(
                code <= 125,
                "category {cat:?} posix exit code {code} intrudes on reserved range"
            );
            assert!(
                seen.insert(code),
                "duplicate posix exit code {code} for category {cat:?}"
            );
        }
        assert_eq!(seen.len(), ErrorCategory::ALL.len());
    }

    #[test]
    fn dism_exit_codes_match_specification() {
        assert_eq!(ErrorCategory::Success.dism_exit_code(), 0);
        assert_eq!(ErrorCategory::SuccessPendingReboot.dism_exit_code(), 3010);
        assert_eq!(ErrorCategory::FileNotFound.dism_exit_code(), 2);
        assert_eq!(ErrorCategory::AccessDenied.dism_exit_code(), 5);
        assert_eq!(ErrorCategory::BadFormat.dism_exit_code(), 11);
        assert_eq!(ErrorCategory::InvalidData.dism_exit_code(), 13);
        assert_eq!(ErrorCategory::Unsupported.dism_exit_code(), 50);
        assert_eq!(ErrorCategory::InvalidArgument.dism_exit_code(), 87);
        assert_eq!(ErrorCategory::DiskFull.dism_exit_code(), 112);
        assert_eq!(ErrorCategory::AlreadyExists.dism_exit_code(), 183);
        assert_eq!(ErrorCategory::ElevationRequired.dism_exit_code(), 740);
        assert_eq!(ErrorCategory::HiveError.dism_exit_code(), 1017);
        assert_eq!(ErrorCategory::CorruptionOrCodec.dism_exit_code(), 1392);
        assert_eq!(ErrorCategory::FeatureNotFound.dism_exit_code(), 1);
        assert_eq!(ErrorCategory::CyclicDependency.dism_exit_code(), 1);
        assert_eq!(
            ErrorCategory::FeatureNotFound.default_hresult(),
            Some(0x800F_080C)
        );
        assert_eq!(
            ErrorCategory::CyclicDependency.default_hresult(),
            Some(0x800F_081F)
        );
    }

    #[test]
    fn corruption_and_disk_full_do_not_collide_on_posix() {
        assert_ne!(
            ErrorCategory::DiskFull.posix_exit_code(),
            ErrorCategory::CorruptionOrCodec.posix_exit_code()
        );
    }

    #[test]
    fn json_report_contains_both_exit_codes() -> std::result::Result<(), serde_json::Error> {
        let err = CrismError::codec_failure("lzx", 4, "truncated input");
        let report = err.to_report();
        let json = serde_json::to_string(&report)?;
        let parsed: ErrorReport = serde_json::from_str(&json)?;
        assert_eq!(parsed.dism_exit_code, 1392);
        assert_eq!(parsed.posix_exit_code, 116);
        assert_eq!(parsed.category, ErrorCategory::CorruptionOrCodec);
        assert!(parsed.message.contains("Decompression failed (lzx)"));
        Ok(())
    }
}

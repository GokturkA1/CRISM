//! High-level session configuration and orchestration state for `crism-core`.

use std::path::PathBuf;
use std::sync::Arc;

use crism_types::{
    EncryptedStreamProvider, NoopSignatureVerifier, SignatureVerifier,
    UnconfiguredEncryptedStreamProvider,
};

/// Log verbosity level (`1..=4`, aligned with `06 §2.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum LogLevel {
    /// Errors only (`1`).
    Errors = 1,
    /// Errors and warnings (`2`, default).
    #[default]
    Warnings = 2,
    /// Informational progress messages (`3`).
    Info = 3,
    /// Detailed debug diagnostics (`4`).
    Debug = 4,
}

impl LogLevel {
    /// Parses a numeric level in `1..=4`.
    #[must_use]
    pub const fn from_u8(val: u8) -> Option<Self> {
        match val {
            1 => Some(Self::Errors),
            2 => Some(Self::Warnings),
            3 => Some(Self::Info),
            4 => Some(Self::Debug),
            _ => None,
        }
    }
}

/// Configuration passed into a [`CrismSession`].
pub struct CrismConfig {
    /// Offline image root directory (when servicing an extracted/mounted image).
    pub image_root: Option<PathBuf>,
    /// Optional scratch directory for CoW mounts and temporary files.
    pub scratch_dir: Option<PathBuf>,
    /// Relative Windows directory name (default `"Windows"`).
    pub win_dir: String,
    /// Optional target system drive letter label (e.g. `"C:"`).
    pub sys_drive: Option<String>,
    /// Log verbosity (`1..=4`).
    pub log_level: LogLevel,
    /// Optional file path for diagnostic log output.
    pub log_file: Option<PathBuf>,
    /// Target architecture used for driver `.inf` selection (`"amd64"`, `"arm64"`, `"x86"`).
    pub target_arch: String,
    /// Suppress non-essential output.
    pub quiet: bool,
    /// Pluggable signature verification hook (default: [`NoopSignatureVerifier`]).
    pub verifier: Arc<dyn SignatureVerifier>,
    /// Pluggable user-keyed encrypted stream provider (default: unconfigured).
    pub encrypted_provider: Arc<dyn EncryptedStreamProvider>,
}

impl std::fmt::Debug for CrismConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CrismConfig")
            .field("image_root", &self.image_root)
            .field("scratch_dir", &self.scratch_dir)
            .field("win_dir", &self.win_dir)
            .field("sys_drive", &self.sys_drive)
            .field("log_level", &self.log_level)
            .field("log_file", &self.log_file)
            .field("target_arch", &self.target_arch)
            .field("quiet", &self.quiet)
            .finish_non_exhaustive()
    }
}

impl Default for CrismConfig {
    fn default() -> Self {
        Self {
            image_root: None,
            scratch_dir: None,
            win_dir: "Windows".to_string(),
            sys_drive: None,
            log_level: LogLevel::Warnings,
            log_file: None,
            target_arch: "amd64".to_string(),
            quiet: false,
            verifier: Arc::new(NoopSignatureVerifier),
            encrypted_provider: Arc::new(UnconfiguredEncryptedStreamProvider),
        }
    }
}

/// Orchestration handle wrapping a [`CrismConfig`] and optional persistent mount registry.
#[derive(Debug)]
pub struct CrismSession {
    /// Active session configuration.
    pub config: CrismConfig,
}

impl CrismSession {
    /// Creates a new [`CrismSession`] with the provided configuration.
    #[must_use]
    pub const fn new(config: CrismConfig) -> Self {
        Self { config }
    }

    /// Creates a session using default configuration.
    #[must_use]
    pub fn default_session() -> Self {
        Self {
            config: CrismConfig::default(),
        }
    }
}

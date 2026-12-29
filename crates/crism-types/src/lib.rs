#![forbid(unsafe_code)]
//! Shared foundational types, error taxonomy, exit codes, core trait contracts,
//! and synthetic golden vector verification helpers for `crism`.

pub mod error;
pub mod primitives;
pub mod traits;
pub mod vectors;

pub use error::{CrismError, ErrorCategory, ErrorReport, Result};
pub use primitives::{FileTime, Guid, ReadSeek, VerifyStatus};
pub use traits::{
    AltStream, BlockDevice, CipherAlgorithm, EncryptedStreamParams, EncryptedStreamProvider,
    EntryMeta, ExtendedAttr, FsBackend, HiveHandle, HiveName, HiveStore, ImageHandle, MountBackend,
    MountId, MountOptions, MountRecord, MountState, NoopSignatureVerifier, RegValue, ReparseData,
    SignatureVerifier, UnconfiguredEncryptedStreamProvider, WofHint,
};

#![forbid(unsafe_code)]
//! High-level facade and orchestration layer unifying `crism` archive, disk,
//! filesystem, hive, mount, and offline servicing crates.

pub mod ops;
pub mod session;

pub use crism_codecs as codecs;
#[cfg(any(feature = "ffu", feature = "vhd"))]
pub use crism_disk as disk;
pub use crism_hive as hive;
pub use crism_mount as mount;
pub use crism_ntfs as ntfs;
#[cfg(feature = "servicing")]
pub use crism_servicing as servicing;
pub use crism_types as types;
pub use crism_wim as wim;

pub use ops::{
    ffu_info, ffu_split, image_apply, image_apply_swm, image_capture,
    image_capture_with_compression, image_cleanup_mounts, image_delete, image_export, image_info,
    image_list, image_list_mounts, image_mount, image_split, image_unmount, open_mount_backend,
    parse_compression_mode, servicing_available, swm_verify, ImageEntrySummary, ImageInfoSummary,
    ListedEntry,
};
pub use session::{CrismConfig, CrismSession, LogLevel};

/// Crate version string.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Returns the crate version string.
#[must_use]
pub const fn version() -> &'static str {
    VERSION
}

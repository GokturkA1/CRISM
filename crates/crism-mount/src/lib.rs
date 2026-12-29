#![forbid(unsafe_code)]
//! Cross-platform mount lifecycle state machine, CoW upper layer, solid chunk
//! LRU cache, path-traversal guard, WIM↔NTFS lossless bridge, and mount backends (`M4`).

pub mod backend;
pub mod bridge;
pub mod cache;
pub mod cow;
pub mod path_guard;
pub mod state;

#[cfg(feature = "mount-fuse")]
pub use backend::FuseMountBackend;
#[cfg(feature = "mount-winfsp")]
pub use backend::WinFspMountBackend;
pub use backend::{encode_ads_xattr, encode_sd_xattr, VirtualMountBackend, XATTR_PREFIX};
pub use bridge::BridgedTree;
pub use cache::{SolidLruCache, DEFAULT_SOLID_CACHE_BYTES};
pub use cow::{CowEntry, CowOverlay};
pub use path_guard::PathGuard;
pub use state::{MountRegistry, MountStateMachine};

/// Returns the crate version string.
#[must_use]
pub const fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#![forbid(unsafe_code)]
//! Lossless NTFS metadata sidecar, in-image virtual tree, name escaping,
//! `RP_FIX` reparse fixups, 9-step NTFS apply/capture pipeline, and
//! WIMBoot/CompactOS helpers (`M3`).

pub mod apply;
pub mod capture;
pub mod escape;
pub mod reparse;
pub mod sidecar;
pub mod virtual_tree;
pub mod wof;

pub use apply::{ApplyOptions, ApplyPipeline, SidecarFsBackend};
pub use capture::{CaptureOptions, CapturePipeline, DEFAULT_EXCLUSIONS};
pub use escape::{escape_segment, unescape_segment, validate_relative_path, NameEscaper};
pub use reparse::{
    build_mount_point_reparse, build_symlink_reparse, fixup_reparse, validate_reparse_size,
    WimReparseStub, IO_REPARSE_TAG_LX_SYMLINK, IO_REPARSE_TAG_MOUNT_POINT, IO_REPARSE_TAG_SYMLINK,
    IO_REPARSE_TAG_WIM, IO_REPARSE_TAG_WOF, MAX_REPARSE_BUFFER_SIZE, SYMLINK_FLAG_RELATIVE,
    WIM_REPARSE_STUB_SIZE,
};
pub use sidecar::{SidecarEntry, SidecarStore, SIDECAR_DIR_NAME, SIDECAR_SCHEMA_VERSION};
pub use virtual_tree::{
    sha1_bytes, VirtualNode, VirtualTree, FILE_ATTR_ARCHIVE, FILE_ATTR_DIRECTORY,
    FILE_ATTR_REPARSE_POINT,
};
pub use wof::{
    decode_wof_compressed_data, encode_wof_compressed_data, WimOverlayEntry, WimOverlayStore,
    WimOverlayTable, WofAlgorithm, ERROR_COMPRESSION_NOT_BENEFICIAL, FSCTL_ADD_OVERLAY,
    FSCTL_DELETE_EXTERNAL_BACKING, FSCTL_ENUM_EXTERNAL_BACKING, FSCTL_GET_EXTERNAL_BACKING,
    FSCTL_GET_WOF_VERSION, FSCTL_REMOVE_OVERLAY, FSCTL_SET_EXTERNAL_BACKING, FSCTL_UPDATE_OVERLAY,
    WIM_OVERLAY_MAGIC, WIM_OVERLAY_MAX_ENTRIES, WIM_OVERLAY_MAX_SIZE, WIM_OVERLAY_MIN_ENTRY_SIZE,
    WIM_OVERLAY_MIN_SIZE, WIM_OVERLAY_VERSION, WOF_PROVIDER_FILE, WOF_PROVIDER_WIM,
};

/// Returns the crate version string.
#[must_use]
pub const fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

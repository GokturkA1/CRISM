#![forbid(unsafe_code)]
//! FFU v1/v2/multi-store (`.ffu`/`.sfu`) and VHD (v1 BE) / VHDX (v2 LE)
//! container support over [`crism_types::BlockDevice`].

pub mod block_device;
pub mod crc32c;

#[cfg(feature = "ffu")]
pub mod ffu;

#[cfg(feature = "vhd")]
pub mod vhd;

#[cfg(feature = "vhd")]
pub mod vhdx;

pub use block_device::{FileBlockDevice, MemBlockDevice};

#[cfg(feature = "ffu")]
pub use ffu::{
    BlockDataEntry, DeviceTargetInfo, DiskLocation, FfuCompression, FfuManifest, FfuManifestParams,
    FfuOptimizer, FfuReader, FfuSplitter, FfuWriteOptions, FfuWriter, ImageHeader,
    MultiStoreExtension, SecurityHeader, StoreHeader, CALG_SHA_256, DISK_BEGIN, DISK_END,
};

#[cfg(feature = "vhd")]
pub use vhd::{VhdDiskType, VhdDynamicHeader, VhdFooter, VhdImage};

#[cfg(feature = "vhd")]
pub use vhdx::{VhdxHeader, VhdxImage, VhdxLogOp, VhdxLogReplayer, VhdxMetadata, VhdxRegionEntry};

/// Returns the crate version string.
#[must_use]
pub const fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

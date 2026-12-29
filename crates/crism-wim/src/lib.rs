#![forbid(unsafe_code)]
//! Pure-Rust WIM (v1.13), solid ESD (v0.14), 26H2 multi-instance
//! (`0x000200F0` / `0x000300F0`), and split WIM (`.swm`) container support (M2).

pub mod archive;
#[cfg(feature = "encrypted-stream-api")]
pub mod encrypted;
pub mod header;
pub mod integrity;
pub mod lookup;
pub mod metadata;
pub mod resource;
pub mod solid;
pub mod swm;
pub mod xml;

pub use archive::{atomic_write_file, empty_metadata_stream, WimReader, WimWriter};
pub use header::{
    WimCompression, WimHeader, WimVersionKind, FLAG_COMPRESS_CODEC_6, FLAG_READONLY, FLAG_RP_FIX,
    FLAG_SPANNED, FLAG_WRITE_IN_PROGRESS, WIM_HEADER_SIZE, WIM_VERSION_26H2_NON_SOLID,
    WIM_VERSION_26H2_SOLID, WIM_VERSION_V0_14_SOLID, WIM_VERSION_V1_13,
};
pub use integrity::{IntegrityTable, DEFAULT_INTEGRITY_CHUNK_SIZE};
pub use lookup::{LookupEntry, LookupTable, LOOKUP_ENTRY_SIZE};
pub use metadata::{
    DirEntry, LinkOrReparse, MetadataStream, SecurityBlock, StreamEntry, TaggedItem,
    FILE_ATTR_DIRECTORY, FILE_ATTR_REPARSE_POINT, NO_SECURITY_ID,
};
pub use resource::{ResHdr, RESHDR_SIZE, RES_FLAG_COMPRESSED, RES_FLAG_METADATA, RES_FLAG_SOLID};
pub use solid::{
    encode_solid_region, AltChunkHeader, SolidRegionReader, DEFAULT_SOLID_CACHE_BYTES,
};
pub use swm::{split_wim, split_wim_to_paths, swm_part_path, SwmReader};
pub use xml::{decode_utf16le_xml, encode_utf16le_xml, ImageXml, InstanceXml, WimXml};

/// Returns the crate version string.
#[must_use]
pub const fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#![forbid(unsafe_code)]
//! Pure-Rust offline Windows REGF registry hive reader/writer, XOR-32 header
//! checksum, `Sequence1`/`Sequence2` verification, dirty log detection, and
//! atomic `.crism.bak` transaction rollback.

pub mod checksum;
pub mod regf;
pub mod store;

pub use checksum::{
    compute_xor32_checksum, normalize_xor32, verify_base_block, RegfHeader, BASE_BLOCK_SIZE,
    CHECKSUM_OFFSET, HBIN_MAGIC, REGF_MAGIC,
};
pub use regf::{Hbin, RegKey, RegType, RegfHive, BIG_DATA_SEGMENT_MAX, INVALID_CELL_OFFSET};
pub use store::{
    hive_label, hive_relative_path, HiveJournal, HiveJournalEntry, HiveTransaction,
    OfflineHiveStore,
};

/// Returns the crate version string.
#[must_use]
pub const fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

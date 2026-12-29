//! WIM integrity table (`WIM_INTEGRITY_INFO`) using SHA-1 chunk digests.
//!
//! Coverage invariant (`01 §4.2`): `[header.cb_size .. rh_integrity.offset)`.
//! The WIM header itself and the integrity table are excluded from hashing.

use crism_types::{CrismError, Result};

use crate::resource::{sha1_digest, ResHdr};

/// Minimum integrity table header size (`cbSize + dwNumElements + dwChunkSize`).
pub const INTEGRITY_HEADER_SIZE: usize = 12;
/// Default integrity chunk size (`10 MiB`).
pub const DEFAULT_INTEGRITY_CHUNK_SIZE: u32 = 0x00A0_0000;

/// Parsed `WIM_INTEGRITY_INFO` table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntegrityTable {
    /// Declared total table byte size.
    pub cb_size: u32,
    /// Chunk size used for hashing (typically `10 MiB`).
    pub chunk_size: u32,
    /// Sequential 20-byte SHA-1 digests covering `[header.cb_size .. rh_integrity.offset)`.
    pub hashes: Vec<[u8; 20]>,
}

impl IntegrityTable {
    /// Parses and validates an integrity table against its [`ResHdr`].
    pub fn parse(bytes: &[u8], hdr: ResHdr) -> Result<Self> {
        if hdr.flags != 0 {
            return Err(CrismError::invalid_data(
                "rhIntegrity",
                format!("upper flags byte must be 0, got 0x{:02X}", hdr.flags),
            ));
        }
        if bytes.len() < INTEGRITY_HEADER_SIZE {
            return Err(CrismError::invalid_data(
                "rhIntegrity",
                format!(
                    "integrity table too short: {} < {INTEGRITY_HEADER_SIZE}",
                    bytes.len()
                ),
            ));
        }

        let cb_size = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let num_elements = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        let chunk_size = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);

        if chunk_size == 0 {
            return Err(CrismError::invalid_data(
                "rhIntegrity",
                "dwChunkSize cannot be 0",
            ));
        }
        if u64::from(cb_size) > hdr.size || (cb_size as usize) > bytes.len() {
            return Err(CrismError::invalid_data(
                "rhIntegrity",
                format!(
                    "cbSize {cb_size} exceeds resource size {} / buffer {}",
                    hdr.size,
                    bytes.len()
                ),
            ));
        }

        let hash_bytes = num_elements
            .checked_mul(20)
            .ok_or_else(|| CrismError::invalid_data("rhIntegrity", "num_elements * 20 overflow"))?;
        let needed = (INTEGRITY_HEADER_SIZE as u32)
            .checked_add(hash_bytes)
            .ok_or_else(|| CrismError::invalid_data("rhIntegrity", "table size overflow"))?;
        if needed > cb_size {
            return Err(CrismError::invalid_data(
                "rhIntegrity",
                format!("declared hashes ({needed} B) exceed cbSize ({cb_size} B)"),
            ));
        }

        let mut hashes = Vec::with_capacity(num_elements as usize);
        for i in 0..(num_elements as usize) {
            let start = INTEGRITY_HEADER_SIZE + i * 20;
            let mut h = [0u8; 20];
            h.copy_from_slice(&bytes[start..start + 20]);
            hashes.push(h);
        }

        Ok(Self {
            cb_size,
            chunk_size,
            hashes,
        })
    }

    /// Computes a new integrity table covering `covered_bytes`
    /// (`[header.cb_size .. rh_integrity.offset)`).
    #[must_use]
    pub fn compute(covered_bytes: &[u8], chunk_size: u32) -> Self {
        let cs = if chunk_size == 0 {
            DEFAULT_INTEGRITY_CHUNK_SIZE
        } else {
            chunk_size
        };
        let mut hashes = Vec::with_capacity(covered_bytes.len().div_ceil(cs as usize));
        for chunk in covered_bytes.chunks(cs as usize) {
            hashes.push(sha1_digest(chunk));
        }
        let cb_size = (INTEGRITY_HEADER_SIZE + hashes.len() * 20) as u32;
        Self {
            cb_size,
            chunk_size: cs,
            hashes,
        }
    }

    /// Verifies that `covered_bytes` matches every SHA-1 entry in this table.
    pub fn verify(&self, covered_bytes: &[u8]) -> Result<()> {
        let expected = Self::compute(covered_bytes, self.chunk_size);
        if expected.hashes.len() != self.hashes.len() {
            return Err(CrismError::invalid_data(
                "rhIntegrity",
                format!(
                    "chunk count mismatch: table has {}, computed {}",
                    self.hashes.len(),
                    expected.hashes.len()
                ),
            ));
        }
        for (idx, (want, got)) in self.hashes.iter().zip(expected.hashes.iter()).enumerate() {
            if want != got {
                return Err(CrismError::invalid_data(
                    "rhIntegrity",
                    format!("SHA-1 mismatch at integrity chunk {idx}"),
                ));
            }
        }
        Ok(())
    }

    /// Serializes this integrity table into bytes.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let num_elements = self.hashes.len() as u32;
        let cb_size = (INTEGRITY_HEADER_SIZE + self.hashes.len() * 20) as u32;
        let mut out = Vec::with_capacity(cb_size as usize);
        out.extend_from_slice(&cb_size.to_le_bytes());
        out.extend_from_slice(&num_elements.to_le_bytes());
        out.extend_from_slice(&self.chunk_size.to_le_bytes());
        for h in &self.hashes {
            out.extend_from_slice(h);
        }
        out
    }
}

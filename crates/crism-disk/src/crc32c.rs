//! Pure-Rust CRC-32C (Castagnoli, reflected polynomial `0x82F6_3B78`) used by VHDX headers,
//! region tables, and log entries.

#[cfg(any(feature = "vhd", test))]
const CRC32C_POLY_REFLECTED: u32 = 0x82F6_3B78;

#[cfg(any(feature = "vhd", test))]
const CRC32C_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0;
        while j < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC32C_POLY_REFLECTED;
            } else {
                crc >>= 1;
            }
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

/// Computes the CRC-32C (Castagnoli) checksum of `data`.
#[cfg(any(feature = "vhd", test))]
#[must_use]
pub fn crc32c(data: &[u8]) -> u32 {
    crc32c_update(0, data)
}

/// Extends an existing CRC-32C checksum with additional bytes.
#[cfg(any(feature = "vhd", test))]
#[must_use]
pub fn crc32c_update(initial: u32, data: &[u8]) -> u32 {
    let mut crc = !initial;
    for &byte in data {
        let idx = ((crc ^ u32::from(byte)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32C_TABLE[idx];
    }
    !crc
}

/// Computes CRC-32C over `data` while treating `[zero_offset .. zero_offset + zero_len)`
/// as zeroes, avoiding an extra heap allocation for header/region checksum checks.
#[cfg(any(feature = "vhd", test))]
#[must_use]
pub fn crc32c_with_zeroed_range(data: &[u8], zero_offset: usize, zero_len: usize) -> u32 {
    let zero_end = zero_offset.saturating_add(zero_len).min(data.len());
    let zero_start = zero_offset.min(data.len());
    let mut crc = !0u32;
    for &byte in &data[..zero_start] {
        let idx = ((crc ^ u32::from(byte)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32C_TABLE[idx];
    }
    for _ in zero_start..zero_end {
        let idx = (crc & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32C_TABLE[idx];
    }
    for &byte in &data[zero_end..] {
        let idx = ((crc ^ u32::from(byte)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32C_TABLE[idx];
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32c_standard_check_value() {
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        let mut buf = b"123456789".to_vec();
        buf[4] = 0;
        buf[5] = 0;
        assert_eq!(crc32c_with_zeroed_range(b"123456789", 4, 2), crc32c(&buf));
    }
}

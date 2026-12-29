//! Foundational binary primitives shared across WIM, FFU, VHD/VHDX, NTFS, and hive crates.

use std::fmt;
use std::io::{Read, Seek};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::CrismError;

/// Convenience trait combining `Read + Seek + Send` for stream providers.
pub trait ReadSeek: Read + Seek + Send {}

impl<T: Read + Seek + Send> ReadSeek for T {}

/// Windows mixed-endian GUID stored as 16 bytes:
/// - `Data1`: `u32` little-endian (`+0x00..+0x04`)
/// - `Data2`: `u16` little-endian (`+0x04..+0x06`)
/// - `Data3`: `u16` little-endian (`+0x06..+0x08`)
/// - `Data4`: `[u8; 8]` raw byte order (`+0x08..+0x10`)
#[derive(Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[repr(transparent)]
pub struct Guid([u8; 16]);

impl Guid {
    /// The all-zero nil GUID.
    pub const NIL: Self = Self([0; 16]);

    /// Creates a GUID from its raw 16-byte Windows mixed-endian representation.
    #[must_use]
    pub const fn from_bytes_le(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Returns the raw 16-byte Windows mixed-endian representation.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Consumes the GUID and returns its raw 16-byte Windows mixed-endian representation.
    #[must_use]
    pub const fn to_bytes_le(self) -> [u8; 16] {
        self.0
    }

    /// Constructs a GUID from logical Windows fields (`Data1`, `Data2`, `Data3`, `Data4`).
    #[must_use]
    pub fn from_fields(data1: u32, data2: u16, data3: u16, data4: [u8; 8]) -> Self {
        let mut out = [0u8; 16];
        out[0..4].copy_from_slice(&data1.to_le_bytes());
        out[4..6].copy_from_slice(&data2.to_le_bytes());
        out[6..8].copy_from_slice(&data3.to_le_bytes());
        out[8..16].copy_from_slice(&data4);
        Self(out)
    }

    /// Extracts logical Windows fields (`Data1`, `Data2`, `Data3`, `Data4`).
    #[must_use]
    pub const fn to_fields(self) -> (u32, u16, u16, [u8; 8]) {
        let b = self.0;
        let data1 = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        let data2 = u16::from_le_bytes([b[4], b[5]]);
        let data3 = u16::from_le_bytes([b[6], b[7]]);
        let data4 = [b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]];
        (data1, data2, data3, data4)
    }

    /// Returns `true` if all 16 bytes are zero.
    #[must_use]
    pub fn is_nil(self) -> bool {
        self.0 == [0u8; 16]
    }
}

impl fmt::Debug for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Guid({self})")
    }
}

impl fmt::Display for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (d1, d2, d3, d4) = self.to_fields();
        write!(
            f,
            "{d1:08x}-{d2:04x}-{d3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            d4[0], d4[1], d4[2], d4[3], d4[4], d4[5], d4[6], d4[7]
        )
    }
}

impl FromStr for Guid {
    type Err = CrismError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s
            .strip_prefix('{')
            .and_then(|inner| inner.strip_suffix('}'))
            .unwrap_or(s);
        let mut parts = trimmed.split('-');
        let (Some(p1), Some(p2), Some(p3), Some(p4), Some(p5), None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return Err(CrismError::invalid_data(
                "GUID",
                format!("expected 8-4-4-4-12 hyphenated format, got '{s}'"),
            ));
        };

        if p1.len() != 8 || p2.len() != 4 || p3.len() != 4 || p4.len() != 4 || p5.len() != 12 {
            return Err(CrismError::invalid_data(
                "GUID",
                format!("invalid segment lengths in '{s}'"),
            ));
        }

        if ![p1, p2, p3, p4, p5]
            .into_iter()
            .all(|part| part.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(CrismError::invalid_data(
                "GUID",
                format!("non-hexadecimal character in '{s}'"),
            ));
        }

        let d1 = u32::from_str_radix(p1, 16)
            .map_err(|_| CrismError::invalid_data("GUID", format!("invalid Data1 in '{s}'")))?;
        let d2 = u16::from_str_radix(p2, 16)
            .map_err(|_| CrismError::invalid_data("GUID", format!("invalid Data2 in '{s}'")))?;
        let d3 = u16::from_str_radix(p3, 16)
            .map_err(|_| CrismError::invalid_data("GUID", format!("invalid Data3 in '{s}'")))?;

        let mut d4 = [0u8; 8];
        for (i, slot) in d4.iter_mut().enumerate().take(2) {
            let start = i * 2;
            let slice = p4
                .get(start..start + 2)
                .ok_or_else(|| CrismError::invalid_data("GUID", "truncated Data4 prefix"))?;
            *slot = u8::from_str_radix(slice, 16).map_err(|_| {
                CrismError::invalid_data("GUID", format!("invalid Data4 byte in '{s}'"))
            })?;
        }
        for (i, slot) in d4.iter_mut().skip(2).enumerate() {
            let start = i * 2;
            let slice = p5
                .get(start..start + 2)
                .ok_or_else(|| CrismError::invalid_data("GUID", "truncated Data4 suffix"))?;
            *slot = u8::from_str_radix(slice, 16).map_err(|_| {
                CrismError::invalid_data("GUID", format!("invalid Data4 byte in '{s}'"))
            })?;
        }

        Ok(Self::from_fields(d1, d2, d3, d4))
    }
}

/// Windows `FILETIME`: 100-nanosecond intervals since 1601-01-01T00:00:00Z.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[repr(transparent)]
pub struct FileTime(pub u64);

impl FileTime {
    /// Zero timestamp (used for deterministic outputs such as 26H2 `UpdateCompression`).
    pub const ZERO: Self = Self(0);

    /// Returns the raw 64-bit count of 100-ns ticks.
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.0
    }

    /// Constructs a `FileTime` from its high and low 32-bit parts.
    #[must_use]
    pub const fn from_parts(high: u32, low: u32) -> Self {
        Self(((high as u64) << 32) | (low as u64))
    }

    /// Returns the upper 32 bits (`HIGHPART`).
    #[must_use]
    pub const fn high_part(self) -> u32 {
        (self.0 >> 32) as u32
    }

    /// Returns the lower 32 bits (`LOWPART`).
    #[must_use]
    pub const fn low_part(self) -> u32 {
        self.0 as u32
    }

    /// Formats `HIGHPART` and `LOWPART` in canonical WIM XML hex style (`0x{:08X}`).
    #[must_use]
    pub fn to_xml_parts(self) -> (String, String) {
        (
            format!("0x{:08X}", self.high_part()),
            format!("0x{:08X}", self.low_part()),
        )
    }

    /// Decodes a little-endian 8-byte `FILETIME`.
    #[must_use]
    pub const fn from_le_bytes(bytes: [u8; 8]) -> Self {
        Self(u64::from_le_bytes(bytes))
    }

    /// Encodes this `FILETIME` as little-endian bytes.
    #[must_use]
    pub const fn to_le_bytes(self) -> [u8; 8] {
        self.0.to_le_bytes()
    }
}

/// Outcome returned by [`crate::traits::SignatureVerifier`] hooks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifyStatus {
    /// Signature was cryptographically verified by a custom verifier.
    Verified,
    /// Signature verification is disabled / no-op (default out-of-scope behavior).
    Unverified,
    /// No signature payload was present to inspect.
    Skipped,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guid_mixed_endian_roundtrip() -> Result<(), CrismError> {
        // VHDX BAT region GUID: 2DC27766-F623-4200-9D64-115E9BFD4A08
        let guid: Guid = "2DC27766-F623-4200-9D64-115E9BFD4A08".parse()?;
        assert_eq!(
            guid.as_bytes(),
            &[
                0x66, 0x77, 0xC2, 0x2D, // Data1 LE
                0x23, 0xF6, // Data2 LE
                0x00, 0x42, // Data3 LE
                0x9D, 0x64, 0x11, 0x5E, 0x9B, 0xFD, 0x4A, 0x08, // Data4 raw
            ]
        );
        assert_eq!(guid.to_string(), "2dc27766-f623-4200-9d64-115e9bfd4a08");

        let braced: Guid = "{2DC27766-F623-4200-9D64-115E9BFD4A08}".parse()?;
        assert_eq!(guid, braced);
        assert_eq!(Guid::from_bytes_le(*guid.as_bytes()), guid);
        Ok(())
    }

    #[test]
    fn guid_rejects_malformed_strings() {
        assert!("not-a-guid".parse::<Guid>().is_err());
        assert!("2DC27766-F623-4200-9D64-115E9BFD4A"
            .parse::<Guid>()
            .is_err());
        assert!("2DC27766-F623-4200-9D64-115E9BFD4A0Z"
            .parse::<Guid>()
            .is_err());
        assert!("+DC27766-F623-4200-9D64-115E9BFD4A08"
            .parse::<Guid>()
            .is_err());
        assert!("2DC27766-+623-4200-9D64-115E9BFD4A08"
            .parse::<Guid>()
            .is_err());
        assert!("2DC27766-F623-+200-9D64-115E9BFD4A08"
            .parse::<Guid>()
            .is_err());
        assert!("2DC27766-F623-4200-+D64-115E9BFD4A08"
            .parse::<Guid>()
            .is_err());
        assert!("2DC27766-F623-4200-9D64-+15E9BFD4A08"
            .parse::<Guid>()
            .is_err());
    }

    #[test]
    fn filetime_parts_and_xml_format() {
        let ft = FileTime::from_parts(0x01DB_1234, 0x000A_BCDE);
        assert_eq!(ft.high_part(), 0x01DB_1234);
        assert_eq!(ft.low_part(), 0x000A_BCDE);
        assert_eq!(
            ft.to_xml_parts(),
            ("0x01DB1234".to_string(), "0x000ABCDE".to_string())
        );
        assert_eq!(FileTime::from_le_bytes(ft.to_le_bytes()), ft);
    }
}

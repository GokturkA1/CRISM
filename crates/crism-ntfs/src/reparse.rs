//! Reparse point tag constants, 44-byte `IO_REPARSE_TAG_WIM` stub codec,
//! 16 KiB NTFS buffer guard, and `RP_FIX` absolute target rewriter (`03 §1.2`).

use crism_types::{CrismError, Guid, ReparseData, Result};

/// `IO_REPARSE_TAG_WIM` (WIM-backed stub file).
pub const IO_REPARSE_TAG_WIM: u32 = 0x8000_0008;
/// `IO_REPARSE_TAG_WOF` (CompactOS / WOF external backing).
pub const IO_REPARSE_TAG_WOF: u32 = 0x8000_0017;
/// `IO_REPARSE_TAG_MOUNT_POINT` (NTFS junction).
pub const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
/// `IO_REPARSE_TAG_SYMLINK` (NTFS symbolic link).
pub const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;
/// `IO_REPARSE_TAG_LX_SYMLINK` (WSL/Linux symlink).
pub const IO_REPARSE_TAG_LX_SYMLINK: u32 = 0xA000_001D;

/// Maximum allowed NTFS reparse buffer size (`16 KiB`).
pub const MAX_REPARSE_BUFFER_SIZE: usize = 16_384;
/// Exact on-disk size of the `IO_REPARSE_TAG_WIM` stub structure (`0x2C` = 44 bytes).
pub const WIM_REPARSE_STUB_SIZE: usize = 0x2C;
/// `ReparseDataLength` value inside `IO_REPARSE_TAG_WIM` (`0x24` = 36 bytes).
pub const WIM_REPARSE_DATA_LENGTH: u16 = 0x0024;
/// Flag bit on `IO_REPARSE_TAG_SYMLINK` indicating a relative symlink.
pub const SYMLINK_FLAG_RELATIVE: u32 = 0x0000_0001;

/// Full 44-byte `IO_REPARSE_TAG_WIM` (`0x80000008`) stub structure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WimReparseStub {
    /// Mount instance GUID (`+0x08..+0x18`, mixed-endian).
    pub mount_guid: Guid,
    /// Target resource SHA-1 hash (`+0x18..+0x2C`).
    pub file_hash: [u8; 20],
}

impl WimReparseStub {
    /// Parses a 44-byte `IO_REPARSE_TAG_WIM` buffer.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < WIM_REPARSE_STUB_SIZE {
            return Err(CrismError::invalid_data(
                "IO_REPARSE_TAG_WIM",
                format!("stub too short: {} < {WIM_REPARSE_STUB_SIZE}", bytes.len()),
            ));
        }
        let tag = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        if tag != IO_REPARSE_TAG_WIM {
            return Err(CrismError::invalid_data(
                "IO_REPARSE_TAG_WIM",
                format!("unexpected tag 0x{tag:08X}"),
            ));
        }
        let data_len = u16::from_le_bytes([bytes[4], bytes[5]]);
        if data_len != WIM_REPARSE_DATA_LENGTH {
            return Err(CrismError::invalid_data(
                "IO_REPARSE_TAG_WIM",
                format!("unexpected ReparseDataLength 0x{data_len:04X} (expected 0x0024)"),
            ));
        }
        let mut guid_bytes = [0u8; 16];
        guid_bytes.copy_from_slice(&bytes[0x08..0x18]);
        let mut file_hash = [0u8; 20];
        file_hash.copy_from_slice(&bytes[0x18..0x2C]);
        Ok(Self {
            mount_guid: Guid::from_bytes_le(guid_bytes),
            file_hash,
        })
    }

    /// Serializes this stub into exactly 44 bytes (`0x2C`).
    #[must_use]
    pub fn to_bytes(self) -> [u8; WIM_REPARSE_STUB_SIZE] {
        let mut out = [0u8; WIM_REPARSE_STUB_SIZE];
        out[0x00..0x04].copy_from_slice(&IO_REPARSE_TAG_WIM.to_le_bytes());
        out[0x04..0x06].copy_from_slice(&WIM_REPARSE_DATA_LENGTH.to_le_bytes());
        out[0x06..0x08].copy_from_slice(&0u16.to_le_bytes()); // Reserved = 0
        out[0x08..0x18].copy_from_slice(self.mount_guid.as_bytes());
        out[0x18..0x2C].copy_from_slice(&self.file_hash);
        out
    }
}

/// Validates the NTFS 16 KiB maximum reparse payload size.
pub fn validate_reparse_size(reparse: &ReparseData) -> Result<()> {
    if reparse.payload.len() > MAX_REPARSE_BUFFER_SIZE {
        return Err(CrismError::invalid_data(
            "reparse",
            format!(
                "reparse buffer length {} exceeds NTFS 16 KiB limit ({MAX_REPARSE_BUFFER_SIZE})",
                reparse.payload.len()
            ),
        ));
    }
    Ok(())
}

/// Applies the `RP_FIX` target rewriting algorithm (`03 §1.2`).
///
/// Rewrites `\??\<X>:...` and `<X>:...` prefixes to `apply_root` only when:
/// - `rp_fix && !no_rp_fix && (entry_flags & 0x10000) == 0`
/// - `tag == IO_REPARSE_TAG_MOUNT_POINT` (min payload `10` B), or
/// - `tag == IO_REPARSE_TAG_SYMLINK` (min payload `16` B and `(Flags & 1) == 0`, absolute only).
pub fn fixup_reparse(
    reparse: &ReparseData,
    apply_root: &str,
    rp_fix: bool,
    no_rp_fix: bool,
    entry_flags: u32,
) -> Result<ReparseData> {
    validate_reparse_size(reparse)?;

    if !rp_fix || no_rp_fix || (entry_flags & 0x0001_0000) != 0 {
        return Ok(reparse.clone());
    }

    let root = apply_root.trim_end_matches('\\');
    let payload = &reparse.payload;

    match reparse.tag {
        IO_REPARSE_TAG_MOUNT_POINT => {
            if payload.len() < 10 {
                return Ok(reparse.clone());
            }
            let sub_off = read_u16_le(payload, 0) as usize;
            let sub_len = read_u16_le(payload, 2) as usize;
            let print_off = read_u16_le(payload, 4) as usize;
            let print_len = read_u16_le(payload, 6) as usize;
            let path_area = &payload[8..];

            let Some(sub_str) = slice_utf16le(path_area, sub_off, sub_len) else {
                return Ok(reparse.clone());
            };
            let print_str = slice_utf16le(path_area, print_off, print_len).unwrap_or_default();

            let new_sub = rewrite_nt_prefix(&sub_str, root);
            let new_print = rewrite_dos_prefix(&print_str, root);

            let new_sub_bytes = encode_utf16le(&new_sub);
            let new_print_bytes = encode_utf16le(&new_print);
            let new_sub_len = u16::try_from(new_sub_bytes.len())
                .map_err(|_| CrismError::invalid_data("reparse", "SubstituteName > u16"))?;
            let new_print_len = u16::try_from(new_print_bytes.len())
                .map_err(|_| CrismError::invalid_data("reparse", "PrintName > u16"))?;
            let new_print_off = new_sub_len
                .checked_add(2)
                .ok_or_else(|| CrismError::invalid_data("reparse", "PrintNameOffset overflow"))?;

            let mut out =
                Vec::with_capacity(8 + new_sub_bytes.len() + 2 + new_print_bytes.len() + 2);
            out.extend_from_slice(&0u16.to_le_bytes()); // SubstituteNameOffset = 0
            out.extend_from_slice(&new_sub_len.to_le_bytes());
            out.extend_from_slice(&new_print_off.to_le_bytes());
            out.extend_from_slice(&new_print_len.to_le_bytes());
            out.extend_from_slice(&new_sub_bytes);
            out.extend_from_slice(&0u16.to_le_bytes()); // UTF-16 NUL gap
            out.extend_from_slice(&new_print_bytes);
            out.extend_from_slice(&0u16.to_le_bytes()); // trailing UTF-16 NUL

            let result = ReparseData {
                tag: reparse.tag,
                reserved: reparse.reserved,
                payload: out,
            };
            validate_reparse_size(&result)?;
            Ok(result)
        }
        IO_REPARSE_TAG_SYMLINK => {
            if payload.len() < 16 {
                return Ok(reparse.clone());
            }
            let flags = read_u32_le(payload, 8);
            // Relative symlinks are left untouched.
            if (flags & SYMLINK_FLAG_RELATIVE) != 0 {
                return Ok(reparse.clone());
            }
            let sub_off = read_u16_le(payload, 0) as usize;
            let sub_len = read_u16_le(payload, 2) as usize;
            let print_off = read_u16_le(payload, 4) as usize;
            let print_len = read_u16_le(payload, 6) as usize;
            let path_area = &payload[12..];

            let Some(sub_str) = slice_utf16le(path_area, sub_off, sub_len) else {
                return Ok(reparse.clone());
            };
            let print_str = slice_utf16le(path_area, print_off, print_len).unwrap_or_default();

            let new_sub = rewrite_nt_prefix(&sub_str, root);
            let new_print = rewrite_dos_prefix(&print_str, root);

            let new_sub_bytes = encode_utf16le(&new_sub);
            let new_print_bytes = encode_utf16le(&new_print);
            let new_sub_len = u16::try_from(new_sub_bytes.len())
                .map_err(|_| CrismError::invalid_data("reparse", "SubstituteName > u16"))?;
            let new_print_len = u16::try_from(new_print_bytes.len())
                .map_err(|_| CrismError::invalid_data("reparse", "PrintName > u16"))?;
            let new_print_off = new_sub_len
                .checked_add(2)
                .ok_or_else(|| CrismError::invalid_data("reparse", "PrintNameOffset overflow"))?;

            let mut out =
                Vec::with_capacity(12 + new_sub_bytes.len() + 2 + new_print_bytes.len() + 2);
            out.extend_from_slice(&0u16.to_le_bytes()); // SubstituteNameOffset = 0
            out.extend_from_slice(&new_sub_len.to_le_bytes());
            out.extend_from_slice(&new_print_off.to_le_bytes());
            out.extend_from_slice(&new_print_len.to_le_bytes());
            out.extend_from_slice(&flags.to_le_bytes());
            out.extend_from_slice(&new_sub_bytes);
            out.extend_from_slice(&0u16.to_le_bytes()); // UTF-16 NUL gap
            out.extend_from_slice(&new_print_bytes);
            out.extend_from_slice(&0u16.to_le_bytes()); // trailing UTF-16 NUL

            let result = ReparseData {
                tag: reparse.tag,
                reserved: reparse.reserved,
                payload: out,
            };
            validate_reparse_size(&result)?;
            Ok(result)
        }
        _ => Ok(reparse.clone()),
    }
}

/// Builds a `MOUNT_POINT` reparse payload from substitute and print target strings.
#[must_use]
pub fn build_mount_point_reparse(substitute_name: &str, print_name: &str) -> ReparseData {
    let sub_bytes = encode_utf16le(substitute_name);
    let print_bytes = encode_utf16le(print_name);
    let sub_len = sub_bytes.len() as u16;
    let print_off = sub_len.saturating_add(2);
    let print_len = print_bytes.len() as u16;

    let mut payload = Vec::with_capacity(8 + sub_bytes.len() + 2 + print_bytes.len() + 2);
    payload.extend_from_slice(&0u16.to_le_bytes());
    payload.extend_from_slice(&sub_len.to_le_bytes());
    payload.extend_from_slice(&print_off.to_le_bytes());
    payload.extend_from_slice(&print_len.to_le_bytes());
    payload.extend_from_slice(&sub_bytes);
    payload.extend_from_slice(&0u16.to_le_bytes());
    payload.extend_from_slice(&print_bytes);
    payload.extend_from_slice(&0u16.to_le_bytes());
    ReparseData {
        tag: IO_REPARSE_TAG_MOUNT_POINT,
        reserved: 0,
        payload,
    }
}

/// Builds a `SYMLINK` reparse payload (`flags = 0` absolute, `1` relative).
#[must_use]
pub fn build_symlink_reparse(substitute_name: &str, print_name: &str, flags: u32) -> ReparseData {
    let sub_bytes = encode_utf16le(substitute_name);
    let print_bytes = encode_utf16le(print_name);
    let sub_len = sub_bytes.len() as u16;
    let print_off = sub_len.saturating_add(2);
    let print_len = print_bytes.len() as u16;

    let mut payload = Vec::with_capacity(12 + sub_bytes.len() + 2 + print_bytes.len() + 2);
    payload.extend_from_slice(&0u16.to_le_bytes());
    payload.extend_from_slice(&sub_len.to_le_bytes());
    payload.extend_from_slice(&print_off.to_le_bytes());
    payload.extend_from_slice(&print_len.to_le_bytes());
    payload.extend_from_slice(&flags.to_le_bytes());
    payload.extend_from_slice(&sub_bytes);
    payload.extend_from_slice(&0u16.to_le_bytes());
    payload.extend_from_slice(&print_bytes);
    payload.extend_from_slice(&0u16.to_le_bytes());
    ReparseData {
        tag: IO_REPARSE_TAG_SYMLINK,
        reserved: 0,
        payload,
    }
}

fn rewrite_nt_prefix(sub: &str, apply_root: &str) -> String {
    if let Some(rest) = sub.strip_prefix("\\??\\") {
        let b = rest.as_bytes();
        if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
            return format!("\\??\\{apply_root}{}", &rest[2..]);
        }
    }
    sub.to_string()
}

fn rewrite_dos_prefix(print: &str, apply_root: &str) -> String {
    let b = print.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        return format!("{apply_root}{}", &print[2..]);
    }
    print.to_string()
}

fn slice_utf16le(area: &[u8], off: usize, len: usize) -> Option<String> {
    if (len & 1) != 0 {
        return None;
    }
    let end = off.checked_add(len)?;
    let bytes = area.get(off..end)?;
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    Some(String::from_utf16_lossy(&units))
}

fn encode_utf16le(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() * 2);
    for cu in s.encode_utf16() {
        out.extend_from_slice(&cu.to_le_bytes());
    }
    out
}

fn read_u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

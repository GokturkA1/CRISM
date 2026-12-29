//! Lossless filename escaping and case-insensitive collision handling for
//! POSIX and macOS (APFS) host filesystems, plus strict path-traversal rejection.

use std::collections::{BTreeMap, BTreeSet};

use crism_types::{CrismError, Result};

/// Characters reserved or disallowed on Windows / host filesystems that are percent-escaped.
const ESCAPE_PREFIX: char = '%';

/// Validates that a relative NTFS path cannot escape the target root directory.
///
/// Rejects empty-segment traversals (`..`), leading slashes/backslashes, NUL bytes,
/// and Windows drive-letter prefixes (`C:...`).
pub fn validate_relative_path(rel_path: &str) -> Result<String> {
    if rel_path.contains('\0') {
        return Err(CrismError::invalid_argument(format!(
            "path contains NUL byte: '{rel_path}'"
        )));
    }
    let normalized = rel_path.replace('\\', "/");
    if normalized.starts_with('/') {
        return Err(CrismError::invalid_argument(format!(
            "absolute path rejected: '{rel_path}'"
        )));
    }
    // Reject Windows drive prefixes such as `C:` or `C:/foo`.
    let bytes = normalized.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return Err(CrismError::invalid_argument(format!(
            "drive-prefixed path rejected: '{rel_path}'"
        )));
    }

    let mut clean_parts = Vec::new();
    for seg in normalized.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(CrismError::invalid_argument(format!(
                "path traversal ('..') rejected: '{rel_path}'"
            )));
        }
        clean_parts.push(seg);
    }

    Ok(clean_parts.join("/"))
}

/// Lossless mapper translating original NTFS relative paths to collision-free
/// host filesystem paths (handling reserved characters and case-insensitive clashes).
#[derive(Debug, Clone, Default)]
pub struct NameEscaper {
    /// Original NTFS rel_path -> escaped host rel_path.
    to_host: BTreeMap<String, String>,
    /// Escaped host rel_path (lowercased) -> original NTFS rel_path.
    used_lower: BTreeSet<String>,
}

impl NameEscaper {
    /// Creates an empty mapper.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Maps an original relative NTFS path to a safe, unique host relative path.
    ///
    /// Calling this twice for the exact same `original_rel_path` returns the cached mapping.
    pub fn escape_path(&mut self, original_rel_path: &str) -> Result<String> {
        let clean = validate_relative_path(original_rel_path)?;
        if clean.is_empty() {
            return Ok(String::new());
        }
        if let Some(existing) = self.to_host.get(&clean) {
            return Ok(existing.clone());
        }

        let mut escaped_parts = Vec::new();
        for seg in clean.split('/') {
            escaped_parts.push(escape_segment(seg));
        }
        let candidate = escaped_parts.join("/");
        let candidate_lower = candidate.to_ascii_lowercase();

        let unique = if !self.used_lower.contains(&candidate_lower) {
            candidate
        } else {
            // Case-insensitive collision (e.g. `Foo.txt` vs `foo.txt` on APFS):
            // append deterministic numeric suffix before preserving exact original name in sidecar.
            let mut n = 1u32;
            loop {
                let disambiguated = format!("{candidate}%c{n}");
                let lower = disambiguated.to_ascii_lowercase();
                if !self.used_lower.contains(&lower) {
                    break disambiguated;
                }
                n = n.saturating_add(1);
            }
        };

        self.used_lower.insert(unique.to_ascii_lowercase());
        self.to_host.insert(clean, unique.clone());
        Ok(unique)
    }

    /// Looks up the original NTFS relative path for a previously escaped host path.
    #[must_use]
    pub fn unescape_path(&self, host_rel_path: &str) -> Option<&str> {
        self.to_host
            .iter()
            .find(|(_, v)| v.as_str() == host_rel_path)
            .map(|(k, _)| k.as_str())
    }
}

/// Escapes reserved Windows/POSIX characters within a single path segment using `%XX`.
#[must_use]
pub fn escape_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for ch in segment.chars() {
        match ch {
            '%' | ':' | '\\' | '*' | '?' | '<' | '>' | '|' | '/' => {
                let byte = ch as u8;
                out.push(ESCAPE_PREFIX);
                out.push(hex_upper(byte >> 4));
                out.push(hex_upper(byte & 0x0F));
            }
            other => out.push(other),
        }
    }
    out
}

/// Reverses `%XX` escaping for a single segment (rejecting malformed percent sequences).
pub fn unescape_segment(escaped: &str) -> Result<String> {
    let bytes = escaped.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hi = bytes.get(i + 1).ok_or_else(|| {
                CrismError::invalid_data("escape", format!("truncated escape in '{escaped}'"))
            })?;
            let lo = bytes.get(i + 2).ok_or_else(|| {
                CrismError::invalid_data("escape", format!("truncated escape in '{escaped}'"))
            })?;
            let val = (hex_val(*hi)? << 4) | hex_val(*lo)?;
            out.push(val);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|err| {
        CrismError::invalid_data("escape", format!("invalid UTF-8 after unescape: {err}"))
    })
}

const fn hex_upper(nibble: u8) -> char {
    match nibble & 0x0F {
        0..=9 => (b'0' + (nibble & 0x0F)) as char,
        n => (b'A' + (n - 10)) as char,
    }
}

fn hex_val(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(CrismError::invalid_data(
            "escape",
            format!("invalid hex digit '{}' in escaped path", char::from(b)),
        )),
    }
}

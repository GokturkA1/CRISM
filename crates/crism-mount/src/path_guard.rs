//! Mount-root containment guard preventing path traversal and symlink/junction
//! escapes outside the mounted image root (`03 §4`, `03 §6`).

use crism_ntfs::validate_relative_path;
use crism_types::{CrismError, Result};

/// Guard enforcing that all resolved paths and link targets stay strictly inside
/// the mounted image root.
#[derive(Debug, Default, Clone, Copy)]
pub struct PathGuard;

impl PathGuard {
    /// Validates and normalizes a relative path inside the mount root.
    ///
    /// Rejects `..`, leading slashes, Windows drive prefixes, and NUL bytes.
    pub fn resolve_relative(rel_path: &str) -> Result<String> {
        validate_relative_path(rel_path)
    }

    /// Resolves a symlink or junction target relative to `link_parent_rel` and
    /// rejects any target escaping the mount root (whether absolute, drive-prefixed,
    /// NT-prefixed `\??\...`, NUL-bearing, or traversing above root with `..`).
    pub fn resolve_link_target(link_parent_rel: &str, raw_target: &str) -> Result<String> {
        if raw_target.contains('\0') {
            return Err(CrismError::invalid_argument(format!(
                "link target contains NUL byte: '{raw_target}'"
            )));
        }

        let unified = raw_target.replace('\\', "/");

        // Reject NT object namespace prefixes (`\??\C:\...`), UNC paths, and drive letters.
        if unified.starts_with("??/") || unified.starts_with("/??/") || unified.starts_with("//") {
            return Err(CrismError::access_denied(format!(
                "link target escapes mount root: '{raw_target}'"
            )));
        }
        let bytes = unified.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return Err(CrismError::access_denied(format!(
                "absolute drive link target escapes mount root: '{raw_target}'"
            )));
        }
        if unified.starts_with('/') {
            return Err(CrismError::access_denied(format!(
                "absolute link target escapes mount root: '{raw_target}'"
            )));
        }

        let base = if link_parent_rel.is_empty() {
            String::new()
        } else {
            validate_relative_path(link_parent_rel)?
        };

        let mut stack: Vec<&str> = if base.is_empty() {
            Vec::new()
        } else {
            base.split('/').collect()
        };

        for seg in unified.split('/') {
            match seg {
                "" | "." => {}
                ".." => {
                    if stack.pop().is_none() {
                        return Err(CrismError::access_denied(format!(
                            "relative link target escapes mount root: '{raw_target}'"
                        )));
                    }
                }
                other => stack.push(other),
            }
        }

        Ok(stack.join("/"))
    }
}

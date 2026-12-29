//! Case-insensitive DISM-compatible alias normalizer (`--features dism-aliases`).
//!
//! Converts `/Command` and `/Option:Value` tokens into canonical modern `crism`
//! arguments, while explicitly rejecting out-of-scope 26H2/CBS commands
//! (`/Online`, `/Add-Package`, `MsuProvider`, RRMP, WinCS) with `Unsupported` (`50`).

use crism_types::{CrismError, Result};

/// Normalizes raw CLI arguments when slash-prefixed DISM-compatible tokens are detected.
///
/// Returns `Ok(None)` when arguments are already in modern `crism` subcommand form.
pub fn normalize_dism_args(raw: &[String]) -> Result<Option<Vec<String>>> {
    if let Some(first) = raw.first() {
        if is_modern_root_token(first) {
            return Ok(None);
        }
    }

    let mut uses_slash = false;
    let mut prev_was_flag = false;
    for arg in raw {
        if !prev_was_flag && is_dism_slash_token(arg) {
            uses_slash = true;
            break;
        }
        prev_was_flag = arg.starts_with("--") && !arg.contains('=');
    }
    if !uses_slash {
        return Ok(None);
    }

    let mut command: Option<Vec<&str>> = None;
    let mut flags: Vec<String> = Vec::new();
    let mut has_image = false;
    let mut has_online = false;

    for arg in raw {
        let Some(stripped) = arg.strip_prefix('/') else {
            flags.push(arg.clone());
            continue;
        };

        let (key, value) = match stripped.split_once(':') {
            Some((k, v)) => (k.to_ascii_lowercase(), Some(clean_path_arg(v))),
            None => (stripped.to_ascii_lowercase(), None),
        };

        // Explicit out-of-scope 26H2 / CBS / RRMP / WinCS commands -> Unsupported (50).
        if is_out_of_scope_command(&key) {
            return Err(CrismError::unsupported(format!(
                "option '/{stripped}' is outside crism scope (CBS/MSU/RRMP/WinCS/online servicing)"
            )));
        }

        // Handle command aliases first.
        if let Some(mapped) = map_command(&key) {
            command = Some(mapped);
            // Intl setter aliases double as both command and value-carrying option.
            match key.as_str() {
                "set-allintl" => push_opt(&mut flags, "--all-intl", value),
                "set-uilang" => push_opt(&mut flags, "--ui-lang", value),
                "set-uilangfallback" => push_opt(&mut flags, "--ui-lang-fallback", value),
                "set-syslocale" => push_opt(&mut flags, "--sys-locale", value),
                "set-userlocale" => push_opt(&mut flags, "--user-locale", value),
                "set-inputlocale" => push_opt(&mut flags, "--input-locale", value),
                "set-timezone" => push_opt(&mut flags, "--time-zone", value),
                "set-skuintldefaults" => push_opt(&mut flags, "--sku-intl-defaults", value),
                _ => {}
            }
            continue;
        }

        // Global and option aliases.
        match key.as_str() {
            "online" => {
                has_online = true;
                flags.push("--online".to_string());
            }
            "image" => {
                has_image = true;
                push_opt(&mut flags, "--image", value);
            }
            "imagefile" | "wimfile" => push_opt(&mut flags, "--file", value),
            "swmfile" => push_opt(&mut flags, "--swm-file", value),
            "index" => push_opt(&mut flags, "--index", value),
            "name" => push_opt(&mut flags, "--name", value),
            "description" => push_opt(&mut flags, "--description", value),
            "compress" => push_opt(&mut flags, "--compress", value),
            "applydir" => push_opt(&mut flags, "--apply-dir", value),
            "capturedir" => push_opt(&mut flags, "--capture-dir", value),
            "mountdir" => push_opt(&mut flags, "--mount-dir", value),
            "destinationimagefile" => push_opt(&mut flags, "--dst-file", value),
            "destination" => push_opt(&mut flags, "--destination", value),
            "filesize" => push_opt(&mut flags, "--file-size-mb", value),
            "scratchdir" => push_opt(&mut flags, "--scratch-dir", value),
            "windir" => push_opt(&mut flags, "--win-dir", value),
            "sysdrive" => push_opt(&mut flags, "--sys-drive", value),
            "logpath" => push_opt(&mut flags, "--log-file", value),
            "loglevel" => push_opt(&mut flags, "--log-level", value),
            "format" => push_opt(&mut flags, "--output-format", value),
            "english" => {
                flags.push("--lang".to_string());
                flags.push("en".to_string());
            }
            "quiet" => flags.push("--quiet".to_string()),
            "norestart" => flags.push("--no-restart".to_string()),
            "readonly" => flags.push("--read-only".to_string()),
            "checkintegrity" => flags.push("--check-integrity".to_string()),
            "norpfix" => flags.push("--no-rp-fix".to_string()),
            "commit" => flags.push("--commit".to_string()),
            "discard" => flags.push("--discard".to_string()),
            "append" => flags.push("--append".to_string()),
            "all" => flags.push("--all".to_string()),
            "limitaccess" => flags.push("--limit-access".to_string()),
            "remove" => flags.push("--remove".to_string()),
            "source" => push_opt(&mut flags, "--source", value),
            "featurename" => push_opt(&mut flags, "--feature-name", value),
            "driver" => push_opt(&mut flags, "--driver", value),
            "recurse" => flags.push("--recurse".to_string()),
            "forceunsigned" => flags.push("--force-unsigned".to_string()),
            "packagepath" => push_opt(&mut flags, "--package-path", value),
            "packagename" => push_opt(&mut flags, "--package-name", value),
            "folderpath" => push_opt(&mut flags, "--folder-path", value),
            "dependencypackagepath" => push_opt(&mut flags, "--dependency", value),
            "optionalpackagepath" => push_opt(&mut flags, "--optional", value),
            "licensepath" => push_opt(&mut flags, "--license-path", value),
            "skiplicense" => flags.push("--skip-license".to_string()),
            "customdatapath" => push_opt(&mut flags, "--custom-data", value),
            "region" => push_opt(&mut flags, "--region", value),
            "stubpackageoption" => push_opt(&mut flags, "--stub-option", value),
            "set-allintl" => push_opt(&mut flags, "--all-intl", value),
            "set-uilang" => push_opt(&mut flags, "--ui-lang", value),
            "set-uilangfallback" => push_opt(&mut flags, "--ui-lang-fallback", value),
            "set-syslocale" => push_opt(&mut flags, "--sys-locale", value),
            "set-userlocale" => push_opt(&mut flags, "--user-locale", value),
            "set-inputlocale" => push_opt(&mut flags, "--input-locale", value),
            "set-timezone" => push_opt(&mut flags, "--time-zone", value),
            "set-skuintldefaults" => push_opt(&mut flags, "--sku-intl-defaults", value),
            "?" | "help" => flags.push("--help".to_string()),
            "version" => flags.push("--version".to_string()),
            other => {
                return Err(CrismError::invalid_argument(format!(
                    "unrecognized option '/{other}'"
                )));
            }
        }
    }

    if has_image && has_online {
        return Err(CrismError::invalid_argument(
            "cannot combine /Image and /Online",
        ));
    }
    if has_online {
        return Err(CrismError::unsupported(
            "live operating system servicing (/Online) is outside crism scope",
        ));
    }

    let Some(cmd) = command else {
        if flags.iter().any(|f| f == "--help" || f == "--version") {
            return Ok(Some(flags));
        }
        return Err(CrismError::invalid_argument(
            "no recognized command supplied (run 'crism --help')",
        ));
    };

    let mut out = Vec::with_capacity(cmd.len() + flags.len());
    for part in cmd {
        out.push(part.to_string());
    }
    out.extend(flags);
    Ok(Some(out))
}

fn is_modern_root_token(tok: &str) -> bool {
    matches!(
        tok,
        "image"
            | "wimboot"
            | "ffu"
            | "feature"
            | "driver"
            | "appx"
            | "ppkg"
            | "intl"
            | "-h"
            | "--help"
            | "-V"
            | "--version"
    )
}

fn is_dism_slash_token(arg: &str) -> bool {
    let Some(rest) = arg.strip_prefix('/') else {
        return false;
    };
    if rest.is_empty() || rest.starts_with('/') {
        return false;
    }
    let key_part = rest.split_once(':').map_or(rest, |(k, _)| k);
    !key_part.contains('/')
}

fn push_opt(out: &mut Vec<String>, flag: &str, value: Option<String>) {
    out.push(flag.to_string());
    if let Some(v) = value {
        out.push(v);
    }
}

fn clean_path_arg(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('"');
    trimmed.to_string()
}

fn is_out_of_scope_command(key: &str) -> bool {
    matches!(
        key,
        "add-package"
            | "get-packages"
            | "get-packageinfo"
            | "remove-package"
            | "add-capability"
            | "get-capabilities"
            | "remove-capability"
            | "get-capabilityinfo"
            | "enumerate-rrmps"
            | "get-rrmps"
            | "register-rrmp"
            | "unregister-rrmp"
            | "set-rrmpaltitude"
            | "get-remotemanagementstatus"
            | "set-remotemanagementstatus"
            | "wincs"
            | "add-wincs"
            | "apply-wincs"
            | "query-wincs"
            | "enable-wincs"
            | "disable-wincs"
            | "remove-wincs"
            | "reset-wincs"
    ) || key.starts_with("wincs")
        || key.contains("rrmp")
}

fn map_command(key: &str) -> Option<Vec<&'static str>> {
    match key {
        "get-imageinfo" | "get-wiminfo" => Some(vec!["image", "info"]),
        "list-image" => Some(vec!["image", "list"]),
        "capture-image" => Some(vec!["image", "capture"]),
        "append-image" => Some(vec!["image", "append"]),
        "apply-image" => Some(vec!["image", "apply"]),
        "export-image" => Some(vec!["image", "export"]),
        "delete-image" => Some(vec!["image", "delete"]),
        "split-image" => Some(vec!["image", "split"]),
        "mount-image" => Some(vec!["image", "mount"]),
        "unmount-image" => Some(vec!["image", "unmount"]),
        "commit-image" => Some(vec!["image", "commit"]),
        "remount-image" => Some(vec!["image", "remount"]),
        "get-mountedimageinfo" => Some(vec!["image", "mounts"]),
        "cleanup-mountpoints" | "cleanup-wim" => Some(vec!["image", "cleanup-mounts"]),
        "get-wimbootentry" => Some(vec!["wimboot", "list"]),
        "update-wimbootentry" => Some(vec!["wimboot", "update"]),
        "capture-ffu" => Some(vec!["ffu", "capture"]),
        "apply-ffu" => Some(vec!["ffu", "apply"]),
        "optimize-ffu" => Some(vec!["ffu", "optimize"]),
        "split-ffu" => Some(vec!["ffu", "split"]),
        "get-features" => Some(vec!["feature", "list"]),
        "get-featureinfo" => Some(vec!["feature", "info"]),
        "enable-feature" => Some(vec!["feature", "enable"]),
        "disable-feature" => Some(vec!["feature", "disable"]),
        "get-drivers" => Some(vec!["driver", "list"]),
        "get-driverinfo" => Some(vec!["driver", "info"]),
        "add-driver" => Some(vec!["driver", "add"]),
        "remove-driver" => Some(vec!["driver", "remove"]),
        "export-driver" => Some(vec!["driver", "export"]),
        "get-provisionedappxpackages" => Some(vec!["appx", "list"]),
        "add-provisionedappxpackage" => Some(vec!["appx", "add"]),
        "remove-provisionedappxpackage" => Some(vec!["appx", "remove"]),
        "optimize-provisionedappxpackages" => Some(vec!["appx", "optimize"]),
        "set-provisionedappxdatafile" => Some(vec!["appx", "set-data"]),
        "get-provisioningpackageinfo" => Some(vec!["ppkg", "info"]),
        "add-provisioningpackage" => Some(vec!["ppkg", "add"]),
        "get-intl" => Some(vec!["intl", "get"]),
        "set-allintl"
        | "set-uilang"
        | "set-uilangfallback"
        | "set-syslocale"
        | "set-userlocale"
        | "set-inputlocale"
        | "set-timezone"
        | "set-skuintldefaults" => Some(vec!["intl", "set"]),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::normalize_dism_args;

    fn strs(xs: &[&str]) -> Vec<String> {
        xs.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn modern_command_with_unix_abs_path_is_not_treated_as_dism() {
        let args = strs(&["image", "info", "--file", "/tmp/foo/bar.wim"]);
        let res = normalize_dism_args(&args);
        assert!(matches!(res, Ok(None)));
    }

    #[test]
    fn dism_wimfile_with_unix_abs_path_normalizes_cleanly() {
        let args = strs(&["/Get-WimInfo", "/WimFile:/tmp/foo/bar.wim"]);
        let res = normalize_dism_args(&args);
        assert_eq!(
            res.ok().flatten(),
            Some(strs(&["image", "info", "--file", "/tmp/foo/bar.wim"]))
        );
    }

    #[test]
    fn bare_unix_abs_path_is_not_treated_as_dism() {
        let args = strs(&["/home/user/image.wim"]);
        let res = normalize_dism_args(&args);
        assert!(matches!(res, Ok(None)));
    }
}

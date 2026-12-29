//! Pure-Rust modern subcommand parser for `crism` (no `clap` dependency).
//!
//! Supports all scoped subcommands (`image`, `wimboot`, `ffu`, `feature`, `driver`,
//! `appx`, `ppkg`, `intl`), mutual exclusion validation (`87`), and explicit
//! `Unsupported` (`50`) errors for out-of-scope features (`/Online`, CBS/MSU, RRMP, WinCS).

use std::path::PathBuf;

use crism_core::LogLevel;
use crism_types::{CrismError, Result};

use crate::output::OutputFormat;

/// Original `crism` help text.
pub const HELP_TEXT: &str = "\
crism — Cross-platform offline Windows image & disk tool

USAGE:
  crism <group> <command> [options]

GROUPS:
  image    info | list | capture | append | apply | export | delete | split |
           mount | unmount | commit | remount | mounts | cleanup-mounts
  wimboot  list | update
  ffu      info | capture | apply | optimize | split
  feature  list | info | enable | disable
  driver   list | info | add | remove | export
  appx     list | add | remove | optimize | set-data
  ppkg     info | add
  intl     get | set

GLOBAL OPTIONS:
  --image <path>              Offline image root directory
  --output-format <fmt>       text | table | list | json (default: text)
  --log-file <path>           Append diagnostic logs to file
  --log-level <1..4>          1=errors, 2=warnings, 3=info, 4=debug
  --scratch-dir <path>        Temporary/CoW scratch directory
  --win-dir <name>            Relative Windows directory (default: Windows)
  --sys-drive <label>         System drive label (e.g. C:)
  --quiet                     Suppress non-essential output
  --no-restart                Suppress reboot prompts
  --lang <code>               Output language tag (default: en)
  -h, --help                  Show this help text
  -V, --version               Show version information
";

/// Global CLI options parsed alongside any subcommand.
#[derive(Debug, Clone)]
pub struct GlobalOpts {
    /// Offline image root directory (`--image`).
    pub image: Option<PathBuf>,
    /// Output format (`--output-format`).
    pub format: OutputFormat,
    /// Optional diagnostic log file (`--log-file`).
    pub log_file: Option<PathBuf>,
    /// Log level `1..=4` (`--log-level`).
    pub log_level: LogLevel,
    /// Optional scratch directory (`--scratch-dir`).
    pub scratch_dir: Option<PathBuf>,
    /// Relative Windows directory name (`--win-dir`).
    pub win_dir: String,
    /// Optional system drive label (`--sys-drive`).
    pub sys_drive: Option<String>,
    /// Target architecture for `.inf` selection (`--arch`, default `"amd64"`).
    pub arch: String,
    /// Quiet output mode (`--quiet`).
    pub quiet: bool,
    /// Suppress restart flag (`--no-restart`).
    pub no_restart: bool,
    /// Output language tag (`--lang`).
    pub lang: String,
}

impl Default for GlobalOpts {
    fn default() -> Self {
        Self {
            image: None,
            format: OutputFormat::Text,
            log_file: None,
            log_level: LogLevel::Warnings,
            scratch_dir: None,
            win_dir: "Windows".to_string(),
            sys_drive: None,
            arch: "amd64".to_string(),
            quiet: false,
            no_restart: false,
            lang: "en".to_string(),
        }
    }
}

/// Generic parsed command carrying global options and subcommand flags.
#[derive(Debug, Clone)]
pub struct ParsedArgs {
    /// Global options.
    pub global: GlobalOpts,
    /// Parsed action.
    pub action: Action,
}

/// Dispatched CLI actions across all scoped groups.
#[derive(Debug, Clone)]
#[cfg_attr(not(feature = "servicing"), allow(dead_code))]
pub enum Action {
    /// Print help text (`0`).
    Help,
    /// Print version string (`0`).
    Version,
    /// `image info`.
    ImageInfo {
        /// Archive path.
        file: PathBuf,
        /// Optional integrity check flag.
        check_integrity: bool,
    },
    /// `image list`.
    ImageList {
        /// Archive path.
        file: PathBuf,
        /// 1-based image index (default `1`).
        index: u32,
    },
    /// `image capture` / `image append`.
    ImageCapture {
        /// Source directory.
        capture_dir: PathBuf,
        /// Target WIM file.
        file: PathBuf,
        /// Image name.
        name: String,
        /// Optional image description.
        description: Option<String>,
        /// Optional compression mode (`none|fast|max|recovery`).
        compress: Option<String>,
        /// Append mode.
        append: bool,
    },
    /// `image apply`.
    ImageApply {
        /// Source WIM/SWM/ESD path.
        file: PathBuf,
        /// Optional split WIM (`.swm`) file or wildcard pattern (`--swm-file`).
        swm_file: Option<PathBuf>,
        /// 1-based image index (default `1`).
        index: u32,
        /// Destination directory.
        apply_dir: PathBuf,
        /// Verify SHA-1 integrity table.
        check_integrity: bool,
        /// Disable `RP_FIX`.
        no_rp_fix: bool,
    },
    /// `image export`.
    ImageExport {
        /// Source WIM file.
        file: PathBuf,
        /// 1-based image index.
        index: u32,
        /// Destination WIM file.
        dst_file: PathBuf,
    },
    /// `image delete`.
    ImageDelete {
        /// Target WIM file.
        file: PathBuf,
        /// 1-based image index.
        index: u32,
    },
    /// `image split`.
    ImageSplit {
        /// Source WIM file.
        file: PathBuf,
        /// Output base `.swm` path.
        swm_file: PathBuf,
        /// Max part size in MiB.
        file_size_mb: u64,
    },
    /// `image mount`.
    ImageMount {
        /// Source WIM/ESD file.
        file: PathBuf,
        /// 1-based image index.
        index: u32,
        /// Mount directory.
        mount_dir: PathBuf,
        /// Read-only mount flag.
        read_only: bool,
        /// Integrity check flag.
        check_integrity: bool,
    },
    /// `image unmount` / `image commit` / `image remount`.
    ImageUnmount {
        /// Mount directory.
        mount_dir: PathBuf,
        /// Commit CoW layer.
        commit: bool,
        /// Append as new image index when committing.
        append: bool,
    },
    /// `image mounts`.
    ImageMounts,
    /// `image cleanup-mounts`.
    ImageCleanupMounts,
    /// `wimboot list|update`.
    Wimboot {
        /// Subcommand (`list` or `update`).
        sub: String,
    },
    /// `ffu info`.
    FfuInfo {
        /// FFU path.
        file: PathBuf,
        /// Verify SHA-256 table.
        check_integrity: bool,
    },
    /// `ffu split`.
    FfuSplit {
        /// FFU path.
        file: PathBuf,
        /// Output `.sfu` base path.
        swm_file: PathBuf,
        /// Max part size in MiB.
        file_size_mb: u64,
    },
    /// `ffu capture|apply|optimize`.
    FfuOp {
        /// Subcommand name.
        sub: String,
    },
    /// `feature list`.
    FeatureList,
    /// `feature info`.
    FeatureInfo {
        /// Feature name.
        feature_name: String,
    },
    /// `feature enable`.
    FeatureEnable {
        /// One or more feature names.
        feature_names: Vec<String>,
        /// Enable parent chain recursively.
        all: bool,
        /// Optional payload source path.
        source: Option<PathBuf>,
    },
    /// `feature disable`.
    FeatureDisable {
        /// One or more feature names.
        feature_names: Vec<String>,
        /// Remove WinSxS payload flag.
        remove: bool,
    },
    /// `driver list`.
    DriverList {
        /// Include inbox drivers.
        all: bool,
    },
    /// `driver info`.
    DriverInfo {
        /// Published `oem<N>.inf` name.
        driver: String,
    },
    /// `driver add`.
    DriverAdd {
        /// INF file or directory.
        driver: PathBuf,
        /// Recurse into subdirectories.
        recurse: bool,
        /// Allow unsigned driver when custom verifier rejects.
        force_unsigned: bool,
    },
    /// `driver remove`.
    DriverRemove {
        /// Published `oem<N>.inf` name.
        driver: String,
    },
    /// `driver export`.
    DriverExport {
        /// Destination folder.
        destination: PathBuf,
    },
    /// `appx list`.
    AppxList,
    /// `appx add`.
    AppxAdd {
        /// Package path or folder.
        package_path: Option<PathBuf>,
        /// Package full name.
        package_name: Option<String>,
        /// Skip license check.
        skip_license: bool,
        /// Optional license path.
        license_path: Option<PathBuf>,
        /// Optional regions string.
        region: Option<String>,
        /// Optional stub option (`InstallFull`/`InstallStub`).
        stub_option: Option<String>,
        /// Optional dependencies.
        dependencies: Vec<String>,
        /// Optional packages.
        optionals: Vec<String>,
        /// Optional custom data path.
        custom_data: Option<PathBuf>,
    },
    /// `appx remove`.
    AppxRemove {
        /// Full package name.
        package_name: String,
    },
    /// `appx optimize`.
    AppxOptimize,
    /// `appx set-data`.
    AppxSetData {
        /// Full package name.
        package_name: String,
        /// Custom data file path.
        custom_data: PathBuf,
    },
    /// `ppkg info`.
    PpkgInfo {
        /// `.ppkg` path.
        package_path: PathBuf,
    },
    /// `ppkg add`.
    PpkgAdd {
        /// `.ppkg` path.
        package_path: PathBuf,
    },
    /// `intl get`.
    IntlGet,
    /// `intl set`.
    IntlSet {
        /// `--all-intl`.
        all_intl: Option<String>,
        /// `--ui-lang`.
        ui_lang: Option<String>,
        /// `--ui-lang-fallback`.
        ui_lang_fallback: Option<String>,
        /// `--sys-locale`.
        sys_locale: Option<String>,
        /// `--user-locale`.
        user_locale: Option<String>,
        /// `--input-locale`.
        input_locale: Option<String>,
        /// `--time-zone`.
        time_zone: Option<String>,
        /// `--sku-intl-defaults`.
        sku_intl_defaults: Option<String>,
    },
}

/// Parses raw argv (excluding argv[0]) into [`ParsedArgs`].
pub fn parse_args(raw: &[String]) -> Result<ParsedArgs> {
    if raw.is_empty() {
        return Ok(ParsedArgs {
            global: GlobalOpts::default(),
            action: Action::Help,
        });
    }

    #[cfg(feature = "dism-aliases")]
    let normalized_storage = crate::dism_compat::normalize_dism_args(raw)?;
    #[cfg(feature = "dism-aliases")]
    let args: &[String] = normalized_storage.as_deref().unwrap_or(raw);
    #[cfg(not(feature = "dism-aliases"))]
    let args: &[String] = raw;

    let mut global = GlobalOpts::default();
    let mut positional: Vec<String> = Vec::new();
    let mut has_online = false;
    let mut has_index = false;
    let mut has_name = false;
    let mut has_commit = false;
    let mut has_discard = false;
    let mut has_license_path = false;
    let mut has_skip_license = false;

    let mut file: Option<PathBuf> = None;
    let mut dst_file: Option<PathBuf> = None;
    let mut swm_file: Option<PathBuf> = None;
    let mut index: Option<u32> = None;
    let mut name: Option<String> = None;
    let mut description: Option<String> = None;
    let mut compress: Option<String> = None;
    let mut apply_dir: Option<PathBuf> = None;
    let mut capture_dir: Option<PathBuf> = None;
    let mut mount_dir: Option<PathBuf> = None;
    let mut destination: Option<PathBuf> = None;
    let mut file_size_mb: Option<u64> = None;
    let mut check_integrity = false;
    let mut no_rp_fix = false;
    let mut read_only = false;
    let mut append = false;
    let mut all = false;
    let mut remove = false;
    let mut source: Option<PathBuf> = None;
    let mut feature_names: Vec<String> = Vec::new();
    let mut driver: Option<String> = None;
    let mut recurse = false;
    let mut force_unsigned = false;
    let mut package_path: Option<PathBuf> = None;
    let mut package_name: Option<String> = None;
    let mut folder_path: Option<PathBuf> = None;
    let mut dependencies: Vec<String> = Vec::new();
    let mut optionals: Vec<String> = Vec::new();
    let mut license_path: Option<PathBuf> = None;
    let mut custom_data: Option<PathBuf> = None;
    let mut region: Option<String> = None;
    let mut stub_option: Option<String> = None;
    let mut all_intl: Option<String> = None;
    let mut ui_lang: Option<String> = None;
    let mut ui_lang_fallback: Option<String> = None;
    let mut sys_locale: Option<String> = None;
    let mut user_locale: Option<String> = None;
    let mut input_locale: Option<String> = None;
    let mut time_zone: Option<String> = None;
    let mut sku_intl_defaults: Option<String> = None;

    let mut i = 0usize;
    while i < args.len() {
        let tok = args[i].as_str();
        match tok {
            "-h" | "--help" => {
                return Ok(ParsedArgs {
                    global,
                    action: Action::Help,
                });
            }
            "-V" | "--version" => {
                return Ok(ParsedArgs {
                    global,
                    action: Action::Version,
                });
            }
            "--online" => has_online = true,
            "--quiet" => global.quiet = true,
            "--no-restart" => global.no_restart = true,
            "--check-integrity" => check_integrity = true,
            "--no-rp-fix" => no_rp_fix = true,
            "--read-only" => read_only = true,
            "--commit" => has_commit = true,
            "--discard" => has_discard = true,
            "--append" => append = true,
            "--all" => all = true,
            "--limit-access" => {}
            "--remove" => remove = true,
            "--recurse" => recurse = true,
            "--force-unsigned" => force_unsigned = true,
            "--skip-license" => has_skip_license = true,
            "--image" => {
                global.image = Some(PathBuf::from(clean_arg(take_val(args, &mut i, tok)?)))
            }
            "--output-format" => {
                let raw_fmt = take_val(args, &mut i, tok)?;
                global.format = OutputFormat::parse(&raw_fmt).ok_or_else(|| {
                    CrismError::invalid_argument(format!(
                        "unsupported output format '{raw_fmt}' (expected text|table|list|json)"
                    ))
                })?;
            }
            "--log-file" => {
                global.log_file = Some(PathBuf::from(clean_arg(take_val(args, &mut i, tok)?)))
            }
            "--log-level" => {
                let raw_lvl = take_val(args, &mut i, tok)?;
                let parsed = raw_lvl
                    .parse::<u8>()
                    .ok()
                    .and_then(LogLevel::from_u8)
                    .ok_or_else(|| {
                        CrismError::invalid_argument(format!(
                            "invalid --log-level '{raw_lvl}' (expected 1..=4)"
                        ))
                    })?;
                global.log_level = parsed;
            }
            "--scratch-dir" => {
                global.scratch_dir = Some(PathBuf::from(clean_arg(take_val(args, &mut i, tok)?)))
            }
            "--win-dir" => global.win_dir = clean_arg(take_val(args, &mut i, tok)?),
            "--sys-drive" => global.sys_drive = Some(clean_arg(take_val(args, &mut i, tok)?)),
            "--arch" => global.arch = clean_arg(take_val(args, &mut i, tok)?),
            "--lang" => global.lang = take_val(args, &mut i, tok)?,
            "--file" => file = Some(PathBuf::from(clean_arg(take_val(args, &mut i, tok)?))),
            "--dst-file" => dst_file = Some(PathBuf::from(clean_arg(take_val(args, &mut i, tok)?))),
            "--swm-file" => swm_file = Some(PathBuf::from(clean_arg(take_val(args, &mut i, tok)?))),
            "--index" => {
                has_index = true;
                let raw_idx = take_val(args, &mut i, tok)?;
                index = Some(raw_idx.parse::<u32>().map_err(|_| {
                    CrismError::invalid_argument(format!("invalid --index '{raw_idx}'"))
                })?);
            }
            "--name" => {
                has_name = true;
                name = Some(take_val(args, &mut i, tok)?);
            }
            "--description" => description = Some(take_val(args, &mut i, tok)?),
            "--compress" => compress = Some(take_val(args, &mut i, tok)?),
            "--apply-dir" => {
                apply_dir = Some(PathBuf::from(clean_arg(take_val(args, &mut i, tok)?)))
            }
            "--capture-dir" => {
                capture_dir = Some(PathBuf::from(clean_arg(take_val(args, &mut i, tok)?)))
            }
            "--mount-dir" => {
                mount_dir = Some(PathBuf::from(clean_arg(take_val(args, &mut i, tok)?)))
            }
            "--destination" => {
                destination = Some(PathBuf::from(clean_arg(take_val(args, &mut i, tok)?)))
            }
            "--file-size-mb" | "--file-size" => {
                let raw_sz = take_val(args, &mut i, tok)?;
                file_size_mb = Some(raw_sz.parse::<u64>().map_err(|_| {
                    CrismError::invalid_argument(format!("invalid {tok} '{raw_sz}'"))
                })?);
            }
            "--source" => source = Some(PathBuf::from(clean_arg(take_val(args, &mut i, tok)?))),
            "--feature-name" => feature_names.push(take_val(args, &mut i, tok)?),
            "--driver" => driver = Some(clean_arg(take_val(args, &mut i, tok)?)),
            "--package-path" => {
                package_path = Some(PathBuf::from(clean_arg(take_val(args, &mut i, tok)?)))
            }
            "--package-name" => package_name = Some(take_val(args, &mut i, tok)?),
            "--folder-path" => {
                folder_path = Some(PathBuf::from(clean_arg(take_val(args, &mut i, tok)?)))
            }
            "--dependency" => dependencies.push(clean_arg(take_val(args, &mut i, tok)?)),
            "--optional" => optionals.push(clean_arg(take_val(args, &mut i, tok)?)),
            "--license-path" => {
                has_license_path = true;
                license_path = Some(PathBuf::from(clean_arg(take_val(args, &mut i, tok)?)));
            }
            "--custom-data" => {
                custom_data = Some(PathBuf::from(clean_arg(take_val(args, &mut i, tok)?)))
            }
            "--region" => region = Some(take_val(args, &mut i, tok)?),
            "--stub-option" => stub_option = Some(take_val(args, &mut i, tok)?),
            "--all-intl" => all_intl = Some(take_val(args, &mut i, tok)?),
            "--ui-lang" => ui_lang = Some(take_val(args, &mut i, tok)?),
            "--ui-lang-fallback" => ui_lang_fallback = Some(take_val(args, &mut i, tok)?),
            "--sys-locale" => sys_locale = Some(take_val(args, &mut i, tok)?),
            "--user-locale" => user_locale = Some(take_val(args, &mut i, tok)?),
            "--input-locale" => input_locale = Some(take_val(args, &mut i, tok)?),
            "--time-zone" => time_zone = Some(take_val(args, &mut i, tok)?),
            "--sku-intl-defaults" => sku_intl_defaults = Some(take_val(args, &mut i, tok)?),
            other if other.starts_with('-') => {
                return Err(CrismError::invalid_argument(format!(
                    "unrecognized option '{other}'"
                )));
            }
            other if other.starts_with('/') => {
                return Err(CrismError::unsupported(format!(
                    "slash option '{other}' requires build with --features dism-aliases"
                )));
            }
            pos => positional.push(pos.to_string()),
        }
        i += 1;
    }

    // Mutual exclusions (`06 §2.5` -> exit 87).
    if global.image.is_some() && has_online {
        return Err(CrismError::invalid_argument(
            "cannot combine --image and --online",
        ));
    }
    if has_online {
        return Err(CrismError::unsupported(
            "live operating system servicing (--online) is outside crism scope",
        ));
    }
    if has_index && has_name {
        return Err(CrismError::invalid_argument(
            "cannot combine --index and --name",
        ));
    }
    if has_commit && has_discard {
        return Err(CrismError::invalid_argument(
            "cannot combine --commit and --discard",
        ));
    }
    if has_license_path && has_skip_license {
        return Err(CrismError::invalid_argument(
            "cannot combine --license-path and --skip-license",
        ));
    }

    let group = positional
        .first()
        .map(|s| s.to_ascii_lowercase())
        .ok_or_else(|| {
            CrismError::invalid_argument("missing command group (run 'crism --help')")
        })?;
    let sub = positional
        .get(1)
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    let action = match (group.as_str(), sub.as_str()) {
        ("image", "info") => Action::ImageInfo {
            file: require(file, "--file")?,
            check_integrity,
        },
        ("image", "list") => Action::ImageList {
            file: require(file, "--file")?,
            index: index.unwrap_or(1),
        },
        ("image", "capture") => Action::ImageCapture {
            capture_dir: require(capture_dir, "--capture-dir")?,
            file: require(file, "--file")?,
            name: require(name, "--name")?,
            description,
            compress,
            append: false,
        },
        ("image", "append") => Action::ImageCapture {
            capture_dir: require(capture_dir, "--capture-dir")?,
            file: require(file, "--file")?,
            name: require(name, "--name")?,
            description,
            compress,
            append: true,
        },
        ("image", "apply") => Action::ImageApply {
            file: require(file, "--file")?,
            swm_file,
            index: index.unwrap_or(1),
            apply_dir: require(apply_dir, "--apply-dir")?,
            check_integrity,
            no_rp_fix,
        },
        ("image", "export") => Action::ImageExport {
            file: require(file, "--file")?,
            index: index.unwrap_or(1),
            dst_file: require(dst_file, "--dst-file")?,
        },
        ("image", "delete") => Action::ImageDelete {
            file: require(file, "--file")?,
            index: require(index, "--index")?,
        },
        ("image", "split") => Action::ImageSplit {
            file: require(file, "--file")?,
            swm_file: require(swm_file, "--swm-file")?,
            file_size_mb: require(file_size_mb, "--file-size-mb")?,
        },
        ("image", "mount") => Action::ImageMount {
            file: require(file, "--file")?,
            index: index.unwrap_or(1),
            mount_dir: require(mount_dir, "--mount-dir")?,
            read_only,
            check_integrity,
        },
        ("image", "unmount") => Action::ImageUnmount {
            mount_dir: require(mount_dir, "--mount-dir")?,
            commit: has_commit,
            append,
        },
        ("image", "commit") => Action::ImageUnmount {
            mount_dir: require(mount_dir, "--mount-dir")?,
            commit: true,
            append,
        },
        ("image", "remount") => Action::ImageUnmount {
            mount_dir: require(mount_dir, "--mount-dir")?,
            commit: false,
            append: false,
        },
        ("image", "mounts") => Action::ImageMounts,
        ("image", "cleanup-mounts") => Action::ImageCleanupMounts,
        ("wimboot", s @ ("list" | "update")) => Action::Wimboot { sub: s.to_string() },
        ("ffu", "info") => Action::FfuInfo {
            file: require(file, "--file")?,
            check_integrity,
        },
        ("ffu", "split") => Action::FfuSplit {
            file: require(file, "--file")?,
            swm_file: require(swm_file, "--swm-file")?,
            file_size_mb: require(file_size_mb, "--file-size-mb")?,
        },
        ("ffu", s @ ("capture" | "apply" | "optimize")) => Action::FfuOp { sub: s.to_string() },
        ("feature", "list") => Action::FeatureList,
        ("feature", "info") => {
            let fname = feature_names
                .into_iter()
                .next()
                .ok_or_else(|| CrismError::invalid_argument("missing required --feature-name"))?;
            Action::FeatureInfo {
                feature_name: fname,
            }
        }
        ("feature", "enable") => {
            if feature_names.is_empty() {
                return Err(CrismError::invalid_argument(
                    "missing required --feature-name",
                ));
            }
            Action::FeatureEnable {
                feature_names,
                all,
                source,
            }
        }
        ("feature", "disable") => {
            if feature_names.is_empty() {
                return Err(CrismError::invalid_argument(
                    "missing required --feature-name",
                ));
            }
            Action::FeatureDisable {
                feature_names,
                remove,
            }
        }
        ("driver", "list") => Action::DriverList { all },
        ("driver", "info") => Action::DriverInfo {
            driver: require(driver, "--driver")?,
        },
        ("driver", "add") => Action::DriverAdd {
            driver: PathBuf::from(require(driver, "--driver")?),
            recurse,
            force_unsigned,
        },
        ("driver", "remove") => Action::DriverRemove {
            driver: require(driver, "--driver")?,
        },
        ("driver", "export") => Action::DriverExport {
            destination: require(destination, "--destination")?,
        },
        ("appx", "list") => Action::AppxList,
        ("appx", "add") => Action::AppxAdd {
            package_path: package_path.or(folder_path),
            package_name,
            skip_license: has_skip_license,
            license_path,
            region,
            stub_option,
            dependencies,
            optionals,
            custom_data,
        },
        ("appx", "remove") => Action::AppxRemove {
            package_name: require(package_name, "--package-name")?,
        },
        ("appx", "optimize") => Action::AppxOptimize,
        ("appx", "set-data") => Action::AppxSetData {
            package_name: require(package_name, "--package-name")?,
            custom_data: require(custom_data, "--custom-data")?,
        },
        ("ppkg", "info") => Action::PpkgInfo {
            package_path: require(package_path, "--package-path")?,
        },
        ("ppkg", "add") => Action::PpkgAdd {
            package_path: require(package_path, "--package-path")?,
        },
        ("intl", "get") => Action::IntlGet,
        ("intl", "set") => Action::IntlSet {
            all_intl,
            ui_lang,
            ui_lang_fallback,
            sys_locale,
            user_locale,
            input_locale,
            time_zone,
            sku_intl_defaults,
        },
        (g, s) => {
            return Err(CrismError::invalid_argument(format!(
                "unknown command '{g} {s}' (run 'crism --help')"
            )));
        }
    };

    Ok(ParsedArgs { global, action })
}

fn take_val(args: &[String], idx: &mut usize, flag: &str) -> Result<String> {
    let next = idx.saturating_add(1);
    let val = args
        .get(next)
        .ok_or_else(|| CrismError::invalid_argument(format!("option '{flag}' expects a value")))?;
    *idx = next;
    Ok(val.clone())
}

fn require<T>(val: Option<T>, flag: &str) -> Result<T> {
    val.ok_or_else(|| CrismError::invalid_argument(format!("missing required option '{flag}'")))
}

fn clean_arg(raw: String) -> String {
    raw.trim().trim_matches('"').to_string()
}

#![forbid(unsafe_code)]
//! Original cross-platform `crism` command-line executable.

mod cli;
#[cfg(feature = "dism-aliases")]
mod dism_compat;
mod output;

use std::io::Write;
use std::path::PathBuf;

use crism_core::{CrismConfig, CrismSession, LogLevel};
use crism_types::{CrismError, ErrorCategory, Result};

use crate::cli::{Action, ParsedArgs, HELP_TEXT};
use crate::output::{FileLogger, OutputFormat, OutputFormatter};

fn main() {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    let parsed = match cli::parse_args(&raw_args) {
        Ok(p) => p,
        Err(err) => {
            let fmt = detect_output_format(&raw_args);
            OutputFormatter {
                format: fmt,
                quiet: false,
            }
            .emit_error(&err);
            exit_with_category(err.category());
        }
    };

    let formatter = OutputFormatter {
        format: parsed.global.format,
        quiet: parsed.global.quiet,
    };
    let logger = FileLogger::new(parsed.global.log_file.clone(), parsed.global.log_level);
    logger.log(LogLevel::Info, &format!("dispatching {:?}", parsed.action));

    match dispatch(parsed, formatter, &logger) {
        Ok(cat) => exit_with_category(cat),
        Err(err) => {
            logger.log(LogLevel::Errors, &err.to_string());
            formatter.emit_error(&err);
            exit_with_category(err.category());
        }
    }
}

fn exit_with_category(category: ErrorCategory) -> ! {
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    #[cfg(windows)]
    {
        std::process::exit(category.dism_exit_code() as i32);
    }
    #[cfg(not(windows))]
    {
        std::process::exit(i32::from(category.posix_exit_code()));
    }
}

fn detect_output_format(raw: &[String]) -> OutputFormat {
    let mut i = 0usize;
    while i < raw.len() {
        let s = raw[i].as_str();
        if s == "--output-format" {
            if let Some(next) = raw.get(i + 1) {
                if let Some(fmt) = OutputFormat::parse(next) {
                    return fmt;
                }
            }
        } else if let Some(rest) = s.to_ascii_lowercase().strip_prefix("/format:") {
            if let Some(fmt) = OutputFormat::parse(rest) {
                return fmt;
            }
        }
        i += 1;
    }
    OutputFormat::Text
}

fn dispatch(
    parsed: ParsedArgs,
    fmt: OutputFormatter,
    logger: &FileLogger,
) -> Result<ErrorCategory> {
    let cfg = CrismConfig {
        image_root: parsed.global.image.clone(),
        scratch_dir: parsed.global.scratch_dir.clone(),
        win_dir: parsed.global.win_dir.clone(),
        sys_drive: parsed.global.sys_drive.clone(),
        log_level: parsed.global.log_level,
        log_file: parsed.global.log_file.clone(),
        target_arch: parsed.global.arch.clone(),
        quiet: parsed.global.quiet,
        ..CrismConfig::default()
    };
    let session = CrismSession::new(cfg);

    match parsed.action {
        Action::Help => {
            print!("{HELP_TEXT}");
            Ok(ErrorCategory::Success)
        }
        Action::Version => {
            println!("crism {}", crism_core::VERSION);
            Ok(ErrorCategory::Success)
        }
        Action::ImageInfo {
            file,
            check_integrity,
        } => {
            let info = crism_core::image_info(&file, check_integrity)?;
            let text = match fmt.format {
                OutputFormat::List => format!(
                    "Path         : {}\nVersion      : {}\nCompression  : {}\nImages       : {}\nBootIndex    : {}\nPart         : {}/{}\nIntegrity    : {}",
                    info.path,
                    info.version_hex,
                    info.compression,
                    info.image_count,
                    info.boot_index,
                    info.part_number,
                    info.total_parts,
                    info.has_integrity_table
                ),
                _ => format!(
                    "Image '{}' | version={} | compression={} | count={} | boot={}",
                    info.path,
                    info.version_hex,
                    info.compression,
                    info.image_count,
                    info.boot_index
                ),
            };
            fmt.emit_success(ErrorCategory::Success, "image info ok", &[], Some(info), &text);
            Ok(ErrorCategory::Success)
        }
        Action::ImageList { file, index } => {
            let entries = crism_core::image_list(&file, index)?;
            let mut text = String::new();
            match fmt.format {
                OutputFormat::Table => {
                    text.push_str("TYPE  ATTR        ADS  PATH\n");
                    for e in &entries {
                        let ty = if e.is_dir { "DIR " } else { "FILE" };
                        text.push_str(&format!(
                            "{ty}  0x{:08X}  {:>3}  {}\n",
                            e.attributes, e.ads_count, e.path
                        ));
                    }
                }
                _ => {
                    for e in &entries {
                        text.push_str(&format!("{}\n", e.path));
                    }
                }
            }
            fmt.emit_success(
                ErrorCategory::Success,
                &format!("listed {} entries", entries.len()),
                &[],
                Some(entries),
                text.trim_end(),
            );
            Ok(ErrorCategory::Success)
        }
        Action::ImageCapture {
            capture_dir,
            file,
            name,
            description,
            compress,
            append,
        } => {
            let mode = compress.as_deref().unwrap_or("max");
            let new_idx = crism_core::image_capture_with_compression(
                &capture_dir,
                &file,
                &name,
                description.as_deref(),
                append,
                mode,
            )?;
            fmt.emit_success(
                ErrorCategory::Success,
                &format!("captured image index {new_idx}"),
                &[],
                Some(new_idx),
                &format!(
                    "Captured '{}' into '{}' as index {new_idx} (compress={mode})",
                    capture_dir.display(),
                    file.display()
                ),
            );
            Ok(ErrorCategory::Success)
        }
        Action::ImageApply {
            file,
            swm_file,
            index,
            apply_dir,
            check_integrity,
            no_rp_fix,
        } => {
            let count = if let Some(ref swm) = swm_file {
                let raw = swm.to_string_lossy();
                let target = if raw.contains('*') || raw.contains('?') {
                    file.as_path()
                } else {
                    swm.as_path()
                };
                crism_core::image_apply_swm(target, index, &apply_dir, check_integrity, no_rp_fix)?
            } else {
                crism_core::image_apply(&file, index, &apply_dir, check_integrity, no_rp_fix)?
            };
            fmt.emit_success(
                ErrorCategory::Success,
                &format!("applied {count} entries"),
                &[],
                Some(count),
                &format!("Applied {count} entries to '{}'", apply_dir.display()),
            );
            Ok(ErrorCategory::Success)
        }
        Action::ImageExport {
            file,
            index,
            dst_file,
        } => {
            let new_idx = crism_core::image_export(&file, index, &dst_file)?;
            fmt.emit_success(
                ErrorCategory::Success,
                &format!("exported to index {new_idx}"),
                &[],
                Some(new_idx),
                &format!("Exported index {index} to '{}' (index {new_idx})", dst_file.display()),
            );
            Ok(ErrorCategory::Success)
        }
        Action::ImageDelete { file, index } => {
            let kept = crism_core::image_delete(&file, index)?;
            fmt.emit_success(
                ErrorCategory::Success,
                &format!("deleted index {index}; remaining={kept}"),
                &[],
                Some(kept),
                &format!("Deleted index {index} from '{}'; remaining images: {kept}", file.display()),
            );
            Ok(ErrorCategory::Success)
        }
        Action::ImageSplit {
            file,
            swm_file,
            file_size_mb,
        } => {
            let parts = crism_core::image_split(&file, &swm_file, file_size_mb)?;
            let names: Vec<String> = parts.iter().map(|p| p.display().to_string()).collect();
            fmt.emit_success(
                ErrorCategory::Success,
                &format!("split into {} parts", names.len()),
                &[],
                Some(names.clone()),
                &format!("Split into {} part(s):\n{}", names.len(), names.join("\n")),
            );
            Ok(ErrorCategory::Success)
        }
        Action::ImageMount {
            file,
            index,
            mount_dir,
            read_only,
            check_integrity,
        } => {
            let id = crism_core::image_mount(
                &session,
                &file,
                index,
                &mount_dir,
                read_only,
                check_integrity,
            )?;
            fmt.emit_success(
                ErrorCategory::Success,
                "mounted",
                &[],
                Some(id.0.to_string()),
                &format!("Mounted '{}' (index {index}) at '{}' [id={}]", file.display(), mount_dir.display(), id.0),
            );
            Ok(ErrorCategory::Success)
        }
        Action::ImageUnmount {
            mount_dir,
            commit,
            append,
        } => {
            crism_core::image_unmount(&session, &mount_dir, commit, append)?;
            fmt.emit_success::<()>(
                ErrorCategory::Success,
                "unmounted",
                &[],
                None,
                &format!("Unmounted '{}' (commit={commit}, append={append})", mount_dir.display()),
            );
            Ok(ErrorCategory::Success)
        }
        Action::ImageMounts => {
            let list = crism_core::image_list_mounts(&session)?;
            fmt.emit_success(
                ErrorCategory::Success,
                &format!("{} active mount(s)", list.len()),
                &[],
                Some(list.clone()),
                &format!("{} mount record(s)", list.len()),
            );
            Ok(ErrorCategory::Success)
        }
        Action::ImageCleanupMounts => {
            let cleaned = crism_core::image_cleanup_mounts(&session)?;
            let ids: Vec<String> = cleaned.iter().map(|m| m.0.to_string()).collect();
            fmt.emit_success(
                ErrorCategory::Success,
                &format!("cleaned {} stale mount(s)", ids.len()),
                &[],
                Some(ids.clone()),
                &format!("Cleaned {} stale mount record(s)", ids.len()),
            );
            Ok(ErrorCategory::Success)
        }
        Action::Wimboot { sub } => Err(CrismError::unsupported(format!(
            "wimboot '{sub}' requires native Windows WOF ioctl support (compile with --features ntfs-windows)"
        ))),
        Action::FfuInfo {
            file,
            check_integrity,
        } => {
            let summary = crism_core::ffu_info(&file, check_integrity)?;
            fmt.emit_success(ErrorCategory::Success, &summary, &[], Some(summary.clone()), &summary);
            Ok(ErrorCategory::Success)
        }
        Action::FfuSplit {
            file,
            swm_file,
            file_size_mb,
        } => {
            let out_dir = swm_file
                .parent()
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("."));
            let stem = swm_file
                .file_stem()
                .and_then(|s| s.to_str())
                .ok_or_else(|| CrismError::invalid_argument("invalid .sfu output name"))?;
            let parts = crism_core::ffu_split(&file, &out_dir, stem, file_size_mb)?;
            let names: Vec<String> = parts.iter().map(|p| p.display().to_string()).collect();
            fmt.emit_success(
                ErrorCategory::Success,
                &format!("split FFU into {} part(s)", names.len()),
                &[],
                Some(names.clone()),
                &names.join("\n"),
            );
            Ok(ErrorCategory::Success)
        }
        Action::FfuOp { sub } => Err(CrismError::unsupported(format!(
            "ffu '{sub}' against raw block devices is gated for safety; use crism-disk API directly"
        ))),
        other => dispatch_servicing(other, &session, fmt, logger),
    }
}

#[cfg(not(feature = "dism-aliases"))]
#[allow(dead_code)]
fn _unused_alias_check() {}

#[cfg(not(any(feature = "dism-aliases", feature = "default")))]
#[allow(dead_code)]
fn _no_default_check() {}

fn dispatch_servicing(
    action: Action,
    session: &CrismSession,
    fmt: OutputFormatter,
    _logger: &FileLogger,
) -> Result<ErrorCategory> {
    if !crism_core::servicing_available() {
        return Err(CrismError::unsupported(
            "offline servicing is disabled in this build (compile with --features servicing)",
        ));
    }

    #[cfg(feature = "servicing")]
    {
        use crism_core::hive::OfflineHiveStore;
        use crism_core::servicing::{
            AppxStoreManager, DriverStoreManager, FeatureManager, IntlManager, PendingXmlWriter,
            PpkgHandler,
        };
        use crism_types::{HiveName, HiveStore};

        let image_root = session.config.image_root.as_deref().ok_or_else(|| {
            CrismError::invalid_argument("missing required --image <path> for offline servicing")
        })?;

        match action {
            Action::FeatureList => {
                let mut store = OfflineHiveStore::open_read_only(image_root);
                let sw = store.open_hive(HiveName::Software)?;
                let features = FeatureManager::get_features(&store, sw)?;
                let rows: Vec<serde_json::Value> = features
                    .iter()
                    .map(|f| {
                        serde_json::json!({
                            "name": f.name,
                            "cbs_state": f.cbs_state as i32,
                            "dism_state": f.dism_state as i32,
                            "payload_present": f.payload_present,
                            "requires_custom_action": f.requires_custom_action,
                        })
                    })
                    .collect();
                let text: Vec<String> = features
                    .iter()
                    .map(|f| format!("{}: {:?}", f.name, f.dism_state))
                    .collect();
                fmt.emit_success(
                    ErrorCategory::Success,
                    &format!("{} feature(s)", rows.len()),
                    &[],
                    Some(rows),
                    &text.join("\n"),
                );
                Ok(ErrorCategory::Success)
            }
            Action::FeatureInfo { feature_name } => {
                let mut store = OfflineHiveStore::open_read_only(image_root);
                let sw = store.open_hive(HiveName::Software)?;
                let f = FeatureManager::get_feature_info(&store, sw, &feature_name)?;
                let payload = serde_json::json!({
                    "name": f.name,
                    "cbs_state": f.cbs_state as i32,
                    "dism_state": f.dism_state as i32,
                    "parents": f.parents,
                    "payload_present": f.payload_present,
                    "requires_custom_action": f.requires_custom_action,
                });
                fmt.emit_success(
                    ErrorCategory::Success,
                    &f.name,
                    &[],
                    Some(payload),
                    &format!(
                        "{}: {:?} (CBS={})",
                        f.name, f.dism_state, f.cbs_state as i32
                    ),
                );
                Ok(ErrorCategory::Success)
            }
            Action::FeatureEnable {
                feature_names,
                all,
                source,
            } => {
                let mut store = OfflineHiveStore::new(image_root);
                let sw = store.open_hive(HiveName::Software)?;
                let mut pending = PendingXmlWriter::new();
                let mut warnings = Vec::new();
                let mut reboot = false;
                for name in &feature_names {
                    let out = FeatureManager::enable_feature(
                        &mut store,
                        sw,
                        name,
                        all,
                        source.as_deref(),
                        &mut pending,
                    )?;
                    match out {
                        crism_core::servicing::ServicingOutcome::Applied { warnings: w } => {
                            warnings.extend(w);
                        }
                        crism_core::servicing::ServicingOutcome::PendingReboot {
                            warnings: w,
                            ..
                        } => {
                            warnings.extend(w);
                            reboot = true;
                        }
                    }
                }
                if reboot {
                    let _ = pending.write_to_image(image_root)?;
                    if let Ok(sys) = store.open_hive(HiveName::System) {
                        let _ = pending.register_setup_execute(&mut store, sys);
                    }
                }
                store.commit_all()?;
                let cat = if reboot {
                    ErrorCategory::SuccessPendingReboot
                } else {
                    ErrorCategory::Success
                };
                fmt.emit_success::<()>(
                    cat,
                    if reboot {
                        "staged for first boot in pending.xml"
                    } else {
                        "feature(s) enabled"
                    },
                    &warnings,
                    None,
                    if reboot {
                        "Staged feature action(s) in pending.xml (reboot required)"
                    } else {
                        "Feature(s) enabled successfully"
                    },
                );
                Ok(cat)
            }
            Action::FeatureDisable {
                feature_names,
                remove,
            } => {
                let mut store = OfflineHiveStore::new(image_root);
                let sw = store.open_hive(HiveName::Software)?;
                let mut pending = PendingXmlWriter::new();
                let mut warnings = Vec::new();
                let mut reboot = false;
                for name in &feature_names {
                    let out = FeatureManager::disable_feature(
                        &mut store,
                        sw,
                        name,
                        remove,
                        &mut pending,
                    )?;
                    match out {
                        crism_core::servicing::ServicingOutcome::Applied { warnings: w } => {
                            warnings.extend(w);
                        }
                        crism_core::servicing::ServicingOutcome::PendingReboot {
                            warnings: w,
                            ..
                        } => {
                            warnings.extend(w);
                            reboot = true;
                        }
                    }
                }
                if reboot {
                    let _ = pending.write_to_image(image_root)?;
                    if let Ok(sys) = store.open_hive(HiveName::System) {
                        let _ = pending.register_setup_execute(&mut store, sys);
                    }
                }
                store.commit_all()?;
                let cat = if reboot {
                    ErrorCategory::SuccessPendingReboot
                } else {
                    ErrorCategory::Success
                };
                fmt.emit_success::<()>(
                    cat,
                    "feature(s) disabled",
                    &warnings,
                    None,
                    "Feature(s) disabled",
                );
                Ok(cat)
            }
            Action::DriverList { all } => {
                let mut store = OfflineHiveStore::open_read_only(image_root);
                let drv = store.open_hive(HiveName::Drivers)?;
                let mgr = DriverStoreManager::new(image_root, &session.config.target_arch);
                let list = mgr.get_drivers(&store, drv)?;
                let rows: Vec<serde_json::Value> = list
                    .iter()
                    .map(|d| {
                        serde_json::json!({
                            "published_name": d.published_name,
                            "package_dir": d.package_dir,
                            "provider": d.provider,
                            "class": d.class_name,
                            "version": d.driver_version,
                            "include_inbox": all,
                        })
                    })
                    .collect();
                let text: Vec<String> = list
                    .iter()
                    .map(|d| format!("{} | {} | {}", d.published_name, d.class_name, d.provider))
                    .collect();
                fmt.emit_success(
                    ErrorCategory::Success,
                    &format!("{} driver(s)", rows.len()),
                    &[],
                    Some(rows),
                    &text.join("\n"),
                );
                Ok(ErrorCategory::Success)
            }
            Action::DriverInfo { driver } => {
                let mut store = OfflineHiveStore::open_read_only(image_root);
                let drv = store.open_hive(HiveName::Drivers)?;
                let mgr = DriverStoreManager::new(image_root, &session.config.target_arch);
                let d = mgr.get_driver_info(&store, drv, &driver)?;
                let payload = serde_json::json!({
                    "published_name": d.published_name,
                    "package_dir": d.package_dir,
                    "provider": d.provider,
                    "class": d.class_name,
                    "class_guid": d.class_guid,
                    "version": d.driver_version,
                });
                fmt.emit_success(
                    ErrorCategory::Success,
                    &d.published_name,
                    &[],
                    Some(payload),
                    &format!("{} ({}) - {}", d.published_name, d.class_name, d.provider),
                );
                Ok(ErrorCategory::Success)
            }
            Action::DriverAdd {
                driver,
                recurse,
                force_unsigned,
            } => {
                let mut store = OfflineHiveStore::new(image_root);
                let drv = store.open_hive(HiveName::Drivers)?;
                let sys = store.open_hive(HiveName::System)?;
                let mgr = DriverStoreManager::new(image_root, &session.config.target_arch);
                let mut pending = PendingXmlWriter::new();
                let results = if recurse || driver.is_dir() {
                    mgr.add_drivers_recursive(
                        &mut store,
                        drv,
                        sys,
                        &driver,
                        force_unsigned,
                        session.config.verifier.as_ref(),
                        &mut pending,
                    )?
                } else {
                    vec![mgr.add_driver(
                        &mut store,
                        drv,
                        sys,
                        &driver,
                        force_unsigned,
                        session.config.verifier.as_ref(),
                        &mut pending,
                    )?]
                };
                let mut warnings = Vec::new();
                let mut reboot = false;
                for (_, out) in &results {
                    match out {
                        crism_core::servicing::ServicingOutcome::Applied { warnings: w } => {
                            warnings.extend(w.clone());
                        }
                        crism_core::servicing::ServicingOutcome::PendingReboot {
                            warnings: w,
                            ..
                        } => {
                            warnings.extend(w.clone());
                            reboot = true;
                        }
                    }
                }
                if reboot {
                    let _ = pending.write_to_image(image_root)?;
                    let _ = pending.register_setup_execute(&mut store, sys);
                }
                store.commit_all()?;
                let cat = if reboot {
                    ErrorCategory::SuccessPendingReboot
                } else {
                    ErrorCategory::Success
                };
                fmt.emit_success::<()>(
                    cat,
                    &format!("installed {} driver(s)", results.len()),
                    &warnings,
                    None,
                    &format!("Installed {} driver package(s)", results.len()),
                );
                Ok(cat)
            }
            Action::DriverRemove { driver } => {
                let mut store = OfflineHiveStore::new(image_root);
                let drv = store.open_hive(HiveName::Drivers)?;
                let mgr = DriverStoreManager::new(image_root, &session.config.target_arch);
                mgr.remove_driver(&mut store, drv, &driver)?;
                store.commit_all()?;
                fmt.emit_success::<()>(
                    ErrorCategory::Success,
                    &format!("removed driver {driver}"),
                    &[],
                    None,
                    &format!("Removed driver '{driver}'"),
                );
                Ok(ErrorCategory::Success)
            }
            Action::DriverExport { destination } => {
                let mut store = OfflineHiveStore::open_read_only(image_root);
                let drv = store.open_hive(HiveName::Drivers)?;
                let mgr = DriverStoreManager::new(image_root, &session.config.target_arch);
                let exported = mgr.export_drivers(&store, drv, &destination)?;
                fmt.emit_success(
                    ErrorCategory::Success,
                    &format!("exported {} driver(s)", exported.len()),
                    &[],
                    Some(exported.len()),
                    &format!("Exported {} driver package(s)", exported.len()),
                );
                Ok(ErrorCategory::Success)
            }
            Action::AppxList => {
                let mut store = OfflineHiveStore::open_read_only(image_root);
                let sw = store.open_hive(HiveName::Software)?;
                let mgr = AppxStoreManager::new(image_root);
                let list = mgr.get_provisioned_packages(&store, sw)?;
                let names: Vec<String> = list.iter().map(|p| p.full_name.clone()).collect();
                fmt.emit_success(
                    ErrorCategory::Success,
                    &format!("{} provisioned AppX package(s)", names.len()),
                    &[],
                    Some(names.clone()),
                    &names.join("\n"),
                );
                Ok(ErrorCategory::Success)
            }
            Action::AppxRemove { package_name } => {
                let mut store = OfflineHiveStore::new(image_root);
                let sw = store.open_hive(HiveName::Software)?;
                let mgr = AppxStoreManager::new(image_root);
                mgr.remove_provisioned_package(&mut store, sw, &package_name)?;
                store.commit_all()?;
                fmt.emit_success::<()>(
                    ErrorCategory::Success,
                    &format!("removed AppX {package_name}"),
                    &[],
                    None,
                    &format!("Removed AppX package '{package_name}'"),
                );
                Ok(ErrorCategory::Success)
            }
            Action::AppxOptimize => {
                let mgr = AppxStoreManager::new(image_root);
                let report = mgr.optimize_provisioned_packages()?;
                let payload = serde_json::json!({
                    "files_scanned": report.files_scanned,
                    "duplicate_files": report.duplicate_files,
                    "reclaimable_bytes": report.reclaimable_bytes,
                });
                fmt.emit_success(
                    ErrorCategory::Success,
                    "appx optimize scan complete",
                    &[],
                    Some(payload),
                    &format!(
                        "Scanned {} files; {} duplicate(s), {} bytes reclaimable",
                        report.files_scanned, report.duplicate_files, report.reclaimable_bytes
                    ),
                );
                Ok(ErrorCategory::Success)
            }
            Action::AppxSetData {
                package_name,
                custom_data,
            } => {
                let bytes = std::fs::read(&custom_data)?;
                let mut store = OfflineHiveStore::open_read_only(image_root);
                let sw = store.open_hive(HiveName::Software)?;
                let mgr = AppxStoreManager::new(image_root);
                mgr.set_provisioned_data_file(&store, sw, &package_name, &bytes)?;
                fmt.emit_success::<()>(
                    ErrorCategory::Success,
                    "custom data updated",
                    &[],
                    None,
                    &format!("Updated CustomData.bin for '{package_name}'"),
                );
                Ok(ErrorCategory::Success)
            }
            Action::AppxAdd {
                package_path,
                package_name,
                skip_license,
                license_path,
                region,
                stub_option,
                dependencies,
                optionals,
                custom_data,
            } => {
                let _ = (
                    &package_path,
                    &package_name,
                    skip_license,
                    &license_path,
                    &region,
                    &stub_option,
                    &dependencies,
                    &optionals,
                    &custom_data,
                );
                Err(CrismError::unsupported(
                    "direct ZIP/MSIX unpacking is not bundled; use crism-core::servicing::AppxStoreManager with extracted payload",
                ))
            }
            Action::PpkgInfo { package_path } => {
                let info = PpkgHandler::get_provisioning_package_info(&package_path)?;
                let payload = serde_json::json!({
                    "file_name": info.file_name,
                    "image_count": info.image_count,
                    "entries": info.entries,
                    "deferred_commands": info.deferred_commands,
                });
                fmt.emit_success(
                    ErrorCategory::Success,
                    &info.file_name,
                    &[],
                    Some(payload),
                    &format!(
                        "{} ({} file(s), {} deferred cmd(s))",
                        info.file_name,
                        info.entries.len(),
                        info.deferred_commands.len()
                    ),
                );
                Ok(ErrorCategory::Success)
            }
            Action::PpkgAdd { package_path } => {
                let mut pending = PendingXmlWriter::new();
                let (info, placed, outcome) =
                    PpkgHandler::add_provisioning_package(&package_path, image_root, &mut pending)?;
                if !pending.is_empty() {
                    let _ = pending.write_to_image(image_root)?;
                    let mut store = OfflineHiveStore::new(image_root);
                    if let Ok(sys) = store.open_hive(HiveName::System) {
                        pending.register_setup_execute(&mut store, sys)?;
                        store.commit_all()?;
                    }
                }
                let cat = outcome.category();
                let warnings = match outcome {
                    crism_core::servicing::ServicingOutcome::Applied { warnings }
                    | crism_core::servicing::ServicingOutcome::PendingReboot { warnings, .. } => {
                        warnings
                    }
                };
                fmt.emit_success(
                    cat,
                    &format!("staged {}", info.file_name),
                    &warnings,
                    Some(placed.display().to_string()),
                    &format!("Placed '{}' at '{}'", info.file_name, placed.display()),
                );
                Ok(cat)
            }
            Action::IntlGet => {
                let mut store = OfflineHiveStore::open_read_only(image_root);
                let sys = store.open_hive(HiveName::System)?;
                let def = store.open_hive(HiveName::Default)?;
                let s = IntlManager::get_intl(&store, sys, def)?;
                let payload = serde_json::json!({
                    "sys_locale": s.sys_locale,
                    "ui_language": s.ui_language,
                    "ui_language_fallback": s.ui_language_fallback,
                    "time_zone": s.time_zone,
                    "user_locale": s.user_locale,
                    "input_locales": s.input_locales,
                });
                fmt.emit_success(
                    ErrorCategory::Success,
                    "intl settings",
                    &[],
                    Some(payload),
                    &format!(
                        "UI={:?} Fallback={:?} Sys={:?} User={:?} TZ={:?} Input={:?}",
                        s.ui_language,
                        s.ui_language_fallback,
                        s.sys_locale,
                        s.user_locale,
                        s.time_zone,
                        s.input_locales
                    ),
                );
                Ok(ErrorCategory::Success)
            }
            Action::IntlSet {
                all_intl,
                ui_lang,
                ui_lang_fallback,
                sys_locale,
                user_locale,
                input_locale,
                time_zone,
                sku_intl_defaults,
            } => {
                let mut store = OfflineHiveStore::new(image_root);
                let sys = store.open_hive(HiveName::System)?;
                let def = store.open_hive(HiveName::Default)?;
                if let Some(ref v) = all_intl {
                    IntlManager::set_all_intl(&mut store, sys, def, v)?;
                }
                if let Some(ref v) = sku_intl_defaults {
                    IntlManager::set_sku_intl_defaults(&mut store, sys, def, v)?;
                }
                if let Some(ref v) = ui_lang {
                    IntlManager::set_ui_lang(&mut store, sys, v)?;
                }
                if let Some(ref v) = ui_lang_fallback {
                    IntlManager::set_ui_lang_fallback(&mut store, sys, v)?;
                }
                if let Some(ref v) = sys_locale {
                    IntlManager::set_sys_locale(&mut store, sys, v)?;
                }
                if let Some(ref v) = user_locale {
                    IntlManager::set_user_locale(&mut store, def, v)?;
                }
                if let Some(ref v) = input_locale {
                    let parts: Vec<&str> = v
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .collect();
                    IntlManager::set_input_locale(&mut store, def, &parts)?;
                }
                if let Some(ref v) = time_zone {
                    IntlManager::set_time_zone(&mut store, sys, v)?;
                }
                store.commit_all()?;
                fmt.emit_success::<()>(
                    ErrorCategory::Success,
                    "intl settings updated",
                    &[],
                    None,
                    "International settings updated",
                );
                Ok(ErrorCategory::Success)
            }
            _ => Err(CrismError::invalid_argument("unsupported action dispatch")),
        }
    }

    #[cfg(not(feature = "servicing"))]
    {
        let _ = (action, session, fmt);
        Err(CrismError::unsupported("servicing feature disabled"))
    }
}

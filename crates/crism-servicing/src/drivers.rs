//! Offline DriverStore injection manager (`FileRepository`, `oem<N>.inf`,
//! `DRIVERS` hive, boot-critical reflection, and co-installer deferral).
//!
//! Reference: `specs_26H2/05_offline_servicing_features_drivers_appx.md` §3.

use std::fs;
use std::path::{Path, PathBuf};

use crism_types::{CrismError, HiveHandle, HiveStore, RegValue, Result, SignatureVerifier};
use sha2::{Digest, Sha256};

use crate::inf::{InfPackage, InfParser};
use crate::pending_xml::{
    atomic_write_bytes, sanitize_rel_path, sanitize_single_segment, PendingXmlWriter, PoqOp,
    ServicingOutcome,
};

/// Relative DriverStore repository path.
pub const DRIVER_REPO_REL: &str = "Windows/System32/DriverStore/FileRepository";
/// Relative published OEM INF directory.
pub const WINDOWS_INF_REL: &str = "Windows/INF";
/// Relative boot-critical driver reflection directory.
pub const SYSTEM32_DRIVERS_REL: &str = "Windows/System32/drivers";

/// `DRIVERS` hive root keys.
pub const DRV_INF_FILES_KEY: &str = r"DriverDatabase\DriverInfFiles";
/// `DRIVERS` hive packages key.
pub const DRV_PACKAGES_KEY: &str = r"DriverDatabase\DriverPackages";
/// `DRIVERS` hive device IDs key.
pub const DRV_DEVICE_IDS_KEY: &str = r"DriverDatabase\DeviceIds";
/// `SYSTEM` hive services root key.
pub const SYSTEM_SERVICES_KEY: &str = r"ControlSet001\Services";

/// Summary record for an installed OEM driver package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DriverRecord {
    /// Published name (e.g. `oem0.inf`).
    pub published_name: String,
    /// Repository directory name (`<base>.inf_<arch>_<hash16>`).
    pub package_dir: String,
    /// Provider name.
    pub provider: String,
    /// Driver class name.
    pub class_name: String,
    /// Class GUID.
    pub class_guid: String,
    /// Driver version string.
    pub driver_version: String,
    /// Driver date string.
    pub driver_date: String,
    /// Optional catalog file name.
    pub catalog_file: Option<String>,
}

/// Manages offline driver installation, enumeration, export, and removal.
#[derive(Debug, Clone)]
pub struct DriverStoreManager {
    image_root: PathBuf,
    target_arch: String,
}

impl DriverStoreManager {
    /// Creates a manager targeting `image_root` for `target_arch` (`"amd64"`, `"arm64"`, `"x86"`).
    #[must_use]
    pub fn new(image_root: impl Into<PathBuf>, target_arch: impl Into<String>) -> Self {
        Self {
            image_root: image_root.into(),
            target_arch: target_arch.into().to_ascii_lowercase(),
        }
    }

    /// Lists all OEM drivers registered under `DriverDatabase\DriverInfFiles`.
    pub fn get_drivers(
        &self,
        store: &dyn HiveStore,
        drivers_hive: HiveHandle,
    ) -> Result<Vec<DriverRecord>> {
        let names = match store.enum_keys(drivers_hive, DRV_INF_FILES_KEY) {
            Ok(list) => list,
            Err(_) => return Ok(Vec::new()),
        };
        let mut out = Vec::with_capacity(names.len());
        for name in names {
            out.push(self.get_driver_info(store, drivers_hive, &name)?);
        }
        Ok(out)
    }

    /// Returns detailed metadata for `oem_name` (e.g. `oem0.inf`).
    pub fn get_driver_info(
        &self,
        store: &dyn HiveStore,
        drivers_hive: HiveHandle,
        oem_name: &str,
    ) -> Result<DriverRecord> {
        let inf_key = format!(r"{DRV_INF_FILES_KEY}\{oem_name}");
        let pkg_dir = match store.get_value(drivers_hive, &inf_key, "Active")? {
            Some(RegValue::String(s)) => s,
            _ => {
                return Err(CrismError::file_not_found(format!(
                    "driver package '{oem_name}'"
                )))
            }
        };
        let pkg_key = format!(r"{DRV_PACKAGES_KEY}\{pkg_dir}");
        Ok(DriverRecord {
            published_name: oem_name.to_string(),
            package_dir: pkg_dir,
            provider: read_sz(store, drivers_hive, &pkg_key, "Provider")?,
            class_name: read_sz(store, drivers_hive, &pkg_key, "Class")?,
            class_guid: read_sz(store, drivers_hive, &pkg_key, "ClassGuid")?,
            driver_version: read_sz(store, drivers_hive, &pkg_key, "DriverVersion")?,
            driver_date: read_sz(store, drivers_hive, &pkg_key, "DriverDate")?,
            catalog_file: match store.get_value(drivers_hive, &pkg_key, "CatalogFile")? {
                Some(RegValue::String(s)) => Some(s),
                _ => None,
            },
        })
    }

    /// Injects an `.inf` driver package into the offline image.
    ///
    /// - Calls `verifier.verify_driver_catalog` when a catalog is declared.
    /// - Copies package files into `FileRepository\<base>.inf_<arch>_<hash16>\`
    ///   and publishes `\Windows\INF\oem<N>.inf`.
    /// - Reflects boot-critical (`ServiceType == 1 && StartType == 0`) `.sys` binaries
    ///   into `\Windows\System32\drivers\` and writes `SYSTEM\ControlSet001\Services\<Svc>`.
    /// - Defers executable co-installer DLLs to `pending.xml` while still injecting
    ///   files and `DRIVERS` hive entries.
    #[allow(clippy::too_many_arguments)]
    pub fn add_driver(
        &self,
        store: &mut dyn HiveStore,
        drivers_hive: HiveHandle,
        system_hive: HiveHandle,
        inf_path: &Path,
        force_unsigned: bool,
        verifier: &dyn SignatureVerifier,
        pending: &mut PendingXmlWriter,
    ) -> Result<(DriverRecord, ServicingOutcome)> {
        if !inf_path.exists() {
            return Err(CrismError::file_not_found(inf_path.display()));
        }
        let inf_bytes = fs::read(inf_path)?;
        let pkg: InfPackage = InfParser::parse_bytes(&inf_bytes, &self.target_arch)?;
        let src_dir = inf_path.parent().unwrap_or_else(|| Path::new("."));
        let mut warnings = Vec::new();

        // Optional catalog signature check via hook.
        if let Some(ref cat_name) = pkg.catalog_file {
            let safe_cat = sanitize_rel_path(cat_name)?;
            let cat_path = src_dir.join(&safe_cat);
            if cat_path.exists() {
                let cat_bytes = fs::read(&cat_path)?;
                match verifier.verify_driver_catalog(&cat_bytes, inf_path) {
                    Ok(crism_types::VerifyStatus::Unverified) => {
                        warnings.push(format!(
                            "catalog '{}' signature was not verified (no-op verifier)",
                            cat_name
                        ));
                    }
                    Ok(_) => {}
                    Err(err) => {
                        if !force_unsigned {
                            return Err(err);
                        }
                        warnings.push(format!(
                            "signature check failed for '{}' but allowed via --force-unsigned: {err}",
                            cat_name
                        ));
                    }
                }
            } else if !force_unsigned {
                warnings.push(format!(
                    "declared catalog '{}' not found alongside INF",
                    cat_name
                ));
            }
        }

        // Compute deterministic `<base>.inf_<arch>_<hash16>`.
        let digest = Sha256::digest(&inf_bytes);
        let mut hash16 = String::with_capacity(16);
        for &b in &digest[..8] {
            hash16.push_str(&format!("{b:02x}"));
        }
        let inf_stem = inf_path
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or_else(|| CrismError::invalid_argument("invalid INF file name"))?
            .to_ascii_lowercase();
        let pkg_dir_name = format!("{inf_stem}.inf_{}_{hash16}", self.target_arch);
        let oem_name = self.next_oem_name(store, drivers_hive)?;

        // Copy INF and declared source files into FileRepository.
        let repo_dir = self.image_root.join(DRIVER_REPO_REL).join(&pkg_dir_name);
        fs::create_dir_all(&repo_dir)?;
        let inf_file_name = inf_path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| CrismError::invalid_argument("invalid INF file name"))?;
        atomic_write_bytes(&repo_dir.join(inf_file_name), &inf_bytes)?;

        for rel_file in &pkg.source_files {
            let safe = sanitize_rel_path(rel_file)?;
            let src = src_dir.join(&safe);
            if src.exists() {
                let data = fs::read(&src)?;
                atomic_write_bytes(&repo_dir.join(&safe), &data)?;
            }
        }
        if let Some(ref cat_name) = pkg.catalog_file {
            let safe = sanitize_rel_path(cat_name)?;
            let src = src_dir.join(&safe);
            if src.exists() {
                let data = fs::read(&src)?;
                atomic_write_bytes(&repo_dir.join(&safe), &data)?;
            }
        }

        // Publish `\Windows\INF\oem<N>.inf`.
        let published_path = self.image_root.join(WINDOWS_INF_REL).join(&oem_name);
        atomic_write_bytes(&published_path, &inf_bytes)?;

        // Populate `DRIVERS` hive records (`05 §3.1`).
        let inf_key = format!(r"{DRV_INF_FILES_KEY}\{oem_name}");
        store.set_value(
            drivers_hive,
            &inf_key,
            "",
            RegValue::MultiString(vec![pkg_dir_name.clone()]),
        )?;
        store.set_value(
            drivers_hive,
            &inf_key,
            "Active",
            RegValue::String(pkg_dir_name.clone()),
        )?;
        let cfg_name = pkg.install_section.clone().unwrap_or_default();
        store.set_value(
            drivers_hive,
            &inf_key,
            "Configurations",
            RegValue::MultiString(if cfg_name.is_empty() {
                Vec::new()
            } else {
                vec![cfg_name]
            }),
        )?;

        let pkg_key = format!(r"{DRV_PACKAGES_KEY}\{pkg_dir_name}");
        store.set_value(
            drivers_hive,
            &pkg_key,
            "Provider",
            RegValue::String(pkg.provider.clone()),
        )?;
        store.set_value(
            drivers_hive,
            &pkg_key,
            "Class",
            RegValue::String(pkg.class.clone()),
        )?;
        store.set_value(
            drivers_hive,
            &pkg_key,
            "ClassGuid",
            RegValue::String(pkg.class_guid.clone()),
        )?;
        store.set_value(
            drivers_hive,
            &pkg_key,
            "DriverDate",
            RegValue::String(pkg.driver_date.clone()),
        )?;
        store.set_value(
            drivers_hive,
            &pkg_key,
            "DriverVersion",
            RegValue::String(pkg.driver_version.clone()),
        )?;
        store.set_value(
            drivers_hive,
            &pkg_key,
            "InfPath",
            RegValue::String(oem_name.clone()),
        )?;
        store.set_value(drivers_hive, &pkg_key, "Flags", RegValue::Dword(0))?;
        store.set_value(drivers_hive, &pkg_key, "SignerScore", RegValue::Dword(0))?;
        if let Some(ref cat_name) = pkg.catalog_file {
            store.set_value(
                drivers_hive,
                &pkg_key,
                "CatalogFile",
                RegValue::String(cat_name.clone()),
            )?;
        }

        for hw_id in &pkg.hardware_ids {
            let dev_key = format!(r"{DRV_DEVICE_IDS_KEY}\{hw_id}");
            // Rank + section placeholder encoded as REG_BINARY.
            let mut rank_bytes = Vec::new();
            rank_bytes.extend_from_slice(&0x00FF_0000u32.to_le_bytes());
            if let Some(ref isec) = pkg.install_section {
                rank_bytes.extend_from_slice(isec.as_bytes());
            }
            store.set_value(
                drivers_hive,
                &dev_key,
                &oem_name,
                RegValue::Binary(rank_bytes),
            )?;
        }

        // Boot-critical driver reflection (`ServiceType == 1 && StartType == 0`).
        for svc in &pkg.services {
            if svc.is_boot_critical() {
                let safe_bin = sanitize_rel_path(&svc.service_binary)?;
                let src_sys = src_dir.join(&safe_bin);
                if src_sys.exists() {
                    let sys_bytes = fs::read(&src_sys)?;
                    atomic_write_bytes(
                        &self.image_root.join(SYSTEM32_DRIVERS_REL).join(&safe_bin),
                        &sys_bytes,
                    )?;
                }
                let svc_key = format!(r"{SYSTEM_SERVICES_KEY}\{}", svc.name);
                store.set_value(
                    system_hive,
                    &svc_key,
                    "ImagePath",
                    RegValue::ExpandString(format!(r"System32\drivers\{}", svc.service_binary)),
                )?;
                store.set_value(system_hive, &svc_key, "Type", RegValue::Dword(1))?;
                store.set_value(system_hive, &svc_key, "Start", RegValue::Dword(0))?;
                store.set_value(
                    system_hive,
                    &svc_key,
                    "ErrorControl",
                    RegValue::Dword(svc.error_control),
                )?;
                if let Some(ref grp) = svc.load_order_group {
                    store.set_value(
                        system_hive,
                        &svc_key,
                        "Group",
                        RegValue::String(grp.clone()),
                    )?;
                }
                if let Some(tag) = svc.tag {
                    store.set_value(system_hive, &svc_key, "Tag", RegValue::Dword(tag))?;
                }
            }
        }

        // Co-installer deferral (never execute PE co-installer DLLs offline).
        let outcome = if pkg.has_co_installer {
            let desc = pkg.co_installer_entries.join(", ");
            pending.push_note(format!(
                "driver '{oem_name}' ({pkg_dir_name}) declares co-installer(s): {desc}"
            ));
            pending.push(PoqOp::SetKeyValue {
                path: format!(r"\Registry\Machine\DRIVERS\{pkg_key}"),
                name: "PendingCoInstaller".to_string(),
                value_type: "REG_DWORD".to_string(),
                value: "1".to_string(),
            });
            warnings.push(format!(
                "driver '{oem_name}' contains co-installer(s) ({desc}); files injected and co-installer deferred to pending.xml"
            ));
            ServicingOutcome::PendingReboot {
                staged_ops: 1,
                warnings,
            }
        } else {
            ServicingOutcome::Applied { warnings }
        };

        let record = DriverRecord {
            published_name: oem_name,
            package_dir: pkg_dir_name,
            provider: pkg.provider,
            class_name: pkg.class,
            class_guid: pkg.class_guid,
            driver_version: pkg.driver_version,
            driver_date: pkg.driver_date,
            catalog_file: pkg.catalog_file,
        };
        Ok((record, outcome))
    }

    /// Recursively collects `.inf` files from `dir` and installs each one.
    #[allow(clippy::too_many_arguments)]
    pub fn add_drivers_recursive(
        &self,
        store: &mut dyn HiveStore,
        drivers_hive: HiveHandle,
        system_hive: HiveHandle,
        dir: &Path,
        force_unsigned: bool,
        verifier: &dyn SignatureVerifier,
        pending: &mut PendingXmlWriter,
    ) -> Result<Vec<(DriverRecord, ServicingOutcome)>> {
        let mut infs = Vec::new();
        collect_infs(dir, &mut infs)?;
        infs.sort();
        let mut results = Vec::with_capacity(infs.len());
        for inf in infs {
            results.push(self.add_driver(
                store,
                drivers_hive,
                system_hive,
                &inf,
                force_unsigned,
                verifier,
                pending,
            )?);
        }
        Ok(results)
    }

    /// Removes an OEM driver package from `DRIVERS` hive, `\Windows\INF`, and `FileRepository`.
    pub fn remove_driver(
        &self,
        store: &mut dyn HiveStore,
        drivers_hive: HiveHandle,
        oem_name: &str,
    ) -> Result<()> {
        let safe_oem = sanitize_single_segment(oem_name)?;
        let info = self.get_driver_info(store, drivers_hive, &safe_oem)?;
        let inf_key = format!(r"{DRV_INF_FILES_KEY}\{safe_oem}");
        let pkg_key = format!(r"{DRV_PACKAGES_KEY}\{}", info.package_dir);
        let _ = store.delete_key(drivers_hive, &inf_key);
        let _ = store.delete_key(drivers_hive, &pkg_key);

        // Clean matching DeviceIds\<hw_id>\<oem_name> references safely.
        if let Ok(hw_ids) = store.enum_keys(drivers_hive, DRV_DEVICE_IDS_KEY) {
            for hw_id in hw_ids {
                let dev_key = format!(r"{DRV_DEVICE_IDS_KEY}\{hw_id}");
                if let Ok(Some(_)) = store.get_value(drivers_hive, &dev_key, &safe_oem) {
                    store.delete_value(drivers_hive, &dev_key, &safe_oem)?;
                }
            }
        }

        let pub_path = self.image_root.join(WINDOWS_INF_REL).join(&safe_oem);
        if pub_path.exists() {
            let _ = fs::remove_file(&pub_path);
        }
        let repo_path = self
            .image_root
            .join(DRIVER_REPO_REL)
            .join(&info.package_dir);
        if repo_path.exists() {
            let _ = fs::remove_dir_all(&repo_path);
        }
        Ok(())
    }

    /// Exports all installed OEM driver packages into `dest_dir`.
    pub fn export_drivers(
        &self,
        store: &dyn HiveStore,
        drivers_hive: HiveHandle,
        dest_dir: &Path,
    ) -> Result<Vec<PathBuf>> {
        fs::create_dir_all(dest_dir)?;
        let drivers = self.get_drivers(store, drivers_hive)?;
        let mut exported = Vec::with_capacity(drivers.len());
        for rec in drivers {
            let src = self.image_root.join(DRIVER_REPO_REL).join(&rec.package_dir);
            let dst = dest_dir.join(&rec.package_dir);
            copy_dir_all(&src, &dst)?;
            exported.push(dst);
        }
        Ok(exported)
    }

    fn next_oem_name(&self, store: &dyn HiveStore, drivers_hive: HiveHandle) -> Result<String> {
        let existing = store
            .enum_keys(drivers_hive, DRV_INF_FILES_KEY)
            .unwrap_or_default();
        let mut n = 0u32;
        loop {
            let cand = format!("oem{n}.inf");
            let in_hive = existing.iter().any(|e| e.eq_ignore_ascii_case(&cand));
            let on_disk = self.image_root.join(WINDOWS_INF_REL).join(&cand).exists();
            if !in_hive && !on_disk {
                return Ok(cand);
            }
            n = n.saturating_add(1);
        }
    }
}

fn read_sz(store: &dyn HiveStore, h: HiveHandle, key: &str, name: &str) -> Result<String> {
    match store.get_value(h, key, name)? {
        Some(RegValue::String(s)) => Ok(s),
        _ => Ok(String::new()),
    }
}

fn collect_infs(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let p = entry.path();
        if p.is_dir() {
            collect_infs(&p, out)?;
        } else if p
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("inf"))
        {
            out.push(p);
        }
    }
    Ok(())
}

fn copy_dir_all(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        let dst_path = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_all(&entry.path(), &dst_path)?;
        } else {
            fs::copy(entry.path(), dst_path)?;
        }
    }
    Ok(())
}

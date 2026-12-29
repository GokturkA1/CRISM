//! Offline AppX / MSIX provisioning store manager (`WindowsApps\` and
//! `SOFTWARE\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\`).
//!
//! Safety note (`05 §4.1` & `07 §5`):
//! - `AppxAllUserStore.dat` internal binary format is `[DOĞRULANMADI]` and is never mutated.
//! - Live `StateRepository-Machine.srd` SQLite database is never mutated; first-boot
//!   `AppXSvc` reconciliation is noted via warning / `pending.xml`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crism_types::{CrismError, HiveHandle, HiveStore, RegValue, Result, SignatureVerifier};
use sha2::{Digest, Sha256};

use crate::pending_xml::{
    atomic_write_bytes, sanitize_rel_path, sanitize_single_segment, PendingXmlWriter,
    ServicingOutcome,
};

/// Relative AppX package repository directory.
pub const WINDOWS_APPS_REL: &str = "Program Files/WindowsApps";
/// Root `AppxAllUserStore` key inside `SOFTWARE`.
pub const APPX_STORE_ROOT: &str = r"Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore";
/// `Applications` subkey.
pub const APPX_APPLICATIONS_KEY: &str =
    r"Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Applications";
/// `Staged` subkey.
pub const APPX_STAGED_KEY: &str = r"Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Staged";
/// `Deleted\Staged` subkey.
pub const APPX_DELETED_STAGED_KEY: &str =
    r"Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Deleted\Staged";
/// `InboxApplications` subkey.
pub const APPX_INBOX_KEY: &str =
    r"Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\InboxApplications";
/// `EndOfLife` subkey.
pub const APPX_EOL_KEY: &str = r"Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\EndOfLife";
/// `Deprovisioned` subkey.
pub const APPX_DEPROVISIONED_KEY: &str =
    r"Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Deprovisioned";
/// `DeprovisionedSharedPackageContainers` subkey.
pub const APPX_DEPROV_SHARED_KEY: &str =
    r"Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\DeprovisionedSharedPackageContainers";
/// `Config` subkey.
pub const APPX_CONFIG_KEY: &str = r"Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Config";

/// Stub package provisioning option (`05 §4.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum StubPackageOption {
    /// Install full package payload (`0`).
    InstallFull = 0,
    /// Install stub package (`1`).
    InstallStub = 1,
}

/// Summary of a provisioned AppX/MSIX package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppxPackageRecord {
    /// Full package name (`<Name>_<Version>_<Arch>_<ResourceId>_<PublisherId>`).
    pub full_name: String,
    /// Package family name (`<Name>_<PublisherId>`).
    pub family_name: String,
    /// Stored `Path` value inside `WindowsApps\`.
    pub path: String,
    /// Optional regions filter (`REG_SZ`).
    pub regions: Option<String>,
    /// Optional stub option (`REG_DWORD`).
    pub stub_option: u32,
}

/// Options for adding a provisioned AppX/MSIX package.
#[derive(Debug, Clone)]
pub struct AppxAddOptions {
    /// Full package name.
    pub full_name: String,
    /// Family name used for `Deprovisioned\` tracking.
    pub family_name: String,
    /// Payload files (`relative_name -> bytes`) placed into `WindowsApps\<full_name>\`.
    pub files: BTreeMap<String, Vec<u8>>,
    /// Optional dependency package paths.
    pub dependency_packages: Vec<String>,
    /// Optional license file path.
    pub license_path: Option<PathBuf>,
    /// Skip license check.
    pub skip_license: bool,
    /// Optional custom data file bytes.
    pub custom_data: Option<Vec<u8>>,
    /// Optional regions value (`"all"`, `"US;GB"`, etc.).
    pub regions: Option<String>,
    /// Full or stub option.
    pub stub_option: StubPackageOption,
}

/// Summary returned by [`AppxStoreManager::optimize_provisioned_packages`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppxOptimizeReport {
    /// Total files scanned across all provisioned packages.
    pub files_scanned: usize,
    /// Duplicate files sharing identical SHA-256 content.
    pub duplicate_files: usize,
    /// Total redundant bytes eligible for deduplication.
    pub reclaimable_bytes: u64,
}

/// Offline AppX/MSIX provisioning manager.
#[derive(Debug, Clone)]
pub struct AppxStoreManager {
    image_root: PathBuf,
}

impl AppxStoreManager {
    /// Creates an AppX store manager rooted at `image_root`.
    #[must_use]
    pub fn new(image_root: impl Into<PathBuf>) -> Self {
        Self {
            image_root: image_root.into(),
        }
    }

    /// Lists all provisioned packages under `AppxAllUserStore\Applications\`.
    pub fn get_provisioned_packages(
        &self,
        store: &dyn HiveStore,
        software_hive: HiveHandle,
    ) -> Result<Vec<AppxPackageRecord>> {
        let names = match store.enum_keys(software_hive, APPX_APPLICATIONS_KEY) {
            Ok(list) => list,
            Err(_) => return Ok(Vec::new()),
        };
        let mut out = Vec::with_capacity(names.len());
        for full_name in names {
            let key = format!(r"{APPX_APPLICATIONS_KEY}\{full_name}");
            let path = match store.get_value(software_hive, &key, "Path")? {
                Some(RegValue::String(s)) => s,
                _ => String::new(),
            };
            let regions = match store.get_value(software_hive, &key, "Regions")? {
                Some(RegValue::String(s)) => Some(s),
                _ => None,
            };
            let stub_option = match store.get_value(software_hive, &key, "StubPackageOption")? {
                Some(RegValue::Dword(v)) => v,
                _ => 0,
            };
            let family_name = match store.get_value(software_hive, &key, "FamilyName")? {
                Some(RegValue::String(s)) => s,
                _ => derive_family_name(&full_name),
            };
            out.push(AppxPackageRecord {
                full_name,
                family_name,
                path,
                regions,
                stub_option,
            });
        }
        Ok(out)
    }

    /// Provisions an AppX/MSIX package under `WindowsApps\` and records metadata in
    /// `AppxAllUserStore\*` without touching `AppxAllUserStore.dat` or `StateRepository`.
    pub fn add_provisioned_package(
        &self,
        store: &mut dyn HiveStore,
        software_hive: HiveHandle,
        opts: &AppxAddOptions,
        verifier: &dyn SignatureVerifier,
        pending: &mut PendingXmlWriter,
    ) -> Result<ServicingOutcome> {
        if opts.license_path.is_some() && opts.skip_license {
            return Err(CrismError::invalid_argument(
                "cannot specify both --license-path and --skip-license",
            ));
        }

        let safe_pkg = sanitize_single_segment(&opts.full_name)?;
        let pkg_dir = self.image_root.join(WINDOWS_APPS_REL).join(&safe_pkg);
        fs::create_dir_all(&pkg_dir)?;

        let mut warnings = Vec::new();
        match verifier.verify_package_signature(&pkg_dir) {
            Ok(crism_types::VerifyStatus::Unverified) => {
                warnings.push(format!(
                    "AppX package '{}' signature was not verified (no-op verifier)",
                    opts.full_name
                ));
            }
            Ok(_) => {}
            Err(err) => return Err(err),
        }

        for (rel, bytes) in &opts.files {
            let safe_rel = sanitize_rel_path(rel)?;
            atomic_write_bytes(&pkg_dir.join(&safe_rel), bytes)?;
        }
        if let Some(ref data) = opts.custom_data {
            atomic_write_bytes(&pkg_dir.join("CustomData.bin"), data)?;
        }

        let app_key = format!(r"{APPX_APPLICATIONS_KEY}\{}", opts.full_name);
        let win_path = format!(r"C:\Program Files\WindowsApps\{}", opts.full_name);
        store.set_value(software_hive, &app_key, "Path", RegValue::String(win_path))?;
        store.set_value(
            software_hive,
            &app_key,
            "FamilyName",
            RegValue::String(opts.family_name.clone()),
        )?;
        store.set_value(
            software_hive,
            &app_key,
            "StubPackageOption",
            RegValue::Dword(opts.stub_option as u32),
        )?;
        if let Some(ref regions) = opts.regions {
            store.set_value(
                software_hive,
                &app_key,
                "Regions",
                RegValue::String(regions.clone()),
            )?;
        }
        if !opts.dependency_packages.is_empty() {
            store.set_value(
                software_hive,
                &app_key,
                "Dependencies",
                RegValue::MultiString(opts.dependency_packages.clone()),
            )?;
        }

        // Ensure canonical Config key exists.
        store.set_value(
            software_hive,
            APPX_CONFIG_KEY,
            "StateSepRegionPolicyChecked",
            RegValue::Dword(1),
        )?;
        // Remove any prior Deprovisioned marker for this family.
        let deprov_key = format!(r"{APPX_DEPROVISIONED_KEY}\{}", opts.family_name);
        let _ = store.delete_key(software_hive, &deprov_key);

        // First-boot AppXSvc reconciliation note (never mutate StateRepository or .dat offline).
        pending.push_note(format!(
            "AppX '{}' staged under WindowsApps; AppXSvc reconciles StateRepository on first boot",
            opts.full_name
        ));
        warnings.push(
            "StateRepository-Machine.srd and AppxAllUserStore.dat are not mutated offline; AppXSvc reconciles on first boot"
                .to_string(),
        );
        Ok(ServicingOutcome::Applied { warnings })
    }

    /// Sets or replaces `CustomData.bin` for an already provisioned package.
    pub fn set_provisioned_data_file(
        &self,
        store: &dyn HiveStore,
        software_hive: HiveHandle,
        full_name: &str,
        custom_data: &[u8],
    ) -> Result<()> {
        let app_key = format!(r"{APPX_APPLICATIONS_KEY}\{full_name}");
        if store.get_value(software_hive, &app_key, "Path")?.is_none() {
            return Err(CrismError::file_not_found(format!(
                "provisioned AppX package '{full_name}'"
            )));
        }
        let safe_pkg = sanitize_single_segment(full_name)?;
        atomic_write_bytes(
            &self
                .image_root
                .join(WINDOWS_APPS_REL)
                .join(safe_pkg)
                .join("CustomData.bin"),
            custom_data,
        )
    }

    /// Removes a provisioned AppX package and records a `Deprovisioned\<PackageFamilyName>`
    /// tombstone so upgrades do not silently restore it.
    pub fn remove_provisioned_package(
        &self,
        store: &mut dyn HiveStore,
        software_hive: HiveHandle,
        full_name: &str,
    ) -> Result<()> {
        let app_key = format!(r"{APPX_APPLICATIONS_KEY}\{full_name}");
        let family_name = match store.get_value(software_hive, &app_key, "FamilyName")? {
            Some(RegValue::String(s)) => s,
            _ => derive_family_name(full_name),
        };
        store.delete_key(software_hive, &app_key)?;

        // Write `Deprovisioned\<FamilyName>` marker.
        let deprov_key = format!(r"{APPX_DEPROVISIONED_KEY}\{family_name}");
        store.create_key(software_hive, &deprov_key)?;
        store.set_value(
            software_hive,
            &deprov_key,
            "RemovedPackage",
            RegValue::String(full_name.to_string()),
        )?;

        let safe_pkg = sanitize_single_segment(full_name)?;
        let pkg_dir = self.image_root.join(WINDOWS_APPS_REL).join(safe_pkg);
        if pkg_dir.exists() {
            let _ = fs::remove_dir_all(&pkg_dir);
        }
        Ok(())
    }

    /// Scans `WindowsApps\` and reports duplicate payloads eligible for single-instancing.
    pub fn optimize_provisioned_packages(&self) -> Result<AppxOptimizeReport> {
        let apps_dir = self.image_root.join(WINDOWS_APPS_REL);
        if !apps_dir.exists() {
            return Ok(AppxOptimizeReport {
                files_scanned: 0,
                duplicate_files: 0,
                reclaimable_bytes: 0,
            });
        }
        let mut seen: BTreeMap<[u8; 32], u64> = BTreeMap::new();
        let mut files_scanned = 0usize;
        let mut duplicate_files = 0usize;
        let mut reclaimable_bytes = 0u64;
        scan_duplicates(
            &apps_dir,
            &mut seen,
            &mut files_scanned,
            &mut duplicate_files,
            &mut reclaimable_bytes,
        )?;
        Ok(AppxOptimizeReport {
            files_scanned,
            duplicate_files,
            reclaimable_bytes,
        })
    }
}

fn derive_family_name(full_name: &str) -> String {
    let parts: Vec<&str> = full_name.split('_').collect();
    if parts.len() >= 5 {
        format!("{}_{}", parts[0], parts[4])
    } else {
        full_name.to_string()
    }
}

fn scan_duplicates(
    dir: &Path,
    seen: &mut BTreeMap<[u8; 32], u64>,
    scanned: &mut usize,
    dups: &mut usize,
    reclaim: &mut u64,
) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let p = entry.path();
        if p.is_dir() {
            scan_duplicates(&p, seen, scanned, dups, reclaim)?;
        } else {
            let bytes = fs::read(&p)?;
            let digest = Sha256::digest(&bytes);
            let mut hash = [0u8; 32];
            hash.copy_from_slice(&digest);
            *scanned += 1;
            let sz = bytes.len() as u64;
            if let std::collections::btree_map::Entry::Vacant(e) = seen.entry(hash) {
                e.insert(sz);
            } else {
                *dups += 1;
                *reclaim = reclaim.saturating_add(sz);
            }
        }
    }
    Ok(())
}

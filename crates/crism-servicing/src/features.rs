//! Offline Windows Features manager backed by CBS keys inside `SOFTWARE` hive.
//!
//! Reference: `specs_26H2/05_offline_servicing_features_drivers_appx.md` §2.

use std::collections::BTreeSet;
use std::path::Path;

use crism_types::{CrismError, HiveHandle, HiveStore, RegValue, Result};

use crate::pending_xml::{PendingXmlWriter, PoqOp, ServicingOutcome};

/// CBS root key path inside the `SOFTWARE` hive.
pub const CBS_ROOT_KEY: &str = r"Microsoft\Windows\CurrentVersion\Component Based Servicing";
/// CBS Features subkey path inside the `SOFTWARE` hive.
pub const CBS_FEATURES_KEY: &str =
    r"Microsoft\Windows\CurrentVersion\Component Based Servicing\Features";
/// CBS PackagesPending subkey path.
pub const CBS_PACKAGES_PENDING_KEY: &str =
    r"Microsoft\Windows\CurrentVersion\Component Based Servicing\PackagesPending";
/// CBS SessionsPending subkey path.
pub const CBS_SESSIONS_PENDING_KEY: &str =
    r"Microsoft\Windows\CurrentVersion\Component Based Servicing\SessionsPending";

/// Exact signed `CbsInstallState` values (`05 §2.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum CbsInstallState {
    /// `-19` (`-0x13`)
    PartiallyInstalled = -19,
    /// `-18` (`-0x12`)
    Cancel = -18,
    /// `-17` (`-0x11`)
    Superseded = -17,
    /// `-16` (`-0x10`)
    Default = -16,
    /// `-8`
    InvalidPermanent = -8,
    /// `-7`
    InvalidInstalled = -7,
    /// `-4`
    InvalidStaged = -4,
    /// `-2`
    InvalidResolved = -2,
    /// `0`
    Absent = 0,
    /// `1`
    Resolving = 1,
    /// `2`
    Resolved = 2,
    /// `3`
    Staging = 3,
    /// `4`
    Staged = 4,
    /// `5`
    UninstallRequested = 5,
    /// `6`
    InstallRequested = 6,
    /// `7`
    Installed = 7,
    /// `8`
    Permanent = 8,
}

impl CbsInstallState {
    /// Parses a signed `i32` CBS install state value.
    pub fn from_i32(raw: i32) -> Result<Self> {
        match raw {
            -19 => Ok(Self::PartiallyInstalled),
            -18 => Ok(Self::Cancel),
            -17 => Ok(Self::Superseded),
            -16 => Ok(Self::Default),
            -8 => Ok(Self::InvalidPermanent),
            -7 => Ok(Self::InvalidInstalled),
            -4 => Ok(Self::InvalidStaged),
            -2 => Ok(Self::InvalidResolved),
            0 => Ok(Self::Absent),
            1 => Ok(Self::Resolving),
            2 => Ok(Self::Resolved),
            3 => Ok(Self::Staging),
            4 => Ok(Self::Staged),
            5 => Ok(Self::UninstallRequested),
            6 => Ok(Self::InstallRequested),
            7 => Ok(Self::Installed),
            8 => Ok(Self::Permanent),
            other => Err(CrismError::invalid_data(
                "CbsInstallState",
                format!("unknown CBS install state {other}"),
            )),
        }
    }

    /// Maps this `CbsInstallState` onto the DISM `DISM_INSTALL_STATE` enum (`0..=9`).
    #[must_use]
    pub const fn to_dism_state(self) -> DismInstallState {
        match self {
            Self::Absent => DismInstallState::NotPresent,
            Self::UninstallRequested => DismInstallState::UninstallRequested,
            Self::Staged | Self::Resolved => DismInstallState::Staged,
            Self::Staging | Self::Resolving => DismInstallState::Staging,
            Self::Installed | Self::Permanent => DismInstallState::Installed,
            Self::InstallRequested => DismInstallState::InstallRequested,
            Self::Superseded => DismInstallState::Superseded,
            Self::PartiallyInstalled => DismInstallState::PartiallyInstalled,
            Self::Cancel
            | Self::Default
            | Self::InvalidPermanent
            | Self::InvalidInstalled
            | Self::InvalidStaged
            | Self::InvalidResolved => DismInstallState::Unknown,
        }
    }

    /// Returns `true` if this state represents an enabled/installed feature.
    #[must_use]
    pub const fn is_enabled(self) -> bool {
        matches!(self, Self::Installed | Self::Permanent)
    }
}

/// DISM feature state mapping (`0..=9`, `05 §2.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum DismInstallState {
    /// `0`
    Unknown = 0,
    /// `1`
    NotPresent = 1,
    /// `2`
    UninstallRequested = 2,
    /// `3`
    Staged = 3,
    /// `4`
    Staging = 4,
    /// `5`
    Installed = 5,
    /// `6`
    InstallRequested = 6,
    /// `7`
    Superseded = 7,
    /// `8`
    PartiallyInstalled = 8,
    /// `9`
    Removed = 9,
}

/// Detailed view of a single CBS feature stored in `SOFTWARE`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeatureInfo {
    /// Feature name (key name under `CBS\Features\`).
    pub name: String,
    /// Raw CBS state.
    pub cbs_state: CbsInstallState,
    /// Mapped DISM state (reflecting `Removed` when payload is absent).
    pub dism_state: DismInstallState,
    /// Parent features required before this feature may be enabled.
    pub parents: Vec<String>,
    /// Whether the WinSxS payload is present offline.
    pub payload_present: bool,
    /// Whether enabling/disabling requires a deferred custom installer via `pending.xml`.
    pub requires_custom_action: bool,
}

/// Manages offline Windows Features through [`HiveStore`].
#[derive(Debug, Default, Clone, Copy)]
pub struct FeatureManager;

impl FeatureManager {
    /// Lists all feature entries stored under `CBS\Features\`.
    pub fn get_features(
        store: &dyn HiveStore,
        software_hive: HiveHandle,
    ) -> Result<Vec<FeatureInfo>> {
        let names = match store.enum_keys(software_hive, CBS_FEATURES_KEY) {
            Ok(list) => list,
            Err(_) => return Ok(Vec::new()),
        };
        let mut out = Vec::with_capacity(names.len());
        for name in names {
            out.push(Self::get_feature_info(store, software_hive, &name)?);
        }
        Ok(out)
    }

    /// Reads full metadata for `feature_name` (returns `FeatureNotFound` `0x800F_080C` if absent).
    pub fn get_feature_info(
        store: &dyn HiveStore,
        software_hive: HiveHandle,
        feature_name: &str,
    ) -> Result<FeatureInfo> {
        let key = format!(r"{CBS_FEATURES_KEY}\{feature_name}");
        let raw_state = match store.get_value(software_hive, &key, "CurrentState")? {
            Some(RegValue::Dword(v)) => v as i32,
            None => return Err(CrismError::feature_not_found(feature_name)),
            Some(_) => {
                return Err(CrismError::hive_error(
                    "SOFTWARE",
                    format!("feature '{feature_name}' CurrentState is not REG_DWORD"),
                ))
            }
        };
        let cbs_state = CbsInstallState::from_i32(raw_state)?;
        let parents = match store.get_value(software_hive, &key, "Parents")? {
            Some(RegValue::MultiString(list)) => list,
            _ => Vec::new(),
        };
        let payload_present = !matches!(
            store.get_value(software_hive, &key, "PayloadPresent")?,
            Some(RegValue::Dword(0))
        );
        let requires_custom_action = matches!(store.get_value(software_hive, &key, "RequiresCustomAction")?, Some(RegValue::Dword(v)) if v != 0);

        let dism_state = if !payload_present && cbs_state == CbsInstallState::Absent {
            DismInstallState::Removed
        } else {
            cbs_state.to_dism_state()
        };

        Ok(FeatureInfo {
            name: feature_name.to_string(),
            cbs_state,
            dism_state,
            parents,
            payload_present,
            requires_custom_action,
        })
    }

    /// Enables `feature_name` (and its parent chain recursively when `all == true`).
    ///
    /// - Missing features return [`CrismError::feature_not_found`] (`0x800F_080C`).
    /// - Parent cycles return [`CrismError::cyclic_dependency`] (`0x800F_081F`).
    /// - Removed payloads without `source` return `FileNotFound`.
    /// - Features requiring custom installers queue `pending.xml` ops and return
    ///   [`ServicingOutcome::PendingReboot`] (`3010`).
    pub fn enable_feature(
        store: &mut dyn HiveStore,
        software_hive: HiveHandle,
        feature_name: &str,
        all: bool,
        source: Option<&Path>,
        pending: &mut PendingXmlWriter,
    ) -> Result<ServicingOutcome> {
        let mut visiting = BTreeSet::new();
        let mut order = Vec::new();
        Self::resolve_enable_chain(
            store,
            software_hive,
            feature_name,
            all,
            &mut visiting,
            &mut order,
        )?;

        let mut staged_ops = 0usize;
        let mut warnings = Vec::new();

        for info in order {
            if !info.payload_present && source.is_none() {
                return Err(CrismError::file_not_found(format!(
                    "payload for feature '{}' was removed; specify --source",
                    info.name
                )));
            }
            let key = format!(r"{CBS_FEATURES_KEY}\{}", info.name);
            if info.requires_custom_action {
                store.set_value(
                    software_hive,
                    &key,
                    "CurrentState",
                    RegValue::Dword(CbsInstallState::InstallRequested as u32),
                )?;
                store.set_value(
                    software_hive,
                    CBS_ROOT_KEY,
                    "ReservesRebootPending",
                    RegValue::Dword(1),
                )?;
                store.set_value(
                    software_hive,
                    CBS_PACKAGES_PENDING_KEY,
                    &info.name,
                    RegValue::String("InstallRequested".to_string()),
                )?;
                store.set_value(
                    software_hive,
                    CBS_SESSIONS_PENDING_KEY,
                    &info.name,
                    RegValue::Dword(1),
                )?;
                pending.push(PoqOp::SetKeyValue {
                    path: format!(r"\Registry\Machine\SOFTWARE\{key}"),
                    name: "CurrentState".to_string(),
                    value_type: "REG_DWORD".to_string(),
                    value: (CbsInstallState::Installed as u32).to_string(),
                });
                pending.push_note(format!(
                    "feature '{}' requires custom installer; staged for first boot",
                    info.name
                ));
                staged_ops += 1;
                warnings.push(format!(
                    "feature '{}' requires first-boot installer execution; staged in pending.xml",
                    info.name
                ));
            } else {
                store.set_value(
                    software_hive,
                    &key,
                    "CurrentState",
                    RegValue::Dword(CbsInstallState::Installed as u32),
                )?;
                if !info.payload_present && source.is_some() {
                    store.set_value(software_hive, &key, "PayloadPresent", RegValue::Dword(1))?;
                }
            }
        }

        if staged_ops > 0 {
            Ok(ServicingOutcome::PendingReboot {
                staged_ops,
                warnings,
            })
        } else {
            Ok(ServicingOutcome::Applied { warnings })
        }
    }

    /// Disables `feature_name`, rejecting attempts when an enabled child feature still
    /// depends on it.
    pub fn disable_feature(
        store: &mut dyn HiveStore,
        software_hive: HiveHandle,
        feature_name: &str,
        remove_payload: bool,
        pending: &mut PendingXmlWriter,
    ) -> Result<ServicingOutcome> {
        let info = Self::get_feature_info(store, software_hive, feature_name)?;
        let all_features = Self::get_features(store, software_hive)?;
        for child in &all_features {
            if child.cbs_state.is_enabled()
                && child
                    .parents
                    .iter()
                    .any(|p| p.eq_ignore_ascii_case(&info.name))
            {
                return Err(CrismError::invalid_argument(format!(
                    "cannot disable '{}' while dependent feature '{}' is still enabled",
                    info.name, child.name
                )));
            }
        }

        let key = format!(r"{CBS_FEATURES_KEY}\{}", info.name);
        if info.requires_custom_action {
            store.set_value(
                software_hive,
                &key,
                "CurrentState",
                RegValue::Dword(CbsInstallState::UninstallRequested as u32),
            )?;
            store.set_value(
                software_hive,
                CBS_ROOT_KEY,
                "ReservesRebootPending",
                RegValue::Dword(1),
            )?;
            pending.push(PoqOp::SetKeyValue {
                path: format!(r"\Registry\Machine\SOFTWARE\{key}"),
                name: "CurrentState".to_string(),
                value_type: "REG_DWORD".to_string(),
                value: (CbsInstallState::Absent as u32).to_string(),
            });
            return Ok(ServicingOutcome::PendingReboot {
                staged_ops: 1,
                warnings: vec![format!(
                    "feature '{}' disable requires first-boot installer; staged in pending.xml",
                    info.name
                )],
            });
        }

        let new_state = if remove_payload {
            store.set_value(software_hive, &key, "PayloadPresent", RegValue::Dword(0))?;
            CbsInstallState::Absent
        } else {
            CbsInstallState::Staged
        };
        store.set_value(
            software_hive,
            &key,
            "CurrentState",
            RegValue::Dword(new_state as u32),
        )?;
        Ok(ServicingOutcome::Applied {
            warnings: Vec::new(),
        })
    }

    fn resolve_enable_chain(
        store: &dyn HiveStore,
        software_hive: HiveHandle,
        feature_name: &str,
        all: bool,
        visiting: &mut BTreeSet<String>,
        order: &mut Vec<FeatureInfo>,
    ) -> Result<()> {
        let lower = feature_name.to_ascii_lowercase();
        if !visiting.insert(lower.clone()) {
            return Err(CrismError::cyclic_dependency(feature_name));
        }

        let info = Self::get_feature_info(store, software_hive, feature_name)?;
        if all {
            for parent in &info.parents {
                Self::resolve_enable_chain(store, software_hive, parent, true, visiting, order)?;
            }
        } else {
            for parent in &info.parents {
                let pinfo = Self::get_feature_info(store, software_hive, parent)?;
                if !pinfo.cbs_state.is_enabled() {
                    return Err(CrismError::invalid_argument(format!(
                        "parent feature '{}' is not enabled; pass --all to enable dependencies",
                        pinfo.name
                    )));
                }
            }
        }

        visiting.remove(&lower);
        if !order
            .iter()
            .any(|f| f.name.eq_ignore_ascii_case(&info.name))
        {
            order.push(info);
        }
        Ok(())
    }
}

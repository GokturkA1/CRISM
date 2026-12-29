//! Mount lifecycle state machine (`03 §1.3`) and persistent JSON registry.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use crism_types::{CrismError, MountId, MountRecord, MountState, Result};

/// Validates mount state transitions per `03 §1.3`.
#[derive(Debug, Default, Clone, Copy)]
pub struct MountStateMachine;

impl MountStateMachine {
    /// Returns `true` when transitioning `from -> to` is permitted.
    #[must_use]
    pub const fn can_transition(from: MountState, to: MountState) -> bool {
        matches!(
            (from, to),
            (MountState::Unmounted, MountState::Mounting)
                | (MountState::Mounting, MountState::MountedRo)
                | (MountState::Mounting, MountState::MountedRw)
                | (MountState::Mounting, MountState::Failed)
                | (MountState::MountedRw, MountState::Committing)
                | (MountState::MountedRw, MountState::Unmounting)
                | (MountState::MountedRo, MountState::Unmounting)
                | (MountState::Committing, MountState::MountedRw)
                | (MountState::Committing, MountState::Unmounting)
                | (MountState::Committing, MountState::Unmounted)
                | (MountState::Committing, MountState::Failed)
                | (MountState::Unmounting, MountState::Unmounted)
                | (MountState::Unmounting, MountState::Failed)
                | (MountState::Failed, MountState::Unmounted)
        )
    }

    /// Validates a transition and returns an `InvalidArgument` error when disallowed.
    pub fn transition(current: MountState, next: MountState) -> Result<MountState> {
        if Self::can_transition(current, next) {
            Ok(next)
        } else {
            Err(CrismError::invalid_argument(format!(
                "invalid mount state transition: {current:?} -> {next:?}"
            )))
        }
    }

    /// Ensures a mount state allows mutations and commits (`MountedRw` only).
    pub fn require_writable(state: MountState) -> Result<()> {
        match state {
            MountState::MountedRw => Ok(()),
            MountState::MountedRo => Err(CrismError::access_denied(
                "mount point is read-only; mutations and commit are disallowed",
            )),
            other => Err(CrismError::invalid_argument(format!(
                "mount point is not writable in state {other:?}"
            ))),
        }
    }
}

/// Persistent JSON registry of active and stale mount records.
#[derive(Debug, Clone)]
pub struct MountRegistry {
    registry_path: Option<PathBuf>,
    records: BTreeMap<PathBuf, MountRecord>,
}

impl Default for MountRegistry {
    fn default() -> Self {
        Self::in_memory()
    }
}

impl MountRegistry {
    /// Creates an ephemeral in-memory mount registry (useful for tests/embedded use).
    #[must_use]
    pub fn in_memory() -> Self {
        Self {
            registry_path: None,
            records: BTreeMap::new(),
        }
    }

    /// Loads or initializes a JSON-backed mount registry at `path`.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        let mut records = BTreeMap::new();
        if path.exists() {
            let content = fs::read_to_string(&path)?;
            let list: Vec<MountRecord> = serde_json::from_str(&content).map_err(|err| {
                CrismError::invalid_data(
                    path.display(),
                    format!("mount registry JSON parse error: {err}"),
                )
            })?;
            for rec in list {
                records.insert(rec.mount_dir.clone(), rec);
            }
        }
        Ok(Self {
            registry_path: Some(path),
            records,
        })
    }

    /// Registers a new mount record after verifying no active mount occupies `mount_dir`.
    pub fn insert(&mut self, record: MountRecord) -> Result<()> {
        if let Some(existing) = self.records.get(&record.mount_dir) {
            if existing.state != MountState::Unmounted && existing.state != MountState::Failed {
                return Err(CrismError::already_exists(format!(
                    "mount point '{}' is already active ({:?})",
                    record.mount_dir.display(),
                    existing.state
                )));
            }
        }
        self.records.insert(record.mount_dir.clone(), record);
        self.persist()
    }

    /// Inserts a record verbatim without active-state checks (used by tests/recovery).
    pub fn insert_unchecked(&mut self, record: MountRecord) -> Result<()> {
        self.records.insert(record.mount_dir.clone(), record);
        self.persist()
    }

    /// Returns a mount record by `mount_dir`.
    #[must_use]
    pub fn get(&self, mount_dir: &Path) -> Option<&MountRecord> {
        self.records.get(mount_dir)
    }

    /// Transitions the state of the mount record at `mount_dir`.
    pub fn set_state(&mut self, mount_dir: &Path, next: MountState) -> Result<()> {
        let rec = self
            .records
            .get_mut(mount_dir)
            .ok_or_else(|| CrismError::file_not_found(mount_dir.display()))?;
        let updated = MountStateMachine::transition(rec.state, next)?;
        rec.state = updated;
        self.persist()
    }

    /// Removes the record at `mount_dir`.
    pub fn remove(&mut self, mount_dir: &Path) -> Result<Option<MountRecord>> {
        let removed = self.records.remove(mount_dir);
        self.persist()?;
        Ok(removed)
    }

    /// Returns all known mount records.
    #[must_use]
    pub fn list(&self) -> Vec<MountRecord> {
        self.records.values().cloned().collect()
    }

    /// Cleans up stale/incomplete mount records (`Mounting`, `Committing`, `Unmounting`, `Failed`)
    /// and returns the cleaned [`MountId`] values.
    pub fn cleanup_stale(&mut self) -> Result<Vec<MountId>> {
        let stale_dirs: Vec<PathBuf> = self
            .records
            .iter()
            .filter(|(_, r)| {
                matches!(
                    r.state,
                    MountState::Mounting
                        | MountState::Committing
                        | MountState::Unmounting
                        | MountState::Failed
                        | MountState::Unmounted
                )
            })
            .map(|(k, _)| k.clone())
            .collect();

        let mut cleaned = Vec::with_capacity(stale_dirs.len());
        for dir in stale_dirs {
            if let Some(rec) = self.records.remove(&dir) {
                cleaned.push(rec.id);
            }
        }
        self.persist()?;
        Ok(cleaned)
    }

    fn persist(&self) -> Result<()> {
        let Some(ref path) = self.registry_path else {
            return Ok(());
        };
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        let fname = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "mounts.json".to_string());
        let tmp = parent.join(format!(".{fname}.crism.tmp"));

        let list: Vec<&MountRecord> = self.records.values().collect();
        let bytes = serde_json::to_vec_pretty(&list).map_err(|err| {
            CrismError::invalid_data("mount_registry", format!("JSON serialize error: {err}"))
        })?;

        let write_res = (|| -> Result<()> {
            let mut f = File::create(&tmp)?;
            f.write_all(&bytes)?;
            f.flush()?;
            f.sync_all()?;
            Ok(())
        })();

        if let Err(err) = write_res {
            let _ = fs::remove_file(&tmp);
            return Err(err);
        }
        if let Err(err) = fs::rename(&tmp, path) {
            let _ = fs::remove_file(&tmp);
            return Err(CrismError::from(err));
        }
        Ok(())
    }
}

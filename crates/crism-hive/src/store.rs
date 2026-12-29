//! Atomic multi-hive [`OfflineHiveStore`] implementing [`crism_types::HiveStore`]
//! with `*.crism.bak` backups, journal tracking, and full rollback on failure.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use crism_types::{CrismError, HiveHandle, HiveName, HiveStore, RegValue, Result};

use crate::regf::RegfHive;

/// Returns the standard offline image-relative path for a logical [`HiveName`].
#[must_use]
pub const fn hive_relative_path(name: HiveName) -> &'static str {
    match name {
        HiveName::Software => "Windows/System32/config/SOFTWARE",
        HiveName::System => "Windows/System32/config/SYSTEM",
        HiveName::Components => "Windows/System32/config/COMPONENTS",
        HiveName::Drivers => "Windows/System32/config/DRIVERS",
        HiveName::Default => "Windows/System32/config/DEFAULT",
        HiveName::NtUserDefault => "Users/Default/NTUSER.DAT",
    }
}

/// Human-readable label for a [`HiveName`].
#[must_use]
pub const fn hive_label(name: HiveName) -> &'static str {
    match name {
        HiveName::Software => "SOFTWARE",
        HiveName::System => "SYSTEM",
        HiveName::Components => "COMPONENTS",
        HiveName::Drivers => "DRIVERS",
        HiveName::Default => "DEFAULT",
        HiveName::NtUserDefault => "NTUSER.DAT",
    }
}

/// Recorded mutation entry inside a [`HiveJournal`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HiveJournalEntry {
    /// Key creation.
    CreateKey {
        /// Logical hive handle.
        handle: HiveHandle,
        /// Relative key path.
        key: String,
    },
    /// Key deletion.
    DeleteKey {
        /// Logical hive handle.
        handle: HiveHandle,
        /// Relative key path.
        key: String,
    },
    /// Value assignment.
    SetValue {
        /// Logical hive handle.
        handle: HiveHandle,
        /// Relative key path.
        key: String,
        /// Value name.
        name: String,
    },
    /// Value deletion.
    DeleteValue {
        /// Logical hive handle.
        handle: HiveHandle,
        /// Relative key path.
        key: String,
        /// Value name.
        name: String,
    },
    /// Security descriptor replacement.
    SetKeySecurity {
        /// Logical hive handle.
        handle: HiveHandle,
        /// Relative key path.
        key: String,
    },
}

/// In-memory mutation journal tracking pending changes in a transaction.
#[derive(Debug, Default, Clone)]
pub struct HiveJournal {
    entries: Vec<HiveJournalEntry>,
}

impl HiveJournal {
    /// Appends a mutation record.
    pub fn push(&mut self, entry: HiveJournalEntry) {
        self.entries.push(entry);
    }

    /// Returns all recorded entries.
    #[must_use]
    pub fn entries(&self) -> &[HiveJournalEntry] {
        &self.entries
    }

    /// Clears the journal.
    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

/// Active multi-hive transaction metadata (backup path tracking).
#[derive(Debug, Default, Clone)]
pub struct HiveTransaction {
    /// Map of target hive path to its `*.crism.bak` backup file path.
    pub backups: BTreeMap<PathBuf, PathBuf>,
}

/// Cross-platform pure-Rust offline [`HiveStore`] managing multiple REGF hives
/// under an offline Windows image root.
#[derive(Debug)]
pub struct OfflineHiveStore {
    image_root: PathBuf,
    next_handle: u64,
    hives: BTreeMap<u64, (HiveName, PathBuf, RegfHive)>,
    journal: HiveJournal,
    tx: HiveTransaction,
    read_only: bool,
    /// Optional test hook: fail after writing N hives during `commit_all`.
    simulate_commit_error_after: Option<usize>,
}

impl OfflineHiveStore {
    /// Opens an offline image root for read-write hive transactions.
    #[must_use]
    pub fn new(image_root: impl Into<PathBuf>) -> Self {
        Self {
            image_root: image_root.into(),
            next_handle: 1,
            hives: BTreeMap::new(),
            journal: HiveJournal::default(),
            tx: HiveTransaction::default(),
            read_only: false,
            simulate_commit_error_after: None,
        }
    }

    /// Opens an offline image root in read-only inspection mode.
    #[must_use]
    pub fn open_read_only(image_root: impl Into<PathBuf>) -> Self {
        let mut s = Self::new(image_root);
        s.read_only = true;
        s
    }

    /// Returns the mutation journal recorded during the current transaction.
    #[must_use]
    pub fn journal(&self) -> &HiveJournal {
        &self.journal
    }

    /// Returns the `*.crism.bak` backup path recorded for `name` (if backed up).
    #[must_use]
    pub fn backup_path_for(&self, name: HiveName) -> Option<PathBuf> {
        let target = self.image_root.join(hive_relative_path(name));
        self.tx.backups.get(&target).cloned()
    }

    /// Configures a test hook that returns a simulated `HiveError` after writing
    /// `count` hives during [`HiveStore::commit_all`], triggering automatic rollback.
    pub fn set_simulate_commit_error_after(&mut self, count: Option<usize>) {
        self.simulate_commit_error_after = count;
    }

    /// Reads the raw self-relative Windows `SECURITY_DESCRIPTOR` of a key.
    pub fn get_key_security(&self, h: HiveHandle, key: &str) -> Result<Option<Vec<u8>>> {
        let (_, _, hive) = self.get_entry(h)?;
        hive.get_key_security(key)
    }

    /// Exposes the underlying [`RegfHive`] for read-only inspection.
    pub fn hive(&self, h: HiveHandle) -> Result<&RegfHive> {
        Ok(&self.get_entry(h)?.2)
    }

    fn get_entry(&self, h: HiveHandle) -> Result<&(HiveName, PathBuf, RegfHive)> {
        self.hives.get(&h.0).ok_or_else(|| {
            CrismError::hive_error("HiveStore", format!("invalid HiveHandle({})", h.0))
        })
    }

    fn get_entry_mut(&mut self, h: HiveHandle) -> Result<&mut (HiveName, PathBuf, RegfHive)> {
        if self.read_only {
            return Err(CrismError::hive_error(
                "HiveStore",
                "store is opened read-only; mutations are disallowed",
            ));
        }
        self.hives.get_mut(&h.0).ok_or_else(|| {
            CrismError::hive_error("HiveStore", format!("invalid HiveHandle({})", h.0))
        })
    }

    fn backup_path(target: &Path) -> PathBuf {
        PathBuf::from(format!("{}.crism.bak", target.display()))
    }
}

impl HiveStore for OfflineHiveStore {
    fn open_hive(&mut self, name: HiveName) -> Result<HiveHandle> {
        // Reuse existing handle if already opened.
        for (&h, (existing_name, _, _)) in &self.hives {
            if *existing_name == name {
                return Ok(HiveHandle(h));
            }
        }
        let path = self.image_root.join(hive_relative_path(name));
        let hive = RegfHive::open(&path, hive_label(name))?;
        let handle = self.next_handle;
        self.next_handle = self.next_handle.saturating_add(1);
        self.hives.insert(handle, (name, path, hive));
        Ok(HiveHandle(handle))
    }

    fn get_value(&self, h: HiveHandle, key: &str, name: &str) -> Result<Option<RegValue>> {
        self.get_entry(h)?.2.get_value(key, name)
    }

    fn set_value(&mut self, h: HiveHandle, key: &str, name: &str, val: RegValue) -> Result<()> {
        self.get_entry_mut(h)?.2.set_value(key, name, &val)?;
        self.journal.push(HiveJournalEntry::SetValue {
            handle: h,
            key: key.to_string(),
            name: name.to_string(),
        });
        Ok(())
    }

    fn delete_value(&mut self, h: HiveHandle, key: &str, name: &str) -> Result<()> {
        self.get_entry_mut(h)?.2.delete_value(key, name)?;
        self.journal.push(HiveJournalEntry::DeleteValue {
            handle: h,
            key: key.to_string(),
            name: name.to_string(),
        });
        Ok(())
    }

    fn create_key(&mut self, h: HiveHandle, key: &str) -> Result<()> {
        let _ = self.get_entry_mut(h)?.2.create_key(key)?;
        self.journal.push(HiveJournalEntry::CreateKey {
            handle: h,
            key: key.to_string(),
        });
        Ok(())
    }

    fn delete_key(&mut self, h: HiveHandle, key: &str) -> Result<()> {
        self.get_entry_mut(h)?.2.delete_key(key)?;
        self.journal.push(HiveJournalEntry::DeleteKey {
            handle: h,
            key: key.to_string(),
        });
        Ok(())
    }

    fn set_key_security(&mut self, h: HiveHandle, key: &str, sd: &[u8]) -> Result<()> {
        self.get_entry_mut(h)?.2.set_key_security(key, sd)?;
        self.journal.push(HiveJournalEntry::SetKeySecurity {
            handle: h,
            key: key.to_string(),
        });
        Ok(())
    }

    fn enum_keys(&self, h: HiveHandle, key: &str) -> Result<Vec<String>> {
        self.get_entry(h)?.2.enum_keys(key)
    }

    fn enum_values(&self, h: HiveHandle, key: &str) -> Result<Vec<String>> {
        self.get_entry(h)?.2.enum_values(key)
    }

    fn commit_all(&mut self) -> Result<()> {
        if self.read_only {
            return Err(CrismError::hive_error(
                "HiveStore",
                "store is opened read-only; commit_all disallowed",
            ));
        }

        let modified_handles: Vec<u64> = self
            .hives
            .iter()
            .filter(|(_, (_, _, hive))| hive.is_modified())
            .map(|(&h, _)| h)
            .collect();

        if modified_handles.is_empty() {
            return Ok(());
        }

        // Phase 1: create durable `*.crism.bak` backups before mutating any target file.
        for &h in &modified_handles {
            if let Some((_, path, _)) = self.hives.get(&h) {
                let bak = Self::backup_path(path);
                let orig = fs::read(path)?;
                atomic_write_hive(&bak, &orig)?;
                self.tx.backups.insert(path.clone(), bak);
            }
        }

        // Phase 2: serialize & atomically replace each modified hive.
        let mut written = 0usize;
        let commit_res = (|| -> Result<()> {
            for &h in &modified_handles {
                if let Some(limit) = self.simulate_commit_error_after {
                    if written >= limit {
                        return Err(CrismError::hive_error(
                            "HiveStore",
                            format!("simulated commit failure after writing {written} hive(s)"),
                        ));
                    }
                }
                let (_, path, hive) = self
                    .hives
                    .get_mut(&h)
                    .ok_or_else(|| CrismError::hive_error("HiveStore", "handle disappeared"))?;
                let bytes = hive.prepare_commit_bytes()?;
                atomic_write_hive(path, &bytes)?;
                written += 1;
            }
            Ok(())
        })();

        if let Err(err) = commit_res {
            let _ = self.rollback_all();
            return Err(err);
        }

        self.journal.clear();
        Ok(())
    }

    fn rollback_all(&mut self) -> Result<()> {
        let mut first_err: Option<CrismError> = None;
        let backups: Vec<(PathBuf, PathBuf)> = self
            .tx
            .backups
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();

        for (target, bak) in backups {
            if bak.exists() {
                if let Err(err) = fs::read(&bak)
                    .map_err(CrismError::from)
                    .and_then(|bytes| atomic_write_hive(&target, &bytes))
                {
                    if first_err.is_none() {
                        first_err = Some(err);
                    }
                }
            }
        }

        // Reload all opened hives from disk so in-memory state matches restored files.
        let handles: Vec<u64> = self.hives.keys().copied().collect();
        for h in handles {
            if let Some((name, path, hive_slot)) = self.hives.get_mut(&h) {
                if let Ok(reloaded) = RegfHive::open(path, hive_label(*name)) {
                    *hive_slot = reloaded;
                }
            }
        }

        self.journal.clear();
        match first_err {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }
}

fn atomic_write_hive(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    if !parent.as_os_str().is_empty() {
        fs::create_dir_all(parent)?;
    }
    let fname = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "hive".to_string());
    let tmp = parent.join(format!(".{fname}.crism.tmp"));
    let write_res = (|| -> Result<()> {
        let mut f = File::create(&tmp)?;
        f.write_all(bytes)?;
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

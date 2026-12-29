//! Safest pure-Rust [`VirtualMountBackend`] implementing [`MountBackend`],
//! optional `user.crism.*` xattr helpers, and platform feature-gate stubs for
//! `mount-fuse` and `mount-winfsp`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crism_types::{
    CrismError, FileTime, Guid, ImageHandle, MountBackend, MountId, MountOptions, MountRecord,
    MountState, Result,
};
use crism_wim::{ImageXml, WimReader, WimWriter};

use crate::bridge::BridgedTree;
use crate::cache::DEFAULT_SOLID_CACHE_BYTES;
use crate::cow::CowOverlay;
use crate::path_guard::PathGuard;
use crate::state::{MountRegistry, MountStateMachine};

/// Prefix used for exposing NTFS metadata through extended attributes on POSIX hosts.
pub const XATTR_PREFIX: &str = "user.crism.";

/// Encodes a raw security descriptor as a `user.crism.sd` xattr entry.
#[must_use]
pub fn encode_sd_xattr(raw_sd: &[u8]) -> (&'static str, Vec<u8>) {
    ("user.crism.sd", raw_sd.to_vec())
}

/// Encodes an alternate data stream payload as a `user.crism.ads.<name>` xattr entry.
#[must_use]
pub fn encode_ads_xattr(stream_name: &str, data: &[u8]) -> (String, Vec<u8>) {
    (format!("{XATTR_PREFIX}ads.{stream_name}"), data.to_vec())
}

/// Active mount session holding the read-only lower tree and writable CoW overlay.
#[derive(Debug)]
struct ActiveSession {
    source_path: PathBuf,
    image_index: u32,
    read_only: bool,
    base: BridgedTree,
    cow: CowOverlay,
    /// Preserves the backing reader metadata (header, XML, other images, solid cache).
    reader: WimReader,
    /// Optional test hook simulating a commit failure before touching disk.
    simulate_commit_error: bool,
}

/// Cross-platform pure-Rust [`MountBackend`] operating on in-image virtual trees
/// with a CoW upper layer and atomic `commit` / `commit --append`.
///
/// The backing WIM/ESD file stays strictly read-only until `unmount(dir, true, ...)`.
#[derive(Debug)]
pub struct VirtualMountBackend {
    registry: MountRegistry,
    sessions: BTreeMap<PathBuf, ActiveSession>,
    next_id_seq: u64,
}

impl Default for VirtualMountBackend {
    fn default() -> Self {
        Self::new(MountRegistry::in_memory())
    }
}

impl VirtualMountBackend {
    /// Creates a new backend backed by the given [`MountRegistry`].
    #[must_use]
    pub fn new(registry: MountRegistry) -> Self {
        let next_id_seq = registry
            .list()
            .into_iter()
            .map(|r| u64::from(r.id.0.to_fields().0))
            .max()
            .map_or(1, |m| m.saturating_add(1));
        Self {
            registry,
            sessions: BTreeMap::new(),
            next_id_seq,
        }
    }

    /// Reads a file from the mounted session (through the CoW overlay).
    pub fn read_file(&self, mount_dir: &Path, rel_path: &str) -> Result<Vec<u8>> {
        let session = self.session(mount_dir)?;
        session.cow.read_file(rel_path, &session.base)
    }

    /// Reads an alternate data stream from the mounted session.
    pub fn read_alt_stream(
        &self,
        mount_dir: &Path,
        rel_path: &str,
        stream_name: &str,
    ) -> Result<Vec<u8>> {
        let session = self.session(mount_dir)?;
        session
            .cow
            .read_alt_stream(rel_path, stream_name, &session.base)
    }

    /// Resolves a symlink/junction target inside `mount_dir` using [`PathGuard`].
    pub fn resolve_link(&self, mount_dir: &Path, parent_rel: &str, target: &str) -> Result<String> {
        let _ = self.session(mount_dir)?;
        PathGuard::resolve_link_target(parent_rel, target)
    }

    /// Writes or creates a file inside a `MOUNTED_RW` session's CoW layer.
    pub fn write_file(
        &mut self,
        mount_dir: &Path,
        rel_path: &str,
        content: Vec<u8>,
        write_time: FileTime,
    ) -> Result<()> {
        let rec_state = self.record_state(mount_dir)?;
        MountStateMachine::require_writable(rec_state)?;
        let session = self.session_mut(mount_dir)?;
        session
            .cow
            .write_file(rel_path, content, write_time, &session.base)
    }

    /// Creates a directory inside a `MOUNTED_RW` session's CoW layer.
    pub fn create_dir(&mut self, mount_dir: &Path, rel_path: &str) -> Result<()> {
        let rec_state = self.record_state(mount_dir)?;
        MountStateMachine::require_writable(rec_state)?;
        let session = self.session_mut(mount_dir)?;
        session.cow.create_dir(rel_path, &session.base)
    }

    /// Deletes a path (via tombstone) inside a `MOUNTED_RW` session's CoW layer.
    pub fn delete(&mut self, mount_dir: &Path, rel_path: &str) -> Result<()> {
        let rec_state = self.record_state(mount_dir)?;
        MountStateMachine::require_writable(rec_state)?;
        let session = self.session_mut(mount_dir)?;
        session.cow.delete(rel_path, &session.base)
    }

    /// Renames a path inside a `MOUNTED_RW` session's CoW layer.
    pub fn rename(&mut self, mount_dir: &Path, from_rel: &str, to_rel: &str) -> Result<()> {
        let rec_state = self.record_state(mount_dir)?;
        MountStateMachine::require_writable(rec_state)?;
        let session = self.session_mut(mount_dir)?;
        session.cow.rename(from_rel, to_rel, &session.base)
    }

    /// Reads a byte range from a mounted solid ESD archive using its bounded LRU cache.
    pub fn read_solid_range(&mut self, mount_dir: &Path, offset: u64, len: u64) -> Result<Vec<u8>> {
        let session = self.session_mut(mount_dir)?;
        session.reader.read_solid_range(offset, len)
    }

    /// Injects a simulated commit failure flag (used in atomic rollback tests).
    pub fn set_simulate_commit_error(&mut self, mount_dir: &Path, fail: bool) -> Result<()> {
        let session = self.session_mut(mount_dir)?;
        session.simulate_commit_error = fail;
        Ok(())
    }

    /// Exposes the underlying [`MountRegistry`] for inspection or recovery testing.
    pub fn registry_mut(&mut self) -> &mut MountRegistry {
        &mut self.registry
    }

    fn session(&self, mount_dir: &Path) -> Result<&ActiveSession> {
        self.sessions
            .get(mount_dir)
            .ok_or_else(|| CrismError::file_not_found(mount_dir.display()))
    }

    fn session_mut(&mut self, mount_dir: &Path) -> Result<&mut ActiveSession> {
        self.sessions
            .get_mut(mount_dir)
            .ok_or_else(|| CrismError::file_not_found(mount_dir.display()))
    }

    fn record_state(&self, mount_dir: &Path) -> Result<MountState> {
        self.registry
            .get(mount_dir)
            .map(|r| r.state)
            .ok_or_else(|| CrismError::file_not_found(mount_dir.display()))
    }

    fn commit_session(session: &mut ActiveSession, append: bool) -> Result<()> {
        if session.simulate_commit_error {
            return Err(CrismError::invalid_data(
                session.source_path.display(),
                "simulated commit failure before atomic rename",
            ));
        }

        let merged = session.cow.apply_to(&session.base)?;
        let mut writer = WimWriter::with_header(session.reader.header.clone());
        writer.xml = session.reader.xml.clone();
        writer.write_integrity = session.reader.integrity.is_some();
        if let Some(ref table) = session.reader.integrity {
            writer.integrity_chunk_size = table.chunk_size;
        }

        let existing_count = session.reader.header.image_count;
        let mut existing_trees: Vec<BridgedTree> = Vec::with_capacity(existing_count as usize);
        for idx in 1..=existing_count {
            let meta = session.reader.read_image_metadata(idx)?;
            let bridged = BridgedTree::from_wim(&mut session.reader, &meta)?;
            existing_trees.push(bridged);
        }

        if append {
            for bt in &existing_trees {
                let m = bt.to_wim(&mut writer)?;
                writer.add_image(m);
            }
            let appended_meta = merged.to_wim(&mut writer)?;
            let new_idx = writer.add_image(appended_meta);
            writer.xml.images.push(ImageXml {
                index: new_idx,
                name: Some(format!("Image {new_idx}")),
                ..ImageXml::default()
            });
        } else {
            let target_pos = (session.image_index.saturating_sub(1)) as usize;
            for (i, bt) in existing_trees.iter().enumerate() {
                let m = if i == target_pos {
                    merged.to_wim(&mut writer)?
                } else {
                    bt.to_wim(&mut writer)?
                };
                writer.add_image(m);
            }
        }

        writer.write_to_path(&session.source_path)
    }
}

impl MountBackend for VirtualMountBackend {
    fn mount(
        &mut self,
        source: &ImageHandle,
        mount_dir: &Path,
        opts: &MountOptions,
    ) -> Result<MountId> {
        let cache_bytes = opts.solid_cache_bytes.unwrap_or(DEFAULT_SOLID_CACHE_BYTES);
        let mut reader = WimReader::open_with_cache(&source.source_path, cache_bytes)?;

        if opts.check_integrity && reader.integrity.is_some() {
            reader.verify_integrity()?;
        }

        let meta = reader.read_image_metadata(source.image_index)?;
        let base = BridgedTree::from_wim(&mut reader, &meta)?;

        let seq = self.next_id_seq;
        self.next_id_seq = self.next_id_seq.saturating_add(1);
        let id = MountId(Guid::from_fields(
            seq as u32,
            0x4352,
            0x4953,
            [0x4D, 0, 0, 0, 0, 0, 0, (seq & 0xFF) as u8],
        ));

        self.registry.insert(MountRecord {
            id,
            source_path: source.source_path.clone(),
            image_index: source.image_index,
            mount_dir: mount_dir.to_path_buf(),
            read_only: opts.read_only,
            state: MountState::Mounting,
        })?;

        let final_state = if opts.read_only {
            MountState::MountedRo
        } else {
            MountState::MountedRw
        };
        self.registry.set_state(mount_dir, final_state)?;

        self.sessions.insert(
            mount_dir.to_path_buf(),
            ActiveSession {
                source_path: source.source_path.clone(),
                image_index: source.image_index,
                read_only: opts.read_only,
                base,
                cow: CowOverlay::new(),
                reader,
                simulate_commit_error: false,
            },
        );

        Ok(id)
    }

    fn unmount(&mut self, mount_dir: &Path, commit: bool, append: bool) -> Result<()> {
        let state = self.record_state(mount_dir)?;
        if state == MountState::Unmounted {
            return Err(CrismError::invalid_argument("mount point is not mounted"));
        }

        if commit {
            MountStateMachine::require_writable(state)?;
            self.registry.set_state(mount_dir, MountState::Committing)?;
            let commit_res = {
                let session = self.session_mut(mount_dir)?;
                Self::commit_session(session, append)
            };
            if let Err(err) = commit_res {
                let _ = self.registry.set_state(mount_dir, MountState::MountedRw);
                return Err(err);
            }
        } else {
            let session = self.session_mut(mount_dir)?;
            session.cow.discard();
        }

        self.registry.set_state(mount_dir, MountState::Unmounting)?;
        if let Some(session) = self.sessions.remove(mount_dir) {
            let _ = session.read_only;
        }
        self.registry.set_state(mount_dir, MountState::Unmounted)?;
        let _ = self.registry.remove(mount_dir)?;
        Ok(())
    }

    fn list_mounts(&self) -> Result<Vec<MountRecord>> {
        Ok(self.registry.list())
    }

    fn cleanup(&mut self) -> Result<Vec<MountId>> {
        let cleaned = self.registry.cleanup_stale()?;
        Ok(cleaned)
    }
}

/// Optional FUSE / Fuse-T mount backend gate (`--features mount-fuse`).
///
/// Native `fuser` / Fuse-T bindings are intentionally decoupled until platform
/// packages are opted in; calling [`MountBackend::mount`] returns a clear
/// original `crism` error directing callers to the in-image virtual tree workflow.
#[cfg(feature = "mount-fuse")]
#[derive(Debug, Default)]
pub struct FuseMountBackend;

#[cfg(feature = "mount-fuse")]
impl MountBackend for FuseMountBackend {
    fn mount(
        &mut self,
        _source: &ImageHandle,
        _mount_dir: &Path,
        _opts: &MountOptions,
    ) -> Result<MountId> {
        Err(CrismError::unsupported(
            "native FUSE/Fuse-T driver binding is not enabled in this build; use VirtualMountBackend or direct in-image virtual tree operations",
        ))
    }

    fn unmount(&mut self, _mount_dir: &Path, _commit: bool, _append: bool) -> Result<()> {
        Err(CrismError::unsupported(
            "native FUSE/Fuse-T driver binding is not enabled in this build",
        ))
    }

    fn list_mounts(&self) -> Result<Vec<MountRecord>> {
        Ok(Vec::new())
    }

    fn cleanup(&mut self) -> Result<Vec<MountId>> {
        Ok(Vec::new())
    }
}

/// Optional WinFsp mount backend gate (`--features mount-winfsp`).
///
/// Native `winfsp-rs` bindings are intentionally decoupled; calling
/// [`MountBackend::mount`] returns a clear original `crism` error directing
/// callers to the in-image virtual tree workflow.
#[cfg(feature = "mount-winfsp")]
#[derive(Debug, Default)]
pub struct WinFspMountBackend;

#[cfg(feature = "mount-winfsp")]
impl MountBackend for WinFspMountBackend {
    fn mount(
        &mut self,
        _source: &ImageHandle,
        _mount_dir: &Path,
        _opts: &MountOptions,
    ) -> Result<MountId> {
        Err(CrismError::unsupported(
            "native WinFsp driver binding is not enabled in this build; use VirtualMountBackend or direct in-image virtual tree operations",
        ))
    }

    fn unmount(&mut self, _mount_dir: &Path, _commit: bool, _append: bool) -> Result<()> {
        Err(CrismError::unsupported(
            "native WinFsp driver binding is not enabled in this build",
        ))
    }

    fn list_mounts(&self) -> Result<Vec<MountRecord>> {
        Ok(Vec::new())
    }

    fn cleanup(&mut self) -> Result<Vec<MountId>> {
        Ok(Vec::new())
    }
}

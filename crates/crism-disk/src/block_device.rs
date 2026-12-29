//! Concrete [`BlockDevice`] implementations: [`MemBlockDevice`] for tests/dry-run
//! and [`FileBlockDevice`] for sector-aligned random-access file backing.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use crism_types::{BlockDevice, CrismError, Result};

/// In-memory [`BlockDevice`] ideal for unit tests and `--dry-run` disk workflows.
#[derive(Debug, Clone)]
pub struct MemBlockDevice {
    data: Vec<u8>,
    sector_size: u32,
    read_only: bool,
}

impl MemBlockDevice {
    /// Allocates a zero-filled memory block device of `size_bytes` bytes.
    pub fn new(size_bytes: usize, sector_size: u32) -> Result<Self> {
        validate_sector_size(sector_size)?;
        Ok(Self {
            data: vec![0u8; size_bytes],
            sector_size,
            read_only: false,
        })
    }

    /// Wraps an existing byte buffer as a [`MemBlockDevice`].
    pub fn from_vec(data: Vec<u8>, sector_size: u32) -> Result<Self> {
        validate_sector_size(sector_size)?;
        Ok(Self {
            data,
            sector_size,
            read_only: false,
        })
    }

    /// Enables or disables read-only protection.
    pub fn set_read_only(&mut self, read_only: bool) {
        self.read_only = read_only;
    }

    /// Returns an immutable view of the backing byte slice.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.data
    }

    /// Consumes the device and returns its backing byte vector.
    #[must_use]
    pub fn into_inner(self) -> Vec<u8> {
        self.data
    }
}

impl BlockDevice for MemBlockDevice {
    fn sector_size(&self) -> u32 {
        self.sector_size
    }

    fn len_bytes(&self) -> u64 {
        self.data.len() as u64
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        let start = usize::try_from(offset)
            .map_err(|_| CrismError::invalid_data("MemBlockDevice", "read offset overflow"))?;
        let end = start
            .checked_add(buf.len())
            .ok_or_else(|| CrismError::invalid_data("MemBlockDevice", "read end overflow"))?;
        let slice = self.data.get(start..end).ok_or_else(|| {
            CrismError::invalid_data(
                "MemBlockDevice",
                format!(
                    "read out of bounds: {start}..{end} (len {})",
                    self.data.len()
                ),
            )
        })?;
        buf.copy_from_slice(slice);
        Ok(())
    }

    fn write_at(&mut self, offset: u64, buf: &[u8]) -> Result<()> {
        if self.read_only {
            return Err(CrismError::access_denied("MemBlockDevice (read-only)"));
        }
        let start = usize::try_from(offset)
            .map_err(|_| CrismError::invalid_data("MemBlockDevice", "write offset overflow"))?;
        let end = start
            .checked_add(buf.len())
            .ok_or_else(|| CrismError::invalid_data("MemBlockDevice", "write end overflow"))?;
        let total_len = self.data.len();
        let slice = self.data.get_mut(start..end).ok_or_else(|| {
            CrismError::invalid_data(
                "MemBlockDevice",
                format!("write out of bounds: {start}..{end} (len {total_len})"),
            )
        })?;
        slice.copy_from_slice(buf);
        Ok(())
    }

    fn flush(&mut self) -> Result<()> {
        Ok(())
    }
}

/// File-backed random-access [`BlockDevice`] with optional read-only mode.
#[derive(Debug)]
pub struct FileBlockDevice {
    path: PathBuf,
    file: Mutex<File>,
    len: u64,
    sector_size: u32,
    read_only: bool,
}

impl FileBlockDevice {
    /// Opens an existing file as a [`BlockDevice`].
    pub fn open(path: impl AsRef<Path>, sector_size: u32, read_only: bool) -> Result<Self> {
        validate_sector_size(sector_size)?;
        let path_buf = path.as_ref().to_path_buf();
        let file = OpenOptions::new()
            .read(true)
            .write(!read_only)
            .open(&path_buf)?;
        let len = file.metadata()?.len();
        Ok(Self {
            path: path_buf,
            file: Mutex::new(file),
            len,
            sector_size,
            read_only,
        })
    }

    /// Creates or truncates a file with fixed capacity `size_bytes`.
    pub fn create(path: impl AsRef<Path>, size_bytes: u64, sector_size: u32) -> Result<Self> {
        validate_sector_size(sector_size)?;
        let path_buf = path.as_ref().to_path_buf();
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path_buf)?;
        file.set_len(size_bytes)?;
        Ok(Self {
            path: path_buf,
            file: Mutex::new(file),
            len: size_bytes,
            sector_size,
            read_only: false,
        })
    }

    /// Returns the backing file path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn check_range(&self, offset: u64, len: usize) -> Result<()> {
        let end = offset
            .checked_add(len as u64)
            .ok_or_else(|| CrismError::invalid_data(self.path.display(), "range overflow"))?;
        if end > self.len {
            return Err(CrismError::invalid_data(
                self.path.display(),
                format!("access out of bounds: {offset}..{end} (len {})", self.len),
            ));
        }
        Ok(())
    }
}

impl BlockDevice for FileBlockDevice {
    fn sector_size(&self) -> u32 {
        self.sector_size
    }

    fn len_bytes(&self) -> u64 {
        self.len
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<()> {
        self.check_range(offset, buf.len())?;
        let mut guard = self
            .file
            .lock()
            .map_err(|_| CrismError::invalid_data(self.path.display(), "device mutex poisoned"))?;
        guard.seek(SeekFrom::Start(offset))?;
        guard.read_exact(buf)?;
        Ok(())
    }

    fn write_at(&mut self, offset: u64, buf: &[u8]) -> Result<()> {
        if self.read_only {
            return Err(CrismError::access_denied(self.path.display()));
        }
        self.check_range(offset, buf.len())?;
        let mut guard = self
            .file
            .lock()
            .map_err(|_| CrismError::invalid_data(self.path.display(), "device mutex poisoned"))?;
        guard.seek(SeekFrom::Start(offset))?;
        guard.write_all(buf)?;
        Ok(())
    }

    fn flush(&mut self) -> Result<()> {
        let mut guard = self
            .file
            .lock()
            .map_err(|_| CrismError::invalid_data(self.path.display(), "device mutex poisoned"))?;
        guard.flush()?;
        guard.sync_all()?;
        Ok(())
    }
}

fn validate_sector_size(sector_size: u32) -> Result<()> {
    if sector_size == 0 || !sector_size.is_power_of_two() || sector_size < 512 {
        return Err(CrismError::invalid_argument(format!(
            "sector_size must be a power of two >= 512, got {sector_size}"
        )));
    }
    Ok(())
}

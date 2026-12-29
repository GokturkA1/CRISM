//! Byte-budgeted pure-Rust LRU cache for decompressed solid ESD chunks.

use std::collections::{HashMap, VecDeque};

/// Default LRU cache budget (`256 MiB`, per `03 §4`).
pub const DEFAULT_SOLID_CACHE_BYTES: usize = 256 * 1024 * 1024;

/// Byte-budgeted LRU cache keyed by solid chunk index.
#[derive(Debug, Clone)]
pub struct SolidLruCache {
    max_bytes: usize,
    used_bytes: usize,
    evictions: u64,
    hits: u64,
    misses: u64,
    order: VecDeque<usize>,
    entries: HashMap<usize, Vec<u8>>,
}

impl Default for SolidLruCache {
    fn default() -> Self {
        Self::new(DEFAULT_SOLID_CACHE_BYTES)
    }
}

impl SolidLruCache {
    /// Creates a cache bounded to at most `max_bytes`.
    #[must_use]
    pub fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            used_bytes: 0,
            evictions: 0,
            hits: 0,
            misses: 0,
            order: VecDeque::new(),
            entries: HashMap::new(),
        }
    }

    /// Configured maximum cache capacity in bytes.
    #[must_use]
    pub const fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    /// Currently resident payload bytes.
    #[must_use]
    pub const fn used_bytes(&self) -> usize {
        self.used_bytes
    }

    /// Number of resident chunks.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when no chunks are cached.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Number of chunks evicted since creation.
    #[must_use]
    pub const fn evictions(&self) -> u64 {
        self.evictions
    }

    /// Number of cache hits.
    #[must_use]
    pub const fn hits(&self) -> u64 {
        self.hits
    }

    /// Number of cache misses.
    #[must_use]
    pub const fn misses(&self) -> u64 {
        self.misses
    }

    /// Looks up a chunk by index and marks it as most recently used.
    pub fn get(&mut self, chunk_index: usize) -> Option<&[u8]> {
        if self.entries.contains_key(&chunk_index) {
            self.hits = self.hits.saturating_add(1);
            self.order.retain(|&k| k != chunk_index);
            self.order.push_back(chunk_index);
            self.entries.get(&chunk_index).map(Vec::as_slice)
        } else {
            self.misses = self.misses.saturating_add(1);
            None
        }
    }

    /// Inserts a chunk, evicting least-recently-used entries until it fits `max_bytes`.
    ///
    /// Chunks individually larger than `max_bytes` are not cached and leave existing entries intact.
    pub fn insert(&mut self, chunk_index: usize, data: Vec<u8>) {
        if data.len() > self.max_bytes {
            return;
        }
        if let Some(old) = self.entries.remove(&chunk_index) {
            self.used_bytes = self.used_bytes.saturating_sub(old.len());
            self.order.retain(|&k| k != chunk_index);
        }
        while self.used_bytes.saturating_add(data.len()) > self.max_bytes {
            let Some(evict_key) = self.order.pop_front() else {
                break;
            };
            if let Some(old) = self.entries.remove(&evict_key) {
                self.used_bytes = self.used_bytes.saturating_sub(old.len());
                self.evictions = self.evictions.saturating_add(1);
            }
        }
        self.used_bytes = self.used_bytes.saturating_add(data.len());
        self.order.push_back(chunk_index);
        self.entries.insert(chunk_index, data);
    }

    /// Clears all cached chunks without altering configured budget or counters.
    pub fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
        self.used_bytes = 0;
    }
}

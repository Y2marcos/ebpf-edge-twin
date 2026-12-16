//! Snapshot files: `snapshots/<index:020>.snap`, written atomically
//! (temp file + rename), indexed in memory by log index.

use edge_twin::replay::{decode_snapshot, encode_snapshot, ReplayError, SnapshotSink, SnapshotStore, SNAP_MAGIC};
use edge_twin::TwinState;
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

pub struct FileSnapshots {
    dir: PathBuf,
    /// Log index -> file size.
    indices: BTreeMap<u64, u64>,
    durable: bool,
}

impl FileSnapshots {
    pub fn open(dir: &Path, durable: bool) -> io::Result<Self> {
        fs::create_dir_all(dir)?;
        let mut indices = BTreeMap::new();
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if let Some(idx) = name.strip_suffix(".snap").and_then(|s| s.parse().ok()) {
                // Written by a build with another state layout: drop it, the
                // store rebuilds snapshots from the log.
                let mut magic = [0u8; 4];
                let current = fs::File::open(entry.path()).and_then(|mut f| f.read_exact(&mut magic)).is_ok()
                    && &magic == SNAP_MAGIC;
                if current {
                    indices.insert(idx, entry.metadata()?.len());
                } else {
                    tracing::info!(path = %entry.path().display(), "removing snapshot in an old format");
                    fs::remove_file(entry.path())?;
                }
            }
        }
        Ok(Self { dir: dir.to_path_buf(), indices, durable })
    }

    fn path(&self, index: u64) -> PathBuf {
        self.dir.join(format!("{index:020}.snap"))
    }

    /// Remove snapshots beyond `len` (log was truncated after a crash).
    pub fn retain_up_to(&mut self, len: u64) -> io::Result<()> {
        let stale: Vec<u64> = self.indices.range(len + 1..).map(|(&k, _)| k).collect();
        self.remove(&stale)
    }

    /// Remove snapshots before `base` (that part of the log is gone).
    /// Returns the bytes freed.
    pub fn remove_before(&mut self, base: u64) -> io::Result<u64> {
        let stale: Vec<u64> = self.indices.range(..base).map(|(&k, _)| k).collect();
        let bytes = stale.iter().map(|k| self.indices[k]).sum();
        self.remove(&stale)?;
        Ok(bytes)
    }

    fn remove(&mut self, which: &[u64]) -> io::Result<()> {
        for i in which {
            fs::remove_file(self.path(*i))?;
            self.indices.remove(i);
        }
        Ok(())
    }

    pub fn contains(&self, index: u64) -> bool {
        self.indices.contains_key(&index)
    }

    /// Bytes on disk of the snapshots in `range`.
    pub fn bytes_in(&self, range: std::ops::Range<u64>) -> u64 {
        self.indices.range(range).map(|(_, b)| b).sum()
    }

    pub fn bytes(&self) -> u64 {
        self.indices.values().sum()
    }
}

impl SnapshotSink for FileSnapshots {
    fn put(&mut self, state: &TwinState) -> Result<(), ReplayError> {
        let idx = state.applied;
        let tmp = self.dir.join(format!("{idx:020}.tmp"));
        let body = encode_snapshot(state);
        let write = || -> io::Result<()> {
            let mut f = fs::File::create(&tmp)?;
            f.write_all(&body)?;
            if self.durable {
                f.sync_data()?;
            }
            fs::rename(&tmp, self.path(idx))
        };
        write().map_err(|e| ReplayError::Snapshot(e.to_string()))?;
        self.indices.insert(idx, body.len() as u64);
        Ok(())
    }
}

impl SnapshotStore for FileSnapshots {
    fn floor(&self, at: u64) -> Option<u64> {
        self.indices.range(..=at).next_back().map(|(&k, _)| k)
    }

    fn load(&self, index: u64) -> Result<TwinState, ReplayError> {
        let b = fs::read(self.path(index)).map_err(|e| ReplayError::Snapshot(e.to_string()))?;
        decode_snapshot(&b)
    }

    fn indices(&self) -> Vec<u64> {
        self.indices.keys().copied().collect()
    }
}

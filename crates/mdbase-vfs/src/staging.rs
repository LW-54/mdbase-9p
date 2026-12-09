//! In-memory staging table for Plan 9 `DMTMP` / atomic temporary files.

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use false9::{Qid, Stat, qid_path};

use crate::error::{VfsError, VfsResult};

#[derive(Debug, Clone)]
struct StagedEntry {
    path: String,
    qid: Qid,
    perm: u32,
    mtime_sec: u64,
    data: Vec<u8>,
}

/// Thread-safe synchronous staging table for temporary files created before
/// atomic rename into `/raw`.
#[derive(Debug)]
pub struct StagingTable {
    namespace: &'static str,
    next_vers: Mutex<u32>,
    entries: Mutex<BTreeMap<String, StagedEntry>>,
}

impl StagingTable {
    /// Create a new staging table scoped to `namespace`.
    #[must_use]
    pub const fn new(namespace: &'static str) -> Self {
        Self {
            namespace,
            next_vers: Mutex::new(1),
            entries: Mutex::new(BTreeMap::new()),
        }
    }

    fn alloc_qid(&self, path: &str) -> Qid {
        let cur = {
            let mut vers = self
                .next_vers
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let val = *vers;
            *vers = val.wrapping_add(1);
            val
        };
        Qid::tmp(qid_path(self.namespace, &format!("tmp:{path}")), cur)
    }

    /// Create an empty staged temporary file at `path`.
    ///
    /// # Errors
    /// Returns [`VfsError::AlreadyExists`] if `path` is already staged.
    pub fn create(&self, path: &str, perm: u32) -> VfsResult<Qid> {
        let qid = self.alloc_qid(path);
        let mtime_sec = now_epoch_sec();
        let mut map = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        if map.contains_key(path) {
            drop(map);
            return Err(VfsError::AlreadyExists(path.to_owned()));
        }
        map.insert(
            path.to_owned(),
            StagedEntry {
                path: path.to_owned(),
                qid,
                perm: perm & 0o777,
                mtime_sec,
                data: Vec::new(),
            },
        );
        drop(map);
        Ok(qid)
    }

    /// Return `true` if `path` currently lives in the staging table.
    #[must_use]
    pub fn contains(&self, path: &str) -> bool {
        let map = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        map.contains_key(path)
    }

    /// Read staged bytes for `path` if present.
    #[must_use]
    pub fn read_all(&self, path: &str) -> Option<(Bytes, Qid)> {
        let map = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        map.get(path)
            .map(|e| (Bytes::copy_from_slice(&e.data), e.qid))
    }

    /// Build a [`Stat`] for a staged entry if present.
    #[must_use]
    pub fn stat(&self, path: &str) -> Option<Stat> {
        let entry = {
            let map = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
            map.get(path)?.clone()
        };
        Some(build_stat(&entry))
    }

    /// Replace full staged content bytes for `path`.
    ///
    /// # Errors
    /// Returns [`VfsError::NotFound`] if `path` is not staged.
    pub fn replace_bytes(&self, path: &str, data: Vec<u8>) -> VfsResult<()> {
        let mut map = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(entry) = map.get_mut(path) else {
            drop(map);
            return Err(VfsError::NotFound(path.to_owned()));
        };
        entry.data = data;
        entry.mtime_sec = now_epoch_sec();
        drop(map);
        Ok(())
    }

    /// Remove and return staged bytes for atomic promotion into `CollectionStore`.
    #[must_use]
    pub fn take(&self, path: &str) -> Option<Bytes> {
        let mut map = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        map.remove(path).map(|e| Bytes::from(e.data))
    }

    /// Discard a staged entry without promoting it.
    pub fn remove(&self, path: &str) -> bool {
        let mut map = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        map.remove(path).is_some()
    }

    /// List staged files whose immediate parent matches `dir_path`.
    #[must_use]
    pub fn list_dir(&self, dir_path: &str) -> Vec<Stat> {
        let snapshot: Vec<StagedEntry> = {
            let map = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
            map.iter()
                .filter(|(path, _)| path.rsplit_once('/').map_or("", |(p, _)| p) == dir_path)
                .map(|(_, entry)| entry.clone())
                .collect()
        };
        snapshot.iter().map(build_stat).collect()
    }
}

fn build_stat(entry: &StagedEntry) -> Stat {
    let name = entry
        .path
        .rsplit('/')
        .next()
        .unwrap_or(&entry.path)
        .to_owned();
    let size = u64::try_from(entry.data.len()).unwrap_or(u64::MAX);
    let mut stat = Stat::new(name, entry.qid, entry.perm, size);
    stat.atime_sec = entry.mtime_sec;
    stat.mtime_sec = entry.mtime_sec;
    stat.ctime_sec = entry.mtime_sec;
    "mdbase".clone_into(&mut stat.uname);
    "mdbase".clone_into(&mut stat.gname);
    "mdbase".clone_into(&mut stat.muid);
    stat
}

fn now_epoch_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

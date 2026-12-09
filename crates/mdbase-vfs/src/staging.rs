use std::collections::BTreeMap;

use tokio::sync::RwLock;

use crate::qid::{Qid, qid_tmp};

#[derive(Debug, Clone)]
pub struct StagedFile {
    pub path: String,
    pub qid: Qid,
    pub data: Vec<u8>,
}

/// Session-scoped in-memory staging store for editor swap/temp/atomic-save files (`QTTMP`).
#[derive(Default)]
pub struct StagingStore {
    files: RwLock<BTreeMap<String, StagedFile>>,
}

impl StagingStore {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Detect editor swap, backup, and atomic-save temporary filenames.
    #[must_use]
    pub fn is_temp_name(name: &str) -> bool {
        if name == "4913" {
            return true;
        }
        if name.starts_with(".#")
            || name.starts_with(".~")
            || name.starts_with(".goutputstream-")
            || (name.len() > 2 && name.starts_with('#') && name.ends_with('#'))
            || name.ends_with('~')
            || has_ascii_ext(
                name,
                &["swp", "swo", "swx", "tmp", "bak", "bkp", "part", "kate-swp"],
            )
        {
            return true;
        }
        // Hidden single-dot temp files like `.note.md.tmp` or `.vim_atomic_123`
        if name.starts_with('.') && (name.contains(".sw") || name.contains(".tmp")) {
            return true;
        }
        false
    }

    pub async fn create(&self, path: &str, truncate: bool) -> StagedFile {
        let mut guard = self.files.write().await;
        if !truncate && let Some(existing) = guard.get(path) {
            return existing.clone();
        }
        let file = StagedFile {
            path: path.to_owned(),
            qid: qid_tmp("staging", path),
            data: Vec::new(),
        };
        guard.insert(path.to_owned(), file.clone());
        file
    }

    pub async fn get(&self, path: &str) -> Option<StagedFile> {
        self.files.read().await.get(path).cloned()
    }

    pub async fn contains(&self, path: &str) -> bool {
        self.files.read().await.contains_key(path)
    }

    pub async fn write(&self, path: &str, offset: u64, data: &[u8]) -> Option<usize> {
        let off = usize::try_from(offset).ok()?;
        let end = off.checked_add(data.len())?;
        let mut guard = self.files.write().await;
        let entry = guard.get_mut(path)?;
        if end > entry.data.len() {
            entry.data.resize(end, 0);
        }
        let slice = entry.data.get_mut(off..end)?;
        slice.copy_from_slice(data);
        drop(guard);
        Some(data.len())
    }

    pub async fn set_len(&self, path: &str, new_size: u64) -> Option<()> {
        let size = usize::try_from(new_size).ok()?;
        let mut guard = self.files.write().await;
        let entry = guard.get_mut(path)?;
        entry.data.resize(size, 0);
        drop(guard);
        Some(())
    }

    pub async fn take(&self, path: &str) -> Option<StagedFile> {
        self.files.write().await.remove(path)
    }

    pub async fn remove(&self, path: &str) -> bool {
        self.files.write().await.remove(path).is_some()
    }

    pub async fn rename(&self, from: &str, to: &str) -> bool {
        let mut guard = self.files.write().await;
        let Some(mut item) = guard.remove(from) else {
            return false;
        };
        to.clone_into(&mut item.path);
        item.qid = qid_tmp("staging", to);
        guard.insert(to.to_owned(), item);
        true
    }

    pub async fn list_dir(&self, dir: &str) -> Vec<StagedFile> {
        let guard = self.files.read().await;
        let prefix = if dir.is_empty() {
            String::new()
        } else {
            format!("{dir}/")
        };
        guard
            .range(prefix.clone()..)
            .take_while(|(k, _)| k.starts_with(&prefix))
            .filter_map(|(k, v)| {
                let rest = k.strip_prefix(&prefix)?;
                if !rest.is_empty() && !rest.contains('/') {
                    Some(v.clone())
                } else {
                    None
                }
            })
            .collect()
    }
}

fn has_ascii_ext(name: &str, exts: &[&str]) -> bool {
    std::path::Path::new(name)
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| {
            exts.iter()
                .any(|candidate| ext.eq_ignore_ascii_case(candidate))
        })
}

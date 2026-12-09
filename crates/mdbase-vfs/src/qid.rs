use sha2::{Digest, Sha256};

/// Portable 9P-style unique entry kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QidKind {
    Dir,
    File,
    Tmp,
}

/// Protocol-agnostic file identity (`Qid`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Qid {
    pub kind: QidKind,
    pub version: u32,
    pub path: u64,
}

/// Compute a deterministic 64-bit QID path from a domain tag and stable entity key.
#[must_use]
pub fn qid_path(domain: &str, key: &str) -> u64 {
    let mut hasher = Sha256::new();
    hasher.update(domain.as_bytes());
    hasher.update(b"\0");
    hasher.update(key.as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0_u8; 8];
    for (dst, &src) in bytes.iter_mut().zip(digest.iter()) {
        *dst = src;
    }
    u64::from_le_bytes(bytes)
}

#[must_use]
pub fn qid_dir(domain: &str, key: &str) -> Qid {
    Qid {
        kind: QidKind::Dir,
        version: 0,
        path: qid_path(domain, key),
    }
}

#[must_use]
pub fn qid_file(domain: &str, key: &str, version: u32) -> Qid {
    Qid {
        kind: QidKind::File,
        version,
        path: qid_path(domain, key),
    }
}

#[must_use]
pub fn qid_tmp(domain: &str, key: &str) -> Qid {
    Qid {
        kind: QidKind::Tmp,
        version: 0,
        path: qid_path(domain, key),
    }
}

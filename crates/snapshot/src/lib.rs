//! Metadata-only filesystem snapshot and reconciliation diff engine.
//!
//! Never reads file contents. Uses bounded entry counts and security boundary checks.

use std::collections::HashMap;
use std::fs::{self, Metadata};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use theresav_security::{FileIdentity, RootBoundary, SecurityError, SymlinkLoopGuard};

#[cfg(unix)]
use std::os::unix::fs::MetadataExt;

pub const DEFAULT_MAX_SNAPSHOT_ENTRIES: usize = 500_000;

#[derive(Debug, Error)]
pub enum SnapshotError {
    #[error("snapshot entry limit ({limit}) exceeded")]
    EntryLimitExceeded { limit: usize },
    #[error("security error: {0}")]
    Security(#[from] SecurityError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Compact metadata representation for a single file or directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryMetadata {
    pub is_dir: bool,
    pub size: u64,
    pub mtime_secs: i64,
    pub mtime_nanos: u32,
    pub dev: u64,
    pub ino: u64,
    pub readonly: bool,
}

impl EntryMetadata {
    pub fn from_fs_metadata(meta: &Metadata) -> Self {
        let (mtime_secs, mtime_nanos) = match meta.modified() {
            Ok(t) => match t.duration_since(UNIX_EPOCH) {
                Ok(d) => (d.as_secs() as i64, d.subsec_nanos()),
                Err(e) => {
                    let d = e.duration();
                    (-(d.as_secs() as i64), d.subsec_nanos())
                }
            },
            Err(_) => (0, 0),
        };

        #[cfg(unix)]
        let (dev, ino) = (meta.dev(), meta.ino());
        #[cfg(not(unix))]
        let (dev, ino) = (0, 0);

        Self {
            is_dir: meta.is_dir(),
            size: if meta.is_dir() { 0 } else { meta.len() },
            mtime_secs,
            mtime_nanos,
            dev,
            ino,
            readonly: meta.permissions().readonly(),
        }
    }

    /// Returns true if the file's content-relevant metadata changed.
    pub fn file_modified(&self, other: &Self) -> bool {
        self.size != other.size
            || self.mtime_secs != other.mtime_secs
            || self.mtime_nanos != other.mtime_nanos
            || self.readonly != other.readonly
    }
}

/// Snapshot of a watched directory tree.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SnapshotTree {
    pub entries: HashMap<PathBuf, EntryMetadata>,
    pub skipped_permission_denied: usize,
    pub skipped_symlinks: usize,
    pub truncated: bool,
}

impl SnapshotTree {
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Lists all tracked directory paths.
    pub fn directories(&self) -> Vec<PathBuf> {
        self.entries
            .iter()
            .filter_map(|(p, m)| if m.is_dir { Some(p.clone()) } else { None })
            .collect()
    }
}

/// Options controlling snapshot traversal.
#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub recursive: bool,
    pub max_entries: usize,
    pub max_symlink_depth: usize,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            recursive: true,
            max_entries: DEFAULT_MAX_SNAPSHOT_ENTRIES,
            max_symlink_depth: 16,
        }
    }
}

/// Scans `boundary.root_path()` into a `SnapshotTree` without reading file contents.
/// `should_ignore` is called for each candidate path; returning `true` skips the path (and subtree if dir).
pub fn capture_snapshot<F>(
    boundary: &RootBoundary,
    options: &ScanOptions,
    should_ignore: &F,
) -> Result<SnapshotTree, SnapshotError>
where
    F: Fn(&Path, bool) -> bool,
{
    let mut tree = SnapshotTree::default();
    let mut loop_guard = SymlinkLoopGuard::new(options.max_symlink_depth);

    let root = boundary.root_path().to_path_buf();
    let root_meta = fs::metadata(&root)?;
    loop_guard.enter(&root, &root_meta, 0)?;
    tree.entries
        .insert(root.clone(), EntryMetadata::from_fs_metadata(&root_meta));

    scan_dir_recursive(
        boundary,
        &root,
        0,
        options,
        should_ignore,
        &mut loop_guard,
        &mut tree,
    )?;

    Ok(tree)
}

fn scan_dir_recursive<F>(
    boundary: &RootBoundary,
    dir: &Path,
    depth: usize,
    options: &ScanOptions,
    should_ignore: &F,
    loop_guard: &mut SymlinkLoopGuard,
    tree: &mut SnapshotTree,
) -> Result<(), SnapshotError>
where
    F: Fn(&Path, bool) -> bool,
{
    let read_dir = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            tree.skipped_permission_denied += 1;
            return Ok(());
        }
        Err(e) => return Err(SnapshotError::Io(e)),
    };

    for entry_res in read_dir {
        if tree.entries.len() >= options.max_entries {
            tree.truncated = true;
            return Ok(());
        }

        let entry = match entry_res {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                tree.skipped_permission_denied += 1;
                continue;
            }
            Err(_) => continue,
        };

        let path = entry.path();
        let sym_meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                tree.skipped_permission_denied += 1;
                continue;
            }
            Err(_) => continue,
        };

        if let Err(err) = boundary.check_entry_metadata(&path, &sym_meta) {
            match err {
                SecurityError::SymlinkBlocked(_) => {
                    tree.skipped_symlinks += 1;
                    continue;
                }
                SecurityError::MountBoundaryCrossed(_) => continue,
                other => return Err(SnapshotError::Security(other)),
            }
        }

        let effective_meta = if sym_meta.file_type().is_symlink() {
            // Only reached when follow_symlinks == true.
            match fs::canonicalize(&path) {
                Ok(resolved) if resolved.starts_with(boundary.root_path()) => {
                    match fs::metadata(&resolved) {
                        Ok(m) => m,
                        Err(_) => continue,
                    }
                }
                _ => {
                    tree.skipped_symlinks += 1;
                    continue;
                }
            }
        } else {
            sym_meta
        };

        let is_dir = effective_meta.is_dir();
        if should_ignore(&path, is_dir) {
            continue;
        }

        if is_dir {
            if let Err(SecurityError::SymlinkLoop(_)) =
                loop_guard.enter(&path, &effective_meta, depth + 1)
            {
                tree.skipped_symlinks += 1;
                continue;
            }
        }

        tree.entries.insert(
            path.clone(),
            EntryMetadata::from_fs_metadata(&effective_meta),
        );

        if is_dir && options.recursive {
            scan_dir_recursive(
                boundary,
                &path,
                depth + 1,
                options,
                should_ignore,
                loop_guard,
                tree,
            )?;
        }
    }

    Ok(())
}

/// Reconciled differences between two snapshots.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SnapshotDiff {
    pub added_dirs: Vec<PathBuf>,
    pub added_files: Vec<PathBuf>,
    pub modified_files: Vec<PathBuf>,
    pub removed_files: Vec<PathBuf>,
    pub removed_dirs: Vec<PathBuf>,
    pub renamed_dirs: Vec<(PathBuf, PathBuf)>,
}

impl SnapshotDiff {
    pub fn is_empty(&self) -> bool {
        self.added_dirs.is_empty()
            && self.added_files.is_empty()
            && self.modified_files.is_empty()
            && self.removed_files.is_empty()
            && self.removed_dirs.is_empty()
    }
}

/// Computes the difference between `old` and `new` snapshots, including directory rename
/// correlation by `(dev, ino)` when available.
pub fn diff_snapshots(old: &SnapshotTree, new: &SnapshotTree) -> SnapshotDiff {
    let mut diff = SnapshotDiff::default();

    let mut removed_dir_by_id: HashMap<(u64, u64), PathBuf> = HashMap::new();

    for (path, old_meta) in &old.entries {
        match new.entries.get(path) {
            None => {
                if old_meta.is_dir {
                    diff.removed_dirs.push(path.clone());
                    if old_meta.ino != 0 {
                        removed_dir_by_id.insert((old_meta.dev, old_meta.ino), path.clone());
                    }
                } else {
                    diff.removed_files.push(path.clone());
                }
            }
            Some(new_meta) => {
                if old_meta.is_dir != new_meta.is_dir {
                    if old_meta.is_dir {
                        diff.removed_dirs.push(path.clone());
                        diff.added_files.push(path.clone());
                    } else {
                        diff.removed_files.push(path.clone());
                        diff.added_dirs.push(path.clone());
                    }
                } else if !new_meta.is_dir && old_meta.file_modified(new_meta) {
                    diff.modified_files.push(path.clone());
                }
            }
        }
    }

    for (path, new_meta) in &new.entries {
        if !old.entries.contains_key(path) {
            if new_meta.is_dir {
                diff.added_dirs.push(path.clone());
                if new_meta.ino != 0 {
                    if let Some(old_dir) = removed_dir_by_id.get(&(new_meta.dev, new_meta.ino)) {
                        diff.renamed_dirs.push((old_dir.clone(), path.clone()));
                    }
                }
            } else {
                diff.added_files.push(path.clone());
            }
        }
    }

    diff
}

#[cfg(test)]
mod tests {
    use super::*;
    use theresav_security::ResourceConfig;

    #[test]
    fn snapshot_capture_and_diff() {
        let tmp = std::env::temp_dir().join(format!("theresav_snap_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("dir_a")).unwrap();
        fs::write(tmp.join("dir_a/one.txt"), b"123").unwrap();

        let cfg = ResourceConfig::default();
        let boundary = RootBoundary::new(&tmp, &cfg).unwrap();
        let opts = ScanOptions::default();

        let snap1 = capture_snapshot(&boundary, &opts, &|_, _| false).unwrap();
        assert!(snap1
            .entries
            .contains_key(&boundary.root_path().join("dir_a/one.txt")));

        // Modify, add, and rename dir
        fs::write(tmp.join("dir_a/one.txt"), b"123456").unwrap();
        fs::write(tmp.join("two.txt"), b"hi").unwrap();
        fs::rename(tmp.join("dir_a"), tmp.join("dir_b")).unwrap();

        let snap2 = capture_snapshot(&boundary, &opts, &|_, _| false).unwrap();
        let diff = diff_snapshots(&snap1, &snap2);

        assert!(!diff.is_empty());
        assert!(diff.added_files.iter().any(|p| p.ends_with("two.txt")));
        assert!(diff.added_dirs.iter().any(|p| p.ends_with("dir_b")));
        assert!(diff.removed_dirs.iter().any(|p| p.ends_with("dir_a")));
        #[cfg(unix)]
        assert_eq!(diff.renamed_dirs.len(), 1);

        let _ = fs::remove_dir_all(&tmp);
    }
}

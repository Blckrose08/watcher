//! Snapshot reconciliation and recovery engine.
//!
//! Handles initial filesystem scans, event overflow recovery, backend failure
//! reconciliation, and bounded concurrent scan enforcement.

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

use parking_lot::Mutex;
use thiserror::Error;

use theresav_events::{EventSource, EventType, WatchEvent};
use theresav_security::RootBoundary;
use theresav_snapshot::{
    capture_snapshot, diff_snapshots, ScanOptions, SnapshotError, SnapshotTree,
};

#[derive(Debug, Error)]
pub enum RecoveryError {
    #[error("maximum concurrent scans ({limit}) exceeded")]
    TooManyConcurrentScans { limit: usize },
    #[error("snapshot error: {0}")]
    Snapshot(#[from] SnapshotError),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryReason {
    Initial,
    Overflow,
    BackendRestart,
    ManualRescan,
}

impl RecoveryReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Initial => "initial",
            Self::Overflow => "overflow",
            Self::BackendRestart => "backend_restart",
            Self::ManualRescan => "manual_rescan",
        }
    }
}

struct ScanPermit<'a> {
    counter: &'a AtomicUsize,
}

impl<'a> Drop for ScanPermit<'a> {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

pub struct RecoveryEngine {
    last_snapshot: Mutex<SnapshotTree>,
    active_scans: AtomicUsize,
    max_concurrent_scans: usize,
}

impl RecoveryEngine {
    pub fn new(max_concurrent_scans: usize) -> Self {
        Self {
            last_snapshot: Mutex::new(SnapshotTree::default()),
            active_scans: AtomicUsize::new(0),
            max_concurrent_scans: max_concurrent_scans.max(1),
        }
    }

    fn acquire_scan_permit(&self) -> Result<ScanPermit<'_>, RecoveryError> {
        let prev = self.active_scans.fetch_add(1, Ordering::AcqRel);
        if prev >= self.max_concurrent_scans {
            self.active_scans.fetch_sub(1, Ordering::AcqRel);
            return Err(RecoveryError::TooManyConcurrentScans {
                limit: self.max_concurrent_scans,
            });
        }
        Ok(ScanPermit {
            counter: &self.active_scans,
        })
    }

    pub fn active_scan_count(&self) -> usize {
        self.active_scans.load(Ordering::Acquire)
    }

    pub fn snapshot(&self) -> SnapshotTree {
        self.last_snapshot.lock().clone()
    }

    /// Performs the initial filesystem scan and stores the baseline snapshot.
    pub fn initial_scan<F>(
        &self,
        boundary: &RootBoundary,
        options: &ScanOptions,
        should_ignore: &F,
    ) -> Result<SnapshotTree, RecoveryError>
    where
        F: Fn(&Path, bool) -> bool,
    {
        let _permit = self.acquire_scan_permit()?;
        let tree = capture_snapshot(boundary, options, should_ignore)?;
        *self.last_snapshot.lock() = tree.clone();
        Ok(tree)
    }

    /// Rescans the filesystem and reconciles missed events against the previous snapshot.
    pub fn reconcile<F>(
        &self,
        boundary: &RootBoundary,
        options: &ScanOptions,
        should_ignore: &F,
        reason: RecoveryReason,
    ) -> Result<Vec<WatchEvent>, RecoveryError>
    where
        F: Fn(&Path, bool) -> bool,
    {
        let _permit = self.acquire_scan_permit()?;
        let new_tree = capture_snapshot(boundary, options, should_ignore)?;

        let diff = {
            let mut prev = self.last_snapshot.lock();
            let d = diff_snapshots(&prev, &new_tree);
            *prev = new_tree;
            d
        };

        let mut events = Vec::new();
        events.push(WatchEvent::lifecycle(
            EventType::Rescan,
            boundary.root_path().to_string_lossy().into_owned(),
            EventSource::Recovery,
            Some(format!("reconciliation triggered: {}", reason.as_str())),
        ));

        for dir in diff.added_dirs {
            if let Ok(ev) = WatchEvent::new(
                EventType::AddDir,
                dir.to_string_lossy().into_owned(),
                EventSource::Recovery,
            ) {
                events.push(ev);
            }
        }
        for file in diff.added_files {
            if let Ok(ev) = WatchEvent::new(
                EventType::Add,
                file.to_string_lossy().into_owned(),
                EventSource::Recovery,
            ) {
                events.push(ev);
            }
        }
        for file in diff.modified_files {
            if let Ok(ev) = WatchEvent::new(
                EventType::Change,
                file.to_string_lossy().into_owned(),
                EventSource::Recovery,
            ) {
                events.push(ev);
            }
        }
        for file in diff.removed_files {
            if let Ok(ev) = WatchEvent::new(
                EventType::Unlink,
                file.to_string_lossy().into_owned(),
                EventSource::Recovery,
            ) {
                events.push(ev);
            }
        }
        for dir in diff.removed_dirs {
            if let Ok(ev) = WatchEvent::new(
                EventType::UnlinkDir,
                dir.to_string_lossy().into_owned(),
                EventSource::Recovery,
            ) {
                events.push(ev);
            }
        }

        Ok(events)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use theresav_security::ResourceConfig;

    #[test]
    fn recovery_reconciles_missed_changes() {
        let tmp = std::env::temp_dir().join(format!("theresav_rec_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        fs::write(tmp.join("a.txt"), b"1").unwrap();

        let cfg = ResourceConfig::default();
        let boundary = RootBoundary::new(&tmp, &cfg).unwrap();
        let engine = RecoveryEngine::new(4);
        let opts = ScanOptions::default();

        engine
            .initial_scan(&boundary, &opts, &|_, _| false)
            .unwrap();

        fs::write(tmp.join("b.txt"), b"2").unwrap();
        fs::remove_file(tmp.join("a.txt")).unwrap();

        let events = engine
            .reconcile(&boundary, &opts, &|_, _| false, RecoveryReason::Overflow)
            .unwrap();

        assert!(events.iter().any(|e| e.event_type == EventType::Rescan));
        assert!(events
            .iter()
            .any(|e| e.event_type == EventType::Add && e.path.ends_with("b.txt")));
        assert!(events
            .iter()
            .any(|e| e.event_type == EventType::Unlink && e.path.ends_with("a.txt")));

        let _ = fs::remove_dir_all(&tmp);
    }
}

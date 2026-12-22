//! Configurable polling fallback backend built on metadata-only snapshots.
//!
//! Enforces `min_polling_interval_ms` and bounded snapshot sizes.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::{Condvar, Mutex};
use thiserror::Error;

use theresav_events::{EventSource, RawEventKind, RawFsEvent};
use theresav_security::RootBoundary;
use theresav_snapshot::{capture_snapshot, diff_snapshots, ScanOptions, SnapshotTree};

#[derive(Debug, Error)]
pub enum PollingBackendError {
    #[error("polling interval ({interval_ms} ms) is below minimum ({min_ms} ms)")]
    IntervalTooLow { interval_ms: u64, min_ms: u64 },
}

#[derive(Debug, Clone)]
pub struct PollingBackendConfig {
    pub interval_ms: u64,
    pub min_interval_ms: u64,
    pub scan_options: ScanOptions,
}

impl Default for PollingBackendConfig {
    fn default() -> Self {
        Self {
            interval_ms: 500,
            min_interval_ms: 500,
            scan_options: ScanOptions::default(),
        }
    }
}

pub struct PollingBackend {
    config: PollingBackendConfig,
    running: Arc<AtomicBool>,
    stop_lock: Mutex<bool>,
    stop_cv: Condvar,
}

impl PollingBackend {
    pub fn new(config: PollingBackendConfig) -> Result<Self, PollingBackendError> {
        if config.interval_ms < config.min_interval_ms {
            return Err(PollingBackendError::IntervalTooLow {
                interval_ms: config.interval_ms,
                min_ms: config.min_interval_ms,
            });
        }
        Ok(Self {
            config,
            running: Arc::new(AtomicBool::new(true)),
            stop_lock: Mutex::new(false),
            stop_cv: Condvar::new(),
        })
    }

    pub fn stop(&self) {
        self.running.store(false, Ordering::Release);
        let mut stopped = self.stop_lock.lock();
        *stopped = true;
        self.stop_cv.notify_all();
    }

    pub fn run_loop<F, I>(
        &self,
        boundary: &RootBoundary,
        initial_snapshot: Option<SnapshotTree>,
        should_ignore: &I,
        mut on_events: F,
    ) where
        I: Fn(&Path, bool) -> bool,
        F: FnMut(Vec<RawFsEvent>),
    {
        let mut prev = initial_snapshot.unwrap_or_else(|| {
            capture_snapshot(boundary, &self.config.scan_options, should_ignore).unwrap_or_default()
        });
        let interval = Duration::from_millis(self.config.interval_ms);

        while self.running.load(Ordering::Acquire) {
            {
                let mut stopped = self.stop_lock.lock();
                if !*stopped {
                    let _ = self.stop_cv.wait_for(&mut stopped, interval);
                }
                if *stopped || !self.running.load(Ordering::Acquire) {
                    break;
                }
            }

            let next = match capture_snapshot(boundary, &self.config.scan_options, should_ignore) {
                Ok(snap) => snap,
                Err(_) => {
                    on_events(vec![RawFsEvent::new(
                        RawEventKind::BackendError,
                        boundary.root_path().to_path_buf(),
                        None,
                        None,
                        EventSource::Polling,
                    )]);
                    continue;
                }
            };

            let diff = diff_snapshots(&prev, &next);
            eprintln!(
                "DEBUG poll diff empty={} mod={:?}",
                diff.is_empty(),
                diff.modified_files
            );
            if !diff.is_empty() {
                let mut batch = Vec::new();
                for dir in diff.added_dirs {
                    batch.push(RawFsEvent::new(
                        RawEventKind::Create,
                        dir,
                        Some(true),
                        None,
                        EventSource::Polling,
                    ));
                }
                for file in diff.added_files {
                    batch.push(RawFsEvent::new(
                        RawEventKind::Create,
                        file,
                        Some(false),
                        None,
                        EventSource::Polling,
                    ));
                }
                for file in diff.modified_files {
                    batch.push(RawFsEvent::new(
                        RawEventKind::Modify,
                        file,
                        Some(false),
                        None,
                        EventSource::Polling,
                    ));
                }
                for file in diff.removed_files {
                    batch.push(RawFsEvent::new(
                        RawEventKind::Delete,
                        file,
                        Some(false),
                        None,
                        EventSource::Polling,
                    ));
                }
                for dir in diff.removed_dirs {
                    batch.push(RawFsEvent::new(
                        RawEventKind::Delete,
                        dir,
                        Some(true),
                        None,
                        EventSource::Polling,
                    ));
                }
                if !batch.is_empty() {
                    on_events(batch);
                }
            }
            prev = next;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_interval_below_minimum() {
        let err = PollingBackend::new(PollingBackendConfig {
            interval_ms: 100,
            min_interval_ms: 500,
            scan_options: ScanOptions::default(),
        });
        assert!(err.is_err());
    }
}

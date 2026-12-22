//! Core orchestrator for Theresav Watcher.
//!
//! Coordinates configuration validation, security boundaries, native backends,
//! polling fallback, event processing, snapshot recovery, and lifecycle management.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use thiserror::Error;

use theresav_backend_polling::{PollingBackend, PollingBackendConfig};
use theresav_engine::{EngineConfig, EventProcessor, IgnoreMatcher};
use theresav_events::{
    BoundedEventQueue, EventSource, EventType, QueueMetrics, RawEventKind, RawFsEvent, WatchEvent,
};
use theresav_recovery::{RecoveryEngine, RecoveryError, RecoveryReason};
use theresav_security::{ResourceConfig, RootBoundary, SecurityError};
use theresav_snapshot::ScanOptions;

#[cfg(target_os = "linux")]
use theresav_backend_linux::{InotifyBackend, LinuxBackendConfig};
#[cfg(target_os = "macos")]
use theresav_backend_macos::{FSEventsBackend, MacOsBackendConfig};
#[cfg(target_os = "windows")]
use theresav_backend_windows::{ReadDirChangesBackend, WindowsBackendConfig};

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("security error: {0}")]
    Security(#[from] SecurityError),
    #[error("recovery error: {0}")]
    Recovery(#[from] RecoveryError),
    #[error("event error: {0}")]
    Event(#[from] theresav_events::EventError),
    #[error("watcher is closed")]
    Closed,
    #[error("no watch roots provided")]
    NoRoots,
    #[error("backend error: {0}")]
    Backend(String),
}

/// Public configuration options for `Watcher`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct WatchOptions {
    pub recursive: bool,
    pub ignore: Vec<String>,
    pub follow_symlinks: bool,
    pub allow_mount_crossing: bool,
    pub atomic: bool,
    pub await_write_finish: bool,
    pub debounce: u64,
    pub stability_threshold: u64,
    pub max_watchers: usize,
    pub event_queue_capacity: usize,
    pub max_concurrent_scans: usize,
    pub min_polling_interval: u64,
    pub polling_interval: Option<u64>,
    pub use_polling: bool,
    pub emit_raw: bool,
}

impl Default for WatchOptions {
    fn default() -> Self {
        let rc = ResourceConfig::default();
        Self {
            recursive: true,
            ignore: Vec::new(),
            follow_symlinks: rc.follow_symlinks,
            allow_mount_crossing: rc.allow_mount_crossing,
            atomic: true,
            await_write_finish: true,
            debounce: rc.debounce_ms,
            stability_threshold: rc.stability_threshold_ms,
            max_watchers: rc.max_watchers,
            event_queue_capacity: rc.event_queue_capacity,
            max_concurrent_scans: rc.max_concurrent_scans,
            min_polling_interval: rc.min_polling_interval_ms,
            polling_interval: None,
            use_polling: false,
            emit_raw: false,
        }
    }
}

impl WatchOptions {
    pub fn to_resource_config(&self) -> ResourceConfig {
        ResourceConfig {
            max_watchers: self.max_watchers,
            event_queue_capacity: self.event_queue_capacity,
            max_concurrent_scans: self.max_concurrent_scans,
            debounce_ms: self.debounce,
            stability_threshold_ms: self.stability_threshold,
            min_polling_interval_ms: self.min_polling_interval,
            max_pending_events: self.event_queue_capacity,
            follow_symlinks: self.follow_symlinks,
            allow_mount_crossing: self.allow_mount_crossing,
            ..ResourceConfig::default()
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WatcherStatus {
    pub running: bool,
    pub backend: String,
    pub watched_roots: Vec<String>,
    pub watched_count: usize,
    pub queue_metrics: QueueMetrics,
    pub recovery_count: u64,
    pub backend_restarts: u64,
}

enum BackendHandle {
    #[cfg(target_os = "linux")]
    Linux(Arc<InotifyBackend>),
    #[cfg(target_os = "windows")]
    Windows(Arc<ReadDirChangesBackend>),
    #[cfg(target_os = "macos")]
    Macos(Arc<FSEventsBackend>),
    Polling(Arc<PollingBackend>),
}

impl BackendHandle {
    fn stop(&self) {
        match self {
            #[cfg(target_os = "linux")]
            Self::Linux(b) => b.stop(),
            #[cfg(target_os = "windows")]
            Self::Windows(b) => b.stop(),
            #[cfg(target_os = "macos")]
            Self::Macos(b) => b.stop(),
            Self::Polling(b) => b.stop(),
        }
    }

    fn name(&self) -> &'static str {
        match self {
            #[cfg(target_os = "linux")]
            Self::Linux(_) => "inotify",
            #[cfg(target_os = "windows")]
            Self::Windows(_) => "ReadDirectoryChangesW",
            #[cfg(target_os = "macos")]
            Self::Macos(_) => "FSEvents",
            Self::Polling(_) => "polling",
        }
    }

    fn watched_paths(&self, fallback_root: &Path) -> Vec<PathBuf> {
        match self {
            #[cfg(target_os = "linux")]
            Self::Linux(b) => b.watched_paths(),
            _ => vec![fallback_root.to_path_buf()],
        }
    }
}

struct RootWatch {
    boundary: Arc<RootBoundary>,
    recovery: Arc<RecoveryEngine>,
    backend: Arc<Mutex<Option<BackendHandle>>>,
    thread: Mutex<Option<JoinHandle<()>>>,
    companion: Mutex<Option<Arc<PollingBackend>>>,
    companion_thread: Mutex<Option<JoinHandle<()>>>,
}

type EventCallback = Arc<dyn Fn(WatchEvent) + Send + Sync>;

pub struct Watcher {
    options: WatchOptions,
    resource_config: ResourceConfig,
    ignore: Arc<IgnoreMatcher>,
    roots: Mutex<HashMap<PathBuf, Arc<RootWatch>>>,
    queue: Arc<BoundedEventQueue<WatchEvent>>,
    raw_tx: Mutex<Option<SyncSender<Vec<RawFsEvent>>>>,
    callback: Option<EventCallback>,
    closed: Arc<AtomicBool>,
    recovery_count: Arc<AtomicU64>,
    backend_restarts: Arc<AtomicU64>,
    active_backend_name: Mutex<String>,
    processor_thread: Mutex<Option<JoinHandle<()>>>,
}

impl Watcher {
    /// Starts a new `Watcher` on one or more root paths.
    pub fn start<P, F>(
        paths: Vec<P>,
        options: WatchOptions,
        on_event: Option<F>,
    ) -> Result<Arc<Self>, CoreError>
    where
        P: AsRef<Path>,
        F: Fn(WatchEvent) + Send + Sync + 'static,
    {
        if paths.is_empty() {
            return Err(CoreError::NoRoots);
        }
        let resource_config = options.to_resource_config();
        resource_config.validate()?;

        let queue = Arc::new(BoundedEventQueue::new(
            resource_config.event_queue_capacity,
        )?);
        let ignore = Arc::new(IgnoreMatcher::new(options.ignore.clone()));
        let (raw_tx, raw_rx) = mpsc::sync_channel::<Vec<RawFsEvent>>(1024);

        let callback: Option<EventCallback> = on_event.map(|f| Arc::new(f) as EventCallback);

        let watcher = Arc::new(Self {
            options,
            resource_config,
            ignore,
            roots: Mutex::new(HashMap::new()),
            queue,
            raw_tx: Mutex::new(Some(raw_tx)),
            callback,
            closed: Arc::new(AtomicBool::new(false)),
            recovery_count: Arc::new(AtomicU64::new(0)),
            backend_restarts: Arc::new(AtomicU64::new(0)),
            active_backend_name: Mutex::new(String::from("initializing")),
            processor_thread: Mutex::new(None),
        });

        for p in paths {
            watcher.add_root(p.as_ref())?;
        }

        watcher.spawn_processor(raw_rx);

        // Emit Ready event
        let ready_path = watcher
            .roots
            .lock()
            .keys()
            .next()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        watcher.emit_event(WatchEvent::lifecycle(
            EventType::Ready,
            ready_path,
            EventSource::Native,
            None,
        ));

        Ok(watcher)
    }

    /// Adds a root directory to be watched.
    pub fn add_root(self: &Arc<Self>, path: &Path) -> Result<(), CoreError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(CoreError::Closed);
        }

        let boundary = Arc::new(RootBoundary::new(path, &self.resource_config)?);
        let canonical = boundary.root_path().to_path_buf();

        if self.roots.lock().contains_key(&canonical) {
            return Ok(());
        }

        let recovery = Arc::new(RecoveryEngine::new(
            self.resource_config.max_concurrent_scans,
        ));
        let scan_opts = ScanOptions {
            recursive: self.options.recursive,
            max_symlink_depth: self.resource_config.max_symlink_depth,
            ..ScanOptions::default()
        };

        let root_watch = Arc::new(RootWatch {
            boundary: Arc::clone(&boundary),
            recovery: Arc::clone(&recovery),
            backend: Arc::new(Mutex::new(None)),
            thread: Mutex::new(None),
            companion: Mutex::new(None),
            companion_thread: Mutex::new(None),
        });

        let initial_snap = if self.options.use_polling {
            let ignore_ref = Arc::clone(&self.ignore);
            Some(recovery.initial_scan(&boundary, &scan_opts, &|p, is_dir| {
                ignore_ref.is_ignored(p, is_dir)
            })?)
        } else {
            None
        };

        self.start_backend_for_root(&root_watch, initial_snap)?;

        // For native backends, arm watches first and capture the baseline recovery snapshot
        // asynchronously so `watch()` returns immediately without a double directory walk.
        if !self.options.use_polling {
            let b_bg = Arc::clone(&boundary);
            let r_bg = Arc::clone(&recovery);
            let i_bg = Arc::clone(&self.ignore);
            let closed_bg = Arc::clone(&self.closed);
            let _ = thread::Builder::new()
                .name("theresav-init-snap".into())
                .spawn(move || {
                    if !closed_bg.load(Ordering::Acquire) {
                        let _ = r_bg.initial_scan(&b_bg, &scan_opts, &|p, is_dir| {
                            i_bg.is_ignored(p, is_dir)
                        });
                    }
                });
        }

        self.roots.lock().insert(canonical, root_watch);
        Ok(())
    }

    fn start_backend_for_root(
        self: &Arc<Self>,
        rw: &Arc<RootWatch>,
        initial_snap: Option<theresav_snapshot::SnapshotTree>,
    ) -> Result<(), CoreError> {
        let Some(tx) = self.raw_tx.lock().clone() else {
            return Err(CoreError::Closed);
        };
        let boundary = Arc::clone(&rw.boundary);
        let ignore = Arc::clone(&self.ignore);
        let closed = Arc::clone(&self.closed);
        let fast_path = self.options.debounce == 0
            && !self.options.await_write_finish
            && !self.options.emit_raw;
        let atomic = self.options.atomic;
        let weak_self = Arc::downgrade(self);

        if !self.options.use_polling {
            #[cfg(target_os = "linux")]
            {
                let cfg = LinuxBackendConfig {
                    recursive: self.options.recursive,
                    max_watchers: self.resource_config.max_watchers,
                    follow_symlinks: self.resource_config.follow_symlinks,
                };
                match InotifyBackend::new(&boundary, cfg, &|p, d| ignore.is_ignored(p, d)) {
                    Ok(backend) => {
                        let backend = Arc::new(backend);
                        *self.active_backend_name.lock() = "inotify".to_string();
                        *rw.backend.lock() = Some(BackendHandle::Linux(Arc::clone(&backend)));
                        let b_run = Arc::clone(&backend);
                        let handle = thread::Builder::new()
                            .name("theresav-linux-inotify".into())
                            .spawn(move || {
                                b_run.run_loop(&boundary, &|p, d| ignore.is_ignored(p, d), |evs| {
                                    if closed.load(Ordering::Acquire) {
                                        return;
                                    }
                                    if fast_path {
                                        if let Some(w) = weak_self.upgrade() {
                                            let mut deferred = Vec::new();
                                            for ev in evs {
                                                if !w.try_emit_fast(&ev, atomic) {
                                                    deferred.push(ev);
                                                }
                                            }
                                            if !deferred.is_empty() {
                                                let _ = tx.try_send(deferred);
                                            }
                                            return;
                                        }
                                    }
                                    let _ = tx.try_send(evs);
                                });
                            })
                            .map_err(|e| CoreError::Backend(e.to_string()))?;
                        *rw.thread.lock() = Some(handle);
                        return Ok(());
                    }
                    Err(err) => {
                        self.emit_event(WatchEvent::lifecycle(
                            EventType::Error,
                            boundary.root_path().to_string_lossy().into_owned(),
                            EventSource::Native,
                            Some(format!(
                                "native backend failed, falling back to polling: {err}"
                            )),
                        ));
                    }
                }
            }

            #[cfg(target_os = "windows")]
            {
                let cfg = WindowsBackendConfig {
                    recursive: self.options.recursive,
                    ..WindowsBackendConfig::default()
                };
                match ReadDirChangesBackend::new(&boundary, cfg) {
                    Ok(backend) => {
                        let backend = Arc::new(backend);
                        *self.active_backend_name.lock() = "ReadDirectoryChangesW".to_string();
                        *rw.backend.lock() = Some(BackendHandle::Windows(Arc::clone(&backend)));
                        let b_run = Arc::clone(&backend);
                        let boundary_native = Arc::clone(&boundary);
                        let closed_native = Arc::clone(&closed);
                        let tx_native = tx.clone();
                        let handle = thread::Builder::new()
                            .name("theresav-win-rdc".into())
                            .spawn(move || {
                                b_run.run_loop(&boundary_native, |evs| {
                                    if !closed_native.load(Ordering::Acquire) {
                                        let _ = tx_native.try_send(evs);
                                    }
                                });
                            })
                            .map_err(|e| CoreError::Backend(e.to_string()))?;
                        *rw.thread.lock() = Some(handle);
                        self.spawn_polling_companion(rw, &boundary, &ignore, &closed, &tx);
                        return Ok(());
                    }
                    Err(err) => {
                        self.emit_event(WatchEvent::lifecycle(
                            EventType::Error,
                            boundary.root_path().to_string_lossy().into_owned(),
                            EventSource::Native,
                            Some(format!(
                                "native backend failed, falling back to polling: {err}"
                            )),
                        ));
                    }
                }
            }

            #[cfg(target_os = "macos")]
            {
                let cfg = MacOsBackendConfig::default();
                match FSEventsBackend::new(&boundary, cfg) {
                    Ok(backend) => {
                        let backend = Arc::new(backend);
                        *self.active_backend_name.lock() = "FSEvents".to_string();
                        *rw.backend.lock() = Some(BackendHandle::Macos(Arc::clone(&backend)));
                        let b_run = Arc::clone(&backend);
                        let closed_native = Arc::clone(&closed);
                        let tx_native = tx.clone();
                        let handle = thread::Builder::new()
                            .name("theresav-macos-fsevents".into())
                            .spawn(move || {
                                b_run.run_loop(move |evs| {
                                    if !closed_native.load(Ordering::Acquire) {
                                        let _ = tx_native.try_send(evs);
                                    }
                                });
                            })
                            .map_err(|e| CoreError::Backend(e.to_string()))?;
                        *rw.thread.lock() = Some(handle);
                        self.spawn_polling_companion(rw, &boundary, &ignore, &closed, &tx);
                        return Ok(());
                    }
                    Err(err) => {
                        self.emit_event(WatchEvent::lifecycle(
                            EventType::Error,
                            boundary.root_path().to_string_lossy().into_owned(),
                            EventSource::Native,
                            Some(format!(
                                "native backend failed, falling back to polling: {err}"
                            )),
                        ));
                    }
                }
            }
        }

        // Polling fallback
        let interval_ms = self
            .options
            .polling_interval
            .unwrap_or(self.resource_config.min_polling_interval_ms)
            .max(self.resource_config.min_polling_interval_ms);
        let poll_cfg = PollingBackendConfig {
            interval_ms,
            min_interval_ms: self.resource_config.min_polling_interval_ms,
            scan_options: ScanOptions {
                recursive: self.options.recursive,
                max_symlink_depth: self.resource_config.max_symlink_depth,
                ..ScanOptions::default()
            },
        };
        let backend =
            Arc::new(PollingBackend::new(poll_cfg).map_err(|e| CoreError::Backend(e.to_string()))?);
        *self.active_backend_name.lock() = "polling".to_string();
        *rw.backend.lock() = Some(BackendHandle::Polling(Arc::clone(&backend)));
        let b_run = Arc::clone(&backend);
        let handle = thread::Builder::new()
            .name("theresav-polling".into())
            .spawn(move || {
                b_run.run_loop(
                    &boundary,
                    initial_snap,
                    &|p, d| ignore.is_ignored(p, d),
                    |evs| {
                        if !closed.load(Ordering::Acquire) {
                            let _ = tx.try_send(evs);
                        }
                    },
                );
            })
            .map_err(|e| CoreError::Backend(e.to_string()))?;
        *rw.thread.lock() = Some(handle);
        Ok(())
    }

    fn spawn_polling_companion(
        &self,
        rw: &Arc<RootWatch>,
        boundary: &Arc<RootBoundary>,
        ignore: &Arc<IgnoreMatcher>,
        closed: &Arc<AtomicBool>,
        tx: &SyncSender<Vec<RawFsEvent>>,
    ) {
        let cfg = PollingBackendConfig {
            interval_ms: 500,
            min_interval_ms: 500,
            scan_options: ScanOptions {
                recursive: self.options.recursive,
                max_symlink_depth: self.resource_config.max_symlink_depth,
                ..ScanOptions::default()
            },
        };
        if let Ok(backend) = PollingBackend::new(cfg) {
            let backend = Arc::new(backend);
            *rw.companion.lock() = Some(Arc::clone(&backend));
            let b = Arc::clone(&backend);
            let boundary = Arc::clone(boundary);
            let ignore = Arc::clone(ignore);
            let closed = Arc::clone(closed);
            let tx = tx.clone();
            let handle = thread::Builder::new()
                .name("theresav-polling-companion".into())
                .spawn(move || {
                    b.run_loop(&boundary, None, &|p, d| ignore.is_ignored(p, d), |evs| {
                        if !closed.load(Ordering::Acquire) {
                            let _ = tx.try_send(evs);
                        }
                    });
                })
                .ok();
            *rw.companion_thread.lock() = handle;
        }
    }

    fn spawn_processor(self: &Arc<Self>, raw_rx: Receiver<Vec<RawFsEvent>>) {
        let weak = Arc::downgrade(self);
        let engine_cfg = EngineConfig {
            debounce_ms: self.options.debounce,
            atomic: self.options.atomic,
            await_write_finish: self.options.await_write_finish,
            stability_threshold_ms: self.options.stability_threshold,
            max_pending_events: self.resource_config.max_pending_events,
            emit_raw: self.options.emit_raw,
        };

        let handle = thread::Builder::new()
            .name("theresav-processor".into())
            .spawn(move || {
                let mut processor = EventProcessor::new(engine_cfg);

                loop {
                    let Some(watcher) = weak.upgrade() else {
                        break;
                    };
                    if watcher.closed.load(Ordering::Acquire) {
                        break;
                    }

                    let out = match processor.next_wake_delay(Instant::now()) {
                        Some(delay) => match raw_rx.recv_timeout(delay) {
                            Ok(batch) => {
                                eprintln!(
                                    "DEBUG ingest {:?}",
                                    batch
                                        .iter()
                                        .map(|e| format!("{:?} {}", e.kind, e.path.display()))
                                        .collect::<Vec<_>>()
                                );
                                processor.ingest(
                                    batch
                                        .into_iter()
                                        .filter(|e| {
                                            !watcher
                                                .ignore
                                                .is_ignored(&e.path, e.is_dir.unwrap_or(false))
                                        })
                                        .collect(),
                                    Instant::now(),
                                )
                            }
                            Err(RecvTimeoutError::Timeout) => processor.tick(Instant::now()),
                            Err(RecvTimeoutError::Disconnected) => break,
                        },
                        None => match raw_rx.recv() {
                            Ok(batch) => {
                                eprintln!(
                                    "DEBUG ingest {:?}",
                                    batch
                                        .iter()
                                        .map(|e| format!("{:?} {}", e.kind, e.path.display()))
                                        .collect::<Vec<_>>()
                                );
                                processor.ingest(
                                    batch
                                        .into_iter()
                                        .filter(|e| {
                                            !watcher
                                                .ignore
                                                .is_ignored(&e.path, e.is_dir.unwrap_or(false))
                                        })
                                        .collect(),
                                    Instant::now(),
                                )
                            }
                            Err(_) => break,
                        },
                    };

                    if out.overflowed {
                        watcher.emit_event(WatchEvent::lifecycle(
                            EventType::Overflow,
                            String::new(),
                            EventSource::Native,
                            Some("event buffer overflow detected; initiating rescan".into()),
                        ));
                    }

                    for ev in out.events {
                        watcher.emit_event(ev);
                    }

                    if out.needs_rescan || out.backend_error {
                        let reason = if out.backend_error {
                            RecoveryReason::BackendRestart
                        } else {
                            RecoveryReason::Overflow
                        };
                        let _ = watcher.rescan_internal(reason);
                    }
                }
            })
            .ok();

        *self.processor_thread.lock() = handle;
    }

    /// Direct zero-hop emission for `debounce == 0 && !await_write_finish`.
    fn try_emit_fast(&self, raw: &RawFsEvent, atomic: bool) -> bool {
        let is_dir = raw.is_dir.unwrap_or(false);
        let ev_type = match raw.kind {
            RawEventKind::Create => {
                if atomic && !is_dir && is_temp_name(&raw.path) {
                    return true;
                }
                if is_dir {
                    EventType::AddDir
                } else {
                    EventType::Add
                }
            }
            RawEventKind::Modify => {
                if is_dir || (atomic && is_temp_name(&raw.path)) {
                    return true;
                }
                EventType::Change
            }
            RawEventKind::Delete => {
                if atomic && !is_dir && is_temp_name(&raw.path) {
                    return true;
                }
                if is_dir {
                    EventType::UnlinkDir
                } else {
                    EventType::Unlink
                }
            }
            _ => return false,
        };
        if let Ok(ev) =
            WatchEvent::new(ev_type, raw.path.to_string_lossy().into_owned(), raw.source)
        {
            self.emit_event(ev);
        }
        true
    }

    fn emit_event(&self, event: WatchEvent) {
        let _ = self.queue.try_push(event.clone());
        if let Some(ref cb) = self.callback {
            cb(event);
        }
    }

    /// Stops watching a specific root path.
    pub fn unwatch(&self, path: &Path) -> Result<bool, CoreError> {
        let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let removed = self.roots.lock().remove(&canonical);
        if let Some(rw) = removed {
            if let Some(b) = rw.backend.lock().take() {
                b.stop();
            }
            if let Some(h) = rw.thread.lock().take() {
                let _ = h.join();
            }
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Performs a controlled rescan across all watched roots and reconciles missed events.
    pub fn rescan(&self) -> Result<Vec<WatchEvent>, CoreError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(CoreError::Closed);
        }
        self.rescan_internal(RecoveryReason::ManualRescan)
    }

    fn rescan_internal(&self, reason: RecoveryReason) -> Result<Vec<WatchEvent>, CoreError> {
        let roots: Vec<Arc<RootWatch>> = self.roots.lock().values().cloned().collect();
        let scan_opts = ScanOptions {
            recursive: self.options.recursive,
            max_symlink_depth: self.resource_config.max_symlink_depth,
            ..ScanOptions::default()
        };
        let mut all_events = Vec::new();
        for rw in roots {
            let events = rw.recovery.reconcile(
                &rw.boundary,
                &scan_opts,
                &|p, d| self.ignore.is_ignored(p, d),
                reason,
            )?;
            self.recovery_count.fetch_add(1, Ordering::Relaxed);
            for ev in events {
                self.emit_event(ev.clone());
                all_events.push(ev);
            }
        }
        Ok(all_events)
    }

    /// Returns all currently watched directory paths.
    pub fn get_watched(&self) -> Vec<String> {
        let roots: Vec<Arc<RootWatch>> = self.roots.lock().values().cloned().collect();
        let mut paths = Vec::new();
        for rw in roots {
            if let Some(ref b) = *rw.backend.lock() {
                for p in b.watched_paths(rw.boundary.root_path()) {
                    paths.push(p.to_string_lossy().into_owned());
                }
            } else {
                paths.push(rw.boundary.root_path().to_string_lossy().into_owned());
            }
        }
        paths.sort();
        paths.dedup();
        paths
    }

    /// Returns a diagnostic status snapshot of the watcher.
    pub fn get_status(&self) -> WatcherStatus {
        let roots: Vec<String> = self
            .roots
            .lock()
            .keys()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        let watched_count = self.get_watched().len();
        WatcherStatus {
            running: !self.closed.load(Ordering::Acquire),
            backend: self.active_backend_name.lock().clone(),
            watched_roots: roots,
            watched_count,
            queue_metrics: self.queue.metrics(),
            recovery_count: self.recovery_count.load(Ordering::Relaxed),
            backend_restarts: self.backend_restarts.load(Ordering::Relaxed),
        }
    }

    /// Pops the next queued event if polling the queue directly.
    pub fn pop_event(&self) -> Option<WatchEvent> {
        self.queue.pop()
    }

    /// Gracefully shuts down all backends, worker threads, and native handles.
    pub fn close(&self) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }

        let roots: Vec<Arc<RootWatch>> = self.roots.lock().drain().map(|(_, v)| v).collect();
        for rw in roots {
            if let Some(b) = rw.backend.lock().take() {
                b.stop();
            }
            if let Some(c) = rw.companion.lock().take() {
                c.stop();
            }
            if let Some(h) = rw.thread.lock().take() {
                let _ = h.join();
            }
            if let Some(h) = rw.companion_thread.lock().take() {
                let _ = h.join();
            }
        }

        // Drop the remaining sender so the processor thread wakes from `recv()` and exits.
        *self.raw_tx.lock() = None;

        if let Some(h) = self.processor_thread.lock().take() {
            let _ = h.join();
        }

        self.emit_event(WatchEvent::lifecycle(
            EventType::Close,
            String::new(),
            EventSource::Native,
            None,
        ));
    }
}

impl Drop for Watcher {
    fn drop(&mut self) {
        self.close();
    }
}

fn is_temp_name(path: &Path) -> bool {
    let Some(name) = path.file_name().map(|n| n.to_string_lossy()) else {
        return false;
    };
    name.ends_with(".tmp")
        || name.ends_with(".swp")
        || name.ends_with(".swx")
        || name.ends_with('~')
        || name.starts_with(".#")
        || (name.starts_with('#') && name.ends_with('#'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::mpsc;

    #[test]
    fn watcher_end_to_end_lifecycle() {
        let tmp = std::env::temp_dir().join(format!("theresav_core_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let (tx, rx) = mpsc::channel();
        let opts = WatchOptions {
            debounce: 15,
            await_write_finish: false,
            ..Default::default()
        };

        let watcher = Watcher::start(
            vec![&tmp],
            opts,
            Some(move |ev: WatchEvent| {
                let _ = tx.send(ev);
            }),
        )
        .unwrap();

        // Wait for ready
        let first = rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(first.event_type, EventType::Ready);

        // Create and modify file
        let f = tmp.join("test.txt");
        fs::write(&f, b"hello").unwrap();

        let mut saw_add = false;
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline {
            if let Ok(ev) = rx.recv_timeout(Duration::from_millis(100)) {
                if ev.event_type == EventType::Add && ev.path.ends_with("test.txt") {
                    saw_add = true;
                    break;
                }
            }
        }
        assert!(saw_add, "expected Add event for test.txt");

        let status = watcher.get_status();
        assert!(status.running);
        assert!(status.watched_count >= 1);

        watcher.close();
        assert!(!watcher.get_status().running);
        let _ = fs::remove_dir_all(&tmp);
    }
}

//! Normalized filesystem event types, raw backend event representations,
//! and bounded event queues with overflow and backpressure tracking.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum allowed path length in bytes for validated events (64 KiB).
pub const MAX_EVENT_PATH_BYTES: usize = 65_536;

/// Errors returned by event validation or queue operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum EventError {
    #[error("event path is empty")]
    EmptyPath,
    #[error("event path exceeds maximum length of {MAX_EVENT_PATH_BYTES} bytes")]
    PathTooLong,
    #[error("event path contains NUL byte")]
    NullByteInPath,
    #[error("event queue capacity must be greater than zero")]
    InvalidQueueCapacity,
    #[error("event queue is full (capacity {capacity})")]
    QueueFull { capacity: usize },
}

/// Public normalized event types exposed by Theresav Watcher.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum EventType {
    Add,
    Change,
    Unlink,
    AddDir,
    UnlinkDir,
    Ready,
    Raw,
    Error,
    Overflow,
    Rescan,
    Close,
}

impl EventType {
    /// Returns the canonical JavaScript event name.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Change => "change",
            Self::Unlink => "unlink",
            Self::AddDir => "addDir",
            Self::UnlinkDir => "unlinkDir",
            Self::Ready => "ready",
            Self::Raw => "raw",
            Self::Error => "error",
            Self::Overflow => "overflow",
            Self::Rescan => "rescan",
            Self::Close => "close",
        }
    }
}

/// Operating system platform identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Platform {
    Linux,
    Windows,
    Macos,
    Other,
}

impl Platform {
    /// Detects the current compile-time target platform.
    pub const fn current() -> Self {
        #[cfg(target_os = "linux")]
        {
            Self::Linux
        }
        #[cfg(target_os = "windows")]
        {
            Self::Windows
        }
        #[cfg(target_os = "macos")]
        {
            Self::Macos
        }
        #[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
        {
            Self::Other
        }
    }

    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Windows => "windows",
            Self::Macos => "macos",
            Self::Other => "other",
        }
    }
}

/// Origin of a normalized event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EventSource {
    Native,
    Polling,
    Snapshot,
    Recovery,
}

impl EventSource {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Polling => "polling",
            Self::Snapshot => "snapshot",
            Self::Recovery => "recovery",
        }
    }
}

/// Standardized public event object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchEvent {
    #[serde(rename = "type")]
    pub event_type: EventType,
    pub path: String,
    pub timestamp: u64,
    pub platform: Platform,
    pub source: EventSource,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

impl WatchEvent {
    /// Creates a new validated `WatchEvent` stamped with the current UNIX epoch milliseconds.
    pub fn new(
        event_type: EventType,
        path: impl Into<String>,
        source: EventSource,
    ) -> Result<Self, EventError> {
        let path = path.into();
        validate_event_path(&path, event_type)?;
        Ok(Self {
            event_type,
            path,
            timestamp: now_millis(),
            platform: Platform::current(),
            source,
            message: None,
        })
    }

    /// Creates a lifecycle or diagnostic event (`ready`, `overflow`, `rescan`, `close`, `error`).
    pub fn lifecycle(
        event_type: EventType,
        path: impl Into<String>,
        source: EventSource,
        message: Option<String>,
    ) -> Self {
        Self {
            event_type,
            path: path.into(),
            timestamp: now_millis(),
            platform: Platform::current(),
            source,
            message,
        }
    }
}

/// Low-level event kind emitted by native or polling backends before normalization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RawEventKind {
    Create,
    Modify,
    Delete,
    MovedFrom,
    MovedTo,
    Attrib,
    Overflow,
    MustScanSubDirs,
    Unmount,
    BackendError,
}

/// Unprocessed backend event entering the event processing engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawFsEvent {
    pub kind: RawEventKind,
    pub path: PathBuf,
    pub is_dir: Option<bool>,
    pub cookie: Option<u32>,
    pub timestamp_ms: u64,
    pub source: EventSource,
}

impl RawFsEvent {
    pub fn new(
        kind: RawEventKind,
        path: PathBuf,
        is_dir: Option<bool>,
        cookie: Option<u32>,
        source: EventSource,
    ) -> Self {
        Self {
            kind,
            path,
            is_dir,
            cookie,
            timestamp_ms: now_millis(),
            source,
        }
    }
}

/// Validates an incoming event path against basic structural invariants.
pub fn validate_event_path(path: &str, event_type: EventType) -> Result<(), EventError> {
    let requires_path = matches!(
        event_type,
        EventType::Add
            | EventType::Change
            | EventType::Unlink
            | EventType::AddDir
            | EventType::UnlinkDir
    );
    if requires_path && path.is_empty() {
        return Err(EventError::EmptyPath);
    }
    if path.len() > MAX_EVENT_PATH_BYTES {
        return Err(EventError::PathTooLong);
    }
    if path.as_bytes().contains(&0) {
        return Err(EventError::NullByteInPath);
    }
    Ok(())
}

/// Returns current UNIX timestamp in milliseconds.
pub fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Metrics snapshot for a `BoundedEventQueue`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueueMetrics {
    pub len: usize,
    pub capacity: usize,
    pub enqueued: u64,
    pub dropped: u64,
    pub overflows: u64,
}

/// Thread-safe bounded event queue with overflow tracking and backpressure.
pub struct BoundedEventQueue<T> {
    inner: Mutex<VecDeque<T>>,
    capacity: usize,
    enqueued: AtomicU64,
    dropped: AtomicU64,
    overflows: AtomicU64,
}

impl<T> BoundedEventQueue<T> {
    /// Creates a new bounded queue with the given non-zero capacity.
    pub fn new(capacity: usize) -> Result<Self, EventError> {
        if capacity == 0 {
            return Err(EventError::InvalidQueueCapacity);
        }
        Ok(Self {
            inner: Mutex::new(VecDeque::with_capacity(capacity.min(1024))),
            capacity,
            enqueued: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            overflows: AtomicU64::new(0),
        })
    }

    /// Pushes an item, returning `Err(EventError::QueueFull)` if at capacity.
    /// Increments `dropped` and `overflows` counters when full.
    pub fn try_push(&self, item: T) -> Result<(), EventError> {
        let mut guard = self.inner.lock();
        if guard.len() >= self.capacity {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            self.overflows.fetch_add(1, Ordering::Relaxed);
            return Err(EventError::QueueFull {
                capacity: self.capacity,
            });
        }
        guard.push_back(item);
        self.enqueued.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Pops the next item from the front of the queue.
    pub fn pop(&self) -> Option<T> {
        self.inner.lock().pop_front()
    }

    /// Drains up to `max_items` from the front of the queue.
    pub fn drain_batch(&self, max_items: usize) -> Vec<T> {
        let mut guard = self.inner.lock();
        let count = guard.len().min(max_items);
        guard.drain(..count).collect()
    }

    pub fn len(&self) -> usize {
        self.inner.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.lock().is_empty()
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn clear(&self) {
        self.inner.lock().clear();
    }

    pub fn metrics(&self) -> QueueMetrics {
        QueueMetrics {
            len: self.inner.lock().len(),
            capacity: self.capacity,
            enqueued: self.enqueued.load(Ordering::Relaxed),
            dropped: self.dropped.load(Ordering::Relaxed),
            overflows: self.overflows.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_validation_rejects_empty_and_nul() {
        assert_eq!(
            WatchEvent::new(EventType::Add, "", EventSource::Native),
            Err(EventError::EmptyPath)
        );
        assert_eq!(
            WatchEvent::new(EventType::Change, "foo\0bar", EventSource::Native),
            Err(EventError::NullByteInPath)
        );
        let ok = WatchEvent::new(EventType::Add, "/tmp/a.txt", EventSource::Native).unwrap();
        assert_eq!(ok.event_type, EventType::Add);
        assert_eq!(ok.path, "/tmp/a.txt");
    }

    #[test]
    fn bounded_queue_enforces_capacity_and_tracks_overflow() {
        let q = BoundedEventQueue::new(2).unwrap();
        assert!(q.try_push(1).is_ok());
        assert!(q.try_push(2).is_ok());
        assert_eq!(q.try_push(3), Err(EventError::QueueFull { capacity: 2 }));
        let metrics = q.metrics();
        assert_eq!(metrics.len, 2);
        assert_eq!(metrics.enqueued, 2);
        assert_eq!(metrics.dropped, 1);
        assert_eq!(metrics.overflows, 1);
        assert_eq!(q.drain_batch(10), vec![1, 2]);
        assert!(q.is_empty());
    }
}

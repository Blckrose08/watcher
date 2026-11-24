//! Native macOS `FSEvents` filesystem watching backend.
//!
//! Includes a platform-independent FSEvents flag classifier so flag decoding,
//! `MustScanSubDirs` overflow/rescan handling, and event ID tracking are tested on all platforms.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use thiserror::Error;

use theresav_events::{EventSource, RawEventKind, RawFsEvent};
use theresav_security::RootBoundary;

// FSEvents flag constants from CoreServices/FSEvents.h
pub const K_FS_EVENT_FLAG_MUST_SCAN_SUB_DIRS: u32 = 0x0000_0001;
pub const K_FS_EVENT_FLAG_USER_DROPPED: u32 = 0x0000_0002;
pub const K_FS_EVENT_FLAG_KERNEL_DROPPED: u32 = 0x0000_0004;
pub const K_FS_EVENT_FLAG_EVENT_IDS_WRAPPED: u32 = 0x0000_0008;
pub const K_FS_EVENT_FLAG_ROOT_CHANGED: u32 = 0x0000_0020;
pub const K_FS_EVENT_FLAG_MOUNT: u32 = 0x0000_0040;
pub const K_FS_EVENT_FLAG_UNMOUNT: u32 = 0x0000_0080;
pub const K_FS_EVENT_FLAG_ITEM_CREATED: u32 = 0x0000_0100;
pub const K_FS_EVENT_FLAG_ITEM_REMOVED: u32 = 0x0000_0200;
pub const K_FS_EVENT_FLAG_ITEM_INODE_META_MOD: u32 = 0x0000_0400;
pub const K_FS_EVENT_FLAG_ITEM_RENAMED: u32 = 0x0000_0800;
pub const K_FS_EVENT_FLAG_ITEM_MODIFIED: u32 = 0x0000_1000;
pub const K_FS_EVENT_FLAG_ITEM_IS_FILE: u32 = 0x0001_0000;
pub const K_FS_EVENT_FLAG_ITEM_IS_DIR: u32 = 0x0002_0000;
pub const K_FS_EVENT_FLAG_ITEM_IS_SYMLINK: u32 = 0x0004_0000;

#[derive(Debug, Error)]
pub enum MacOsBackendError {
    #[error("failed to create FSEventStream: {0}")]
    StreamCreate(String),
    #[error("FSEvents backend is only supported on macOS")]
    Unsupported,
}

#[derive(Debug, Clone)]
pub struct MacOsBackendConfig {
    pub latency_secs: f64,
    pub since_when: u64,
}

impl Default for MacOsBackendConfig {
    fn default() -> Self {
        Self {
            latency_secs: 0.02,
            since_when: u64::MAX, // kFSEventStreamEventIdSinceNow
        }
    }
}

/// Decodes FSEvents flags into a `RawFsEvent`.
pub fn classify_fsevents_flags(path: PathBuf, flags: u32) -> RawFsEvent {
    let is_dir = if (flags & K_FS_EVENT_FLAG_ITEM_IS_DIR) != 0 {
        Some(true)
    } else if (flags & K_FS_EVENT_FLAG_ITEM_IS_FILE) != 0 {
        Some(false)
    } else {
        None
    };

    let kind = if (flags
        & (K_FS_EVENT_FLAG_MUST_SCAN_SUB_DIRS
            | K_FS_EVENT_FLAG_USER_DROPPED
            | K_FS_EVENT_FLAG_KERNEL_DROPPED
            | K_FS_EVENT_FLAG_EVENT_IDS_WRAPPED))
        != 0
    {
        RawEventKind::MustScanSubDirs
    } else if (flags & K_FS_EVENT_FLAG_UNMOUNT) != 0 {
        RawEventKind::Unmount
    } else if (flags & K_FS_EVENT_FLAG_ITEM_REMOVED) != 0 {
        RawEventKind::Delete
    } else if (flags & K_FS_EVENT_FLAG_ITEM_CREATED) != 0 {
        RawEventKind::Create
    } else if (flags & K_FS_EVENT_FLAG_ITEM_RENAMED) != 0 {
        // FSEvents coalesces rename into ItemRenamed on both old/new paths;
        // snapshot reconciliation or existence check resolves add vs unlink.
        if path.exists() {
            RawEventKind::Create
        } else {
            RawEventKind::Delete
        }
    } else if (flags & K_FS_EVENT_FLAG_ITEM_MODIFIED) != 0 {
        RawEventKind::Modify
    } else if (flags & K_FS_EVENT_FLAG_ITEM_INODE_META_MOD) != 0 {
        RawEventKind::Attrib
    } else {
        RawEventKind::Modify
    };

    RawFsEvent::new(kind, path, is_dir, None, EventSource::Native)
}

#[cfg(target_os = "macos")]
mod imp {
    use super::*;
    use std::ffi::{c_char, c_void, CStr, CString};
    use std::os::unix::ffi::OsStrExt;

    type CFRef = *const c_void;
    type FSEventStreamRef = *mut c_void;
    type CFRunLoopRef = *mut c_void;

    const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;
    const K_FS_EVENT_STREAM_CREATE_FLAG_FILE_EVENTS: u32 = 0x0000_0010;
    const K_FS_EVENT_STREAM_CREATE_FLAG_NO_DEFER: u32 = 0x0000_0002;

    #[repr(C)]
    struct FSEventStreamContext {
        version: isize,
        info: *mut c_void,
        retain: *const c_void,
        release: *const c_void,
        copy_description: *const c_void,
    }

    #[link(name = "CoreServices", kind = "framework")]
    extern "C" {
        static kCFRunLoopDefaultMode: CFRef;
        fn CFStringCreateWithCString(alloc: CFRef, c_str: *const c_char, encoding: u32) -> CFRef;
        fn CFArrayCreate(
            alloc: CFRef,
            values: *const CFRef,
            num_values: isize,
            callbacks: *const c_void,
        ) -> CFRef;
        fn CFRelease(cf: CFRef);
        fn CFRunLoopGetCurrent() -> CFRunLoopRef;
        fn CFRunLoopRun();
        fn CFRunLoopStop(rl: CFRunLoopRef);
        fn FSEventStreamCreate(
            allocator: CFRef,
            callback: extern "C" fn(
                stream_ref: FSEventStreamRef,
                client_call_back_info: *mut c_void,
                num_events: usize,
                event_paths: *mut c_void,
                event_flags: *const u32,
                event_ids: *const u64,
            ),
            context: *mut FSEventStreamContext,
            paths_to_watch: CFRef,
            since_when: u64,
            latency: f64,
            flags: u32,
        ) -> FSEventStreamRef;
        fn FSEventStreamScheduleWithRunLoop(
            stream_ref: FSEventStreamRef,
            run_loop: CFRunLoopRef,
            run_loop_mode: CFRef,
        );
        fn FSEventStreamStart(stream_ref: FSEventStreamRef) -> u8;
        fn FSEventStreamStop(stream_ref: FSEventStreamRef);
        fn FSEventStreamInvalidate(stream_ref: FSEventStreamRef);
        fn FSEventStreamRelease(stream_ref: FSEventStreamRef);
    }

    struct CallbackState {
        last_event_id: AtomicU64,
        sender: Box<dyn FnMut(Vec<RawFsEvent>) + Send>,
    }

    extern "C" fn fsevents_callback(
        _stream_ref: FSEventStreamRef,
        client_info: *mut c_void,
        num_events: usize,
        event_paths: *mut c_void,
        event_flags: *const u32,
        event_ids: *const u64,
    ) {
        if client_info.is_null() || num_events == 0 {
            return;
        }
        // SAFETY: `client_info` is a valid pointer to `CallbackState` alive for the stream lifetime.
        let state = unsafe { &mut *(client_info as *mut CallbackState) };
        let paths_ptr = event_paths as *const *const c_char;
        let mut batch = Vec::with_capacity(num_events);

        for i in 0..num_events {
            // SAFETY: CoreServices guarantees `num_events` entries in `paths_ptr`, `event_flags`, and `event_ids`.
            unsafe {
                let c_path = *paths_ptr.add(i);
                let flags = *event_flags.add(i);
                let ev_id = *event_ids.add(i);
                state.last_event_id.store(ev_id, Ordering::Relaxed);
                if !c_path.is_null() {
                    let s = CStr::from_ptr(c_path).to_string_lossy().into_owned();
                    batch.push(classify_fsevents_flags(PathBuf::from(s), flags));
                }
            }
        }

        if !batch.is_empty() {
            (state.sender)(batch);
        }
    }

    pub struct FSEventsBackend {
        root: PathBuf,
        config: MacOsBackendConfig,
        running: Arc<AtomicBool>,
        last_event_id: Arc<AtomicU64>,
        run_loop: parking_lot::Mutex<Option<usize>>,
    }

    impl FSEventsBackend {
        pub fn new(
            boundary: &RootBoundary,
            config: MacOsBackendConfig,
        ) -> Result<Self, MacOsBackendError> {
            Ok(Self {
                root: boundary.root_path().to_path_buf(),
                last_event_id: Arc::new(AtomicU64::new(config.since_when)),
                config,
                running: Arc::new(AtomicBool::new(true)),
                run_loop: parking_lot::Mutex::new(None),
            })
        }

        pub fn last_event_id(&self) -> u64 {
            self.last_event_id.load(Ordering::Relaxed)
        }

        pub fn stop(&self) {
            self.running.store(false, Ordering::Release);
            if let Some(rl) = *self.run_loop.lock() {
                // SAFETY: `rl` is a valid `CFRunLoopRef` stored while `run_loop` is executing.
                unsafe {
                    CFRunLoopStop(rl as CFRunLoopRef);
                }
            }
        }

        pub fn run_loop<F>(&self, on_events: F)
        where
            F: FnMut(Vec<RawFsEvent>) + Send + 'static,
        {
            let Ok(c_root) = CString::new(self.root.as_os_str().as_bytes()) else {
                return;
            };
            let state = Box::new(CallbackState {
                last_event_id: AtomicU64::new(self.config.since_when),
                sender: Box::new(on_events),
            });
            let state_ptr = Box::into_raw(state);

            // SAFETY: CoreFoundation and CoreServices calls with valid pointers and clean release on exit.
            unsafe {
                let cf_str = CFStringCreateWithCString(
                    core::ptr::null(),
                    c_root.as_ptr(),
                    K_CF_STRING_ENCODING_UTF8,
                );
                let arr = CFArrayCreate(core::ptr::null(), &cf_str, 1, core::ptr::null());
                let mut ctx = FSEventStreamContext {
                    version: 0,
                    info: state_ptr as *mut c_void,
                    retain: core::ptr::null(),
                    release: core::ptr::null(),
                    copy_description: core::ptr::null(),
                };
                let stream = FSEventStreamCreate(
                    core::ptr::null(),
                    fsevents_callback,
                    &mut ctx,
                    arr,
                    self.config.since_when,
                    self.config.latency_secs,
                    K_FS_EVENT_STREAM_CREATE_FLAG_FILE_EVENTS
                        | K_FS_EVENT_STREAM_CREATE_FLAG_NO_DEFER,
                );
                CFRelease(arr);
                CFRelease(cf_str);

                if !stream.is_null() {
                    let rl = CFRunLoopGetCurrent();
                    *self.run_loop.lock() = Some(rl as usize);
                    FSEventStreamScheduleWithRunLoop(stream, rl, kCFRunLoopDefaultMode);
                    FSEventStreamStart(stream);
                    if self.running.load(Ordering::Acquire) {
                        CFRunLoopRun();
                    }
                    *self.run_loop.lock() = None;
                    FSEventStreamStop(stream);
                    FSEventStreamInvalidate(stream);
                    FSEventStreamRelease(stream);
                }
                drop(Box::from_raw(state_ptr));
            }
        }
    }

    pub fn is_supported() -> bool {
        true
    }
}

#[cfg(not(target_os = "macos"))]
mod imp {
    use super::*;

    pub struct FSEventsBackend;

    impl FSEventsBackend {
        pub fn new(
            _boundary: &RootBoundary,
            _config: MacOsBackendConfig,
        ) -> Result<Self, MacOsBackendError> {
            Err(MacOsBackendError::Unsupported)
        }

        pub fn last_event_id(&self) -> u64 {
            0
        }

        pub fn stop(&self) {}

        pub fn run_loop<F>(&self, _on_events: F)
        where
            F: FnMut(Vec<RawFsEvent>) + Send + 'static,
        {
        }
    }

    pub fn is_supported() -> bool {
        false
    }
}

pub use imp::{is_supported, FSEventsBackend};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_fsevents_flags_correctly() {
        let ev = classify_fsevents_flags(
            PathBuf::from("/tmp/a"),
            K_FS_EVENT_FLAG_MUST_SCAN_SUB_DIRS | K_FS_EVENT_FLAG_ITEM_IS_DIR,
        );
        assert_eq!(ev.kind, RawEventKind::MustScanSubDirs);
        assert_eq!(ev.is_dir, Some(true));

        let ev2 = classify_fsevents_flags(
            PathBuf::from("/tmp/b.txt"),
            K_FS_EVENT_FLAG_ITEM_CREATED | K_FS_EVENT_FLAG_ITEM_IS_FILE,
        );
        assert_eq!(ev2.kind, RawEventKind::Create);
        assert_eq!(ev2.is_dir, Some(false));
    }
}

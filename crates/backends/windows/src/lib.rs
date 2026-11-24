//! Native Windows `ReadDirectoryChangesW` filesystem watching backend.
//!
//! Includes a platform-independent `FILE_NOTIFY_INFORMATION` binary parser so the
//! event decoding and rename correlation logic is unit-tested on all platforms.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use thiserror::Error;

use theresav_events::{EventSource, RawEventKind, RawFsEvent};
use theresav_security::RootBoundary;

#[derive(Debug, Error)]
pub enum WindowsBackendError {
    #[error("failed to open directory handle for {path}: {source}")]
    OpenHandle {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("ReadDirectoryChangesW failed: {0}")]
    ReadChanges(std::io::Error),
    #[error("Windows backend is only supported on Windows")]
    Unsupported,
}

#[derive(Debug, Clone)]
pub struct WindowsBackendConfig {
    pub recursive: bool,
    pub buffer_size: usize,
}

impl Default for WindowsBackendConfig {
    fn default() -> Self {
        Self {
            recursive: true,
            buffer_size: 64 * 1024,
        }
    }
}

// Win32 FILE_ACTION_* constants
pub const FILE_ACTION_ADDED: u32 = 0x0000_0001;
pub const FILE_ACTION_REMOVED: u32 = 0x0000_0002;
pub const FILE_ACTION_MODIFIED: u32 = 0x0000_0003;
pub const FILE_ACTION_RENAMED_OLD_NAME: u32 = 0x0000_0004;
pub const FILE_ACTION_RENAMED_NEW_NAME: u32 = 0x0000_0005;

/// Parses a `FILE_NOTIFY_INFORMATION` buffer returned by `ReadDirectoryChangesW`.
///
/// Layout of each record:
/// - `NextEntryOffset: u32` (0 if last)
/// - `Action: u32`
/// - `FileNameLength: u32` (in bytes, UTF-16LE)
/// - `FileName: [u16; FileNameLength / 2]`
pub fn parse_file_notify_buffer(root: &Path, buf: &[u8]) -> Vec<RawFsEvent> {
    let mut events = Vec::new();
    let mut offset = 0usize;
    let mut rename_cookie: u32 = 1;
    let mut active_cookie: Option<u32> = None;

    while offset + 12 <= buf.len() {
        let next_offset = u32::from_le_bytes(buf[offset..offset + 4].try_into().unwrap()) as usize;
        let action = u32::from_le_bytes(buf[offset + 4..offset + 8].try_into().unwrap());
        let name_bytes_len =
            u32::from_le_bytes(buf[offset + 8..offset + 12].try_into().unwrap()) as usize;

        let name_start = offset + 12;
        let name_end = name_start.saturating_add(name_bytes_len);
        if name_end > buf.len() || name_bytes_len % 2 != 0 {
            break;
        }

        let utf16: Vec<u16> = buf[name_start..name_end]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let rel_str = String::from_utf16_lossy(&utf16);
        let full_path = root.join(rel_str);

        let (kind, cookie) = match action {
            FILE_ACTION_ADDED => (RawEventKind::Create, None),
            FILE_ACTION_REMOVED => (RawEventKind::Delete, None),
            FILE_ACTION_MODIFIED => (RawEventKind::Modify, None),
            FILE_ACTION_RENAMED_OLD_NAME => {
                let c = rename_cookie;
                rename_cookie = rename_cookie.wrapping_add(1).max(1);
                active_cookie = Some(c);
                (RawEventKind::MovedFrom, Some(c))
            }
            FILE_ACTION_RENAMED_NEW_NAME => {
                let c = active_cookie.take();
                (RawEventKind::MovedTo, c)
            }
            _ => (RawEventKind::Attrib, None),
        };

        events.push(RawFsEvent::new(
            kind,
            full_path,
            None,
            cookie,
            EventSource::Native,
        ));

        if next_offset == 0 {
            break;
        }
        offset = offset.saturating_add(next_offset);
    }

    events
}

#[cfg(target_os = "windows")]
mod imp {
    use super::*;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;

    type Handle = *mut core::ffi::c_void;
    const INVALID_HANDLE_VALUE: Handle = (-1isize) as Handle;

    const FILE_LIST_DIRECTORY: u32 = 0x0001;
    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    const FILE_SHARE_DELETE: u32 = 0x0000_0004;
    const OPEN_EXISTING: u32 = 3;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const FILE_NOTIFY_CHANGE_FILE_NAME: u32 = 0x0000_0001;
    const FILE_NOTIFY_CHANGE_DIR_NAME: u32 = 0x0000_0002;
    const FILE_NOTIFY_CHANGE_ATTRIBUTES: u32 = 0x0000_0004;
    const FILE_NOTIFY_CHANGE_SIZE: u32 = 0x0000_0008;
    const FILE_NOTIFY_CHANGE_LAST_WRITE: u32 = 0x0000_0010;
    const ERROR_NOTIFY_ENUM_DIR: i32 = 1022;
    const ERROR_OPERATION_ABORTED: i32 = 995;

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateFileW(
            lpFileName: *const u16,
            dwDesiredAccess: u32,
            dwShareMode: u32,
            lpSecurityAttributes: *mut core::ffi::c_void,
            dwCreationDisposition: u32,
            dwFlagsAndAttributes: u32,
            hTemplateFile: Handle,
        ) -> Handle;
        fn ReadDirectoryChangesW(
            hDirectory: Handle,
            lpBuffer: *mut core::ffi::c_void,
            nBufferLength: u32,
            bWatchSubtree: i32,
            dwNotifyFilter: u32,
            lpBytesReturned: *mut u32,
            lpOverlapped: *mut core::ffi::c_void,
            lpCompletionRoutine: *mut core::ffi::c_void,
        ) -> i32;
        fn CancelIoEx(hFile: Handle, lpOverlapped: *mut core::ffi::c_void) -> i32;
        fn CloseHandle(hObject: Handle) -> i32;
    }

    struct WinHandle(Handle);
    // SAFETY: Windows directory handles for ReadDirectoryChangesW can be closed/canceled from another thread.
    unsafe impl Send for WinHandle {}
    unsafe impl Sync for WinHandle {}

    impl Drop for WinHandle {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                // SAFETY: `self.0` is an owned valid Windows HANDLE.
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    pub struct ReadDirChangesBackend {
        handle: WinHandle,
        config: WindowsBackendConfig,
        running: Arc<AtomicBool>,
    }

    impl ReadDirChangesBackend {
        pub fn new(
            boundary: &RootBoundary,
            config: WindowsBackendConfig,
        ) -> Result<Self, WindowsBackendError> {
            let wide: Vec<u16> = OsStr::new(boundary.root_path())
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();

            // SAFETY: `wide` is a valid NUL-terminated UTF-16 path.
            let raw = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    FILE_LIST_DIRECTORY,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    core::ptr::null_mut(),
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS,
                    core::ptr::null_mut(),
                )
            };
            if raw == INVALID_HANDLE_VALUE || raw.is_null() {
                return Err(WindowsBackendError::OpenHandle {
                    path: boundary.root_path().to_path_buf(),
                    source: std::io::Error::last_os_error(),
                });
            }

            Ok(Self {
                handle: WinHandle(raw),
                config,
                running: Arc::new(AtomicBool::new(true)),
            })
        }

        pub fn stop(&self) {
            self.running.store(false, Ordering::Release);
            // SAFETY: `self.handle.0` is an open directory handle; `CancelIoEx` aborts pending synchronous I/O.
            unsafe {
                CancelIoEx(self.handle.0, core::ptr::null_mut());
            }
        }

        pub fn run_loop<F>(&self, boundary: &RootBoundary, mut on_events: F)
        where
            F: FnMut(Vec<RawFsEvent>),
        {
            let mut buf = vec![0u8; self.config.buffer_size.max(4096)];
            let filter = FILE_NOTIFY_CHANGE_FILE_NAME
                | FILE_NOTIFY_CHANGE_DIR_NAME
                | FILE_NOTIFY_CHANGE_ATTRIBUTES
                | FILE_NOTIFY_CHANGE_SIZE
                | FILE_NOTIFY_CHANGE_LAST_WRITE;

            while self.running.load(Ordering::Acquire) {
                let mut bytes_returned: u32 = 0;
                // SAFETY: `self.handle.0` is valid, `buf` is writable for `buf.len()` bytes.
                let ok = unsafe {
                    ReadDirectoryChangesW(
                        self.handle.0,
                        buf.as_mut_ptr() as *mut core::ffi::c_void,
                        buf.len() as u32,
                        if self.config.recursive { 1 } else { 0 },
                        filter,
                        &mut bytes_returned,
                        core::ptr::null_mut(),
                        core::ptr::null_mut(),
                    )
                };

                if ok == 0 {
                    let err = std::io::Error::last_os_error();
                    let code = err.raw_os_error().unwrap_or(0);
                    if code == ERROR_OPERATION_ABORTED || !self.running.load(Ordering::Acquire) {
                        break;
                    }
                    if code == ERROR_NOTIFY_ENUM_DIR {
                        on_events(vec![RawFsEvent::new(
                            RawEventKind::Overflow,
                            boundary.root_path().to_path_buf(),
                            None,
                            None,
                            EventSource::Native,
                        )]);
                        continue;
                    }
                    on_events(vec![RawFsEvent::new(
                        RawEventKind::BackendError,
                        boundary.root_path().to_path_buf(),
                        None,
                        None,
                        EventSource::Native,
                    )]);
                    break;
                }

                if bytes_returned == 0 {
                    on_events(vec![RawFsEvent::new(
                        RawEventKind::Overflow,
                        boundary.root_path().to_path_buf(),
                        None,
                        None,
                        EventSource::Native,
                    )]);
                    continue;
                }

                let events =
                    parse_file_notify_buffer(boundary.root_path(), &buf[..bytes_returned as usize]);
                if !events.is_empty() {
                    on_events(events);
                }
            }
        }
    }

    pub fn is_supported() -> bool {
        true
    }
}

#[cfg(not(target_os = "windows"))]
mod imp {
    use super::*;

    pub struct ReadDirChangesBackend;

    impl ReadDirChangesBackend {
        pub fn new(
            _boundary: &RootBoundary,
            _config: WindowsBackendConfig,
        ) -> Result<Self, WindowsBackendError> {
            Err(WindowsBackendError::Unsupported)
        }

        pub fn stop(&self) {}

        pub fn run_loop<F>(&self, _boundary: &RootBoundary, _on_events: F)
        where
            F: FnMut(Vec<RawFsEvent>),
        {
        }
    }

    pub fn is_supported() -> bool {
        false
    }
}

pub use imp::{is_supported, ReadDirChangesBackend};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_file_notify_information_records() {
        let mut buf = Vec::new();
        let name1: Vec<u16> = "a.txt".encode_utf16().collect();
        let name2: Vec<u16> = "b.txt".encode_utf16().collect();

        // First record: padded to 4-byte boundary
        let rec1_len = 12 + name1.len() * 2;
        let rec1_padded = (rec1_len + 3) & !3;
        buf.extend_from_slice(&(rec1_padded as u32).to_le_bytes());
        buf.extend_from_slice(&FILE_ACTION_RENAMED_OLD_NAME.to_le_bytes());
        buf.extend_from_slice(&((name1.len() * 2) as u32).to_le_bytes());
        for u in &name1 {
            buf.extend_from_slice(&u.to_le_bytes());
        }
        buf.resize(rec1_padded, 0);

        // Second record
        buf.extend_from_slice(&0u32.to_le_bytes());
        buf.extend_from_slice(&FILE_ACTION_RENAMED_NEW_NAME.to_le_bytes());
        buf.extend_from_slice(&((name2.len() * 2) as u32).to_le_bytes());
        for u in &name2 {
            buf.extend_from_slice(&u.to_le_bytes());
        }

        let events = parse_file_notify_buffer(Path::new("/root"), &buf);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].kind, RawEventKind::MovedFrom);
        assert_eq!(events[1].kind, RawEventKind::MovedTo);
        assert_eq!(events[0].cookie, events[1].cookie);
        assert!(events[0].cookie.is_some());
    }
}

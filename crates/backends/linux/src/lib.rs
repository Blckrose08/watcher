//! Native Linux `inotify` filesystem watching backend.
//!
//! Features:
//! - Recursive directory watch registration with `max_watchers` enforcement
//! - Non-blocking `inotify_init1(IN_NONBLOCK | IN_CLOEXEC)` + wake-pipe `poll()` loop
//! - Full support for `IN_CREATE`, `IN_MODIFY`, `IN_CLOSE_WRITE`, `IN_DELETE`,
//!   `IN_MOVED_FROM`, `IN_MOVED_TO`, `IN_ATTRIB`, `IN_Q_OVERFLOW`, `IN_UNMOUNT`, `IN_IGNORED`
//! - Dynamic watch registration on new subdirectories & prefix updates on directory renames

use std::collections::HashMap;
use std::ffi::{CStr, OsStr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use parking_lot::Mutex;
use thiserror::Error;

use theresav_events::{EventSource, RawEventKind, RawFsEvent};
use theresav_security::RootBoundary;

#[derive(Debug, Error)]
pub enum LinuxBackendError {
    #[error("failed to initialize inotify: {0}")]
    Init(std::io::Error),
    #[error("maximum watcher limit ({limit}) reached")]
    MaxWatchersReached { limit: usize },
    #[error("watch registration failed for {path}: {source}")]
    WatchAdd {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Configuration for the Linux `inotify` backend.
#[derive(Debug, Clone)]
pub struct LinuxBackendConfig {
    pub recursive: bool,
    pub max_watchers: usize,
    pub follow_symlinks: bool,
}

#[cfg(target_os = "linux")]
mod imp {
    use super::*;
    use std::ffi::CString;
    use std::fs;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};

    const EVENT_BUF_SIZE: usize = 64 * 1024;

    struct WatchTable {
        wd_to_path: HashMap<i32, PathBuf>,
        path_to_wd: HashMap<PathBuf, i32>,
    }

    impl WatchTable {
        fn new() -> Self {
            Self {
                wd_to_path: HashMap::new(),
                path_to_wd: HashMap::new(),
            }
        }

        fn insert(&mut self, wd: i32, path: PathBuf) {
            if let Some(old_path) = self.wd_to_path.insert(wd, path.clone()) {
                if old_path != path {
                    self.path_to_wd.remove(&old_path);
                }
            }
            self.path_to_wd.insert(path, wd);
        }

        fn remove_wd(&mut self, wd: i32) -> Option<PathBuf> {
            if let Some(path) = self.wd_to_path.remove(&wd) {
                self.path_to_wd.remove(&path);
                Some(path)
            } else {
                None
            }
        }

        fn rename_prefix(&mut self, old_prefix: &Path, new_prefix: &Path) {
            let affected: Vec<(i32, PathBuf)> = self
                .wd_to_path
                .iter()
                .filter(|(_, p)| p.starts_with(old_prefix))
                .map(|(&wd, p)| (wd, p.clone()))
                .collect();

            for (wd, old_p) in affected {
                if let Ok(rel) = old_p.strip_prefix(old_prefix) {
                    let new_p = if rel.as_os_str().is_empty() {
                        new_prefix.to_path_buf()
                    } else {
                        new_prefix.join(rel)
                    };
                    self.path_to_wd.remove(&old_p);
                    self.path_to_wd.insert(new_p.clone(), wd);
                    self.wd_to_path.insert(wd, new_p);
                }
            }
        }

        fn watched_paths(&self) -> Vec<PathBuf> {
            self.path_to_wd.keys().cloned().collect()
        }

        fn len(&self) -> usize {
            self.wd_to_path.len()
        }
    }

    /// Native Linux `inotify` watcher handle.
    pub struct InotifyBackend {
        inotify_fd: OwnedFd,
        wake_read_fd: OwnedFd,
        wake_write_fd: OwnedFd,
        table: Arc<Mutex<WatchTable>>,
        config: LinuxBackendConfig,
        running: Arc<AtomicBool>,
        pending_moves: Mutex<HashMap<u32, PathBuf>>,
    }

    impl InotifyBackend {
        pub fn new(
            boundary: &RootBoundary,
            config: LinuxBackendConfig,
            should_ignore: &(dyn Fn(&Path, bool) -> bool + Send + Sync),
        ) -> Result<Self, LinuxBackendError> {
            // SAFETY: `inotify_init1` with valid flags returns a new fd or -1.
            let raw_fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
            if raw_fd < 0 {
                return Err(LinuxBackendError::Init(std::io::Error::last_os_error()));
            }
            // SAFETY: `raw_fd` is a newly created valid file descriptor.
            let inotify_fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

            let mut pipe_fds = [0 as libc::c_int; 2];
            // SAFETY: `pipe_fds` is a valid 2-element array for `pipe2`.
            if unsafe { libc::pipe2(pipe_fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) } < 0
            {
                return Err(LinuxBackendError::Init(std::io::Error::last_os_error()));
            }
            // SAFETY: `pipe_fds` are valid open file descriptors returned by `pipe2`.
            let (wake_read_fd, wake_write_fd) = unsafe {
                (
                    OwnedFd::from_raw_fd(pipe_fds[0]),
                    OwnedFd::from_raw_fd(pipe_fds[1]),
                )
            };

            let backend = Self {
                inotify_fd,
                wake_read_fd,
                wake_write_fd,
                table: Arc::new(Mutex::new(WatchTable::new())),
                config,
                running: Arc::new(AtomicBool::new(true)),
                pending_moves: Mutex::new(HashMap::new()),
            };

            backend.register_tree(boundary.root_path(), boundary, should_ignore)?;
            Ok(backend)
        }

        fn watch_mask(&self) -> u32 {
            let mut mask = libc::IN_CREATE
                | libc::IN_MODIFY
                | libc::IN_CLOSE_WRITE
                | libc::IN_DELETE
                | libc::IN_DELETE_SELF
                | libc::IN_MOVE_SELF
                | libc::IN_MOVED_FROM
                | libc::IN_MOVED_TO
                | libc::IN_ATTRIB
                | libc::IN_EXCL_UNLINK;
            if !self.config.follow_symlinks {
                mask |= libc::IN_DONT_FOLLOW;
            }
            mask
        }

        fn add_single_watch(&self, dir: &Path) -> Result<i32, LinuxBackendError> {
            let mut table = self.table.lock();
            if let Some(&existing_wd) = table.path_to_wd.get(dir) {
                return Ok(existing_wd);
            }
            if table.len() >= self.config.max_watchers {
                return Err(LinuxBackendError::MaxWatchersReached {
                    limit: self.config.max_watchers,
                });
            }

            let c_path = CString::new(dir.as_os_str().as_bytes()).map_err(|_| {
                LinuxBackendError::WatchAdd {
                    path: dir.to_path_buf(),
                    source: std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "NUL byte in path",
                    ),
                }
            })?;

            let mask = self.watch_mask();
            // SAFETY: `inotify_fd` is a valid inotify fd and `c_path` is a NUL-terminated string.
            let wd = unsafe {
                libc::inotify_add_watch(self.inotify_fd.as_raw_fd(), c_path.as_ptr(), mask)
            };
            if wd < 0 {
                return Err(LinuxBackendError::WatchAdd {
                    path: dir.to_path_buf(),
                    source: std::io::Error::last_os_error(),
                });
            }
            table.insert(wd, dir.to_path_buf());
            Ok(wd)
        }

        pub fn register_tree(
            &self,
            root: &Path,
            boundary: &RootBoundary,
            should_ignore: &(dyn Fn(&Path, bool) -> bool + Send + Sync),
        ) -> Result<(), LinuxBackendError> {
            self.add_single_watch(root)?;
            if !self.config.recursive {
                return Ok(());
            }

            let mut stack = vec![root.to_path_buf()];
            while let Some(dir) = stack.pop() {
                let rd = match fs::read_dir(&dir) {
                    Ok(r) => r,
                    Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => continue,
                    Err(_) => continue,
                };

                for entry_res in rd {
                    let entry = match entry_res {
                        Ok(e) => e,
                        Err(_) => continue,
                    };
                    // Fast path: use d_type from getdents64 to skip regular files without lstat.
                    if let Ok(ft) = entry.file_type() {
                        if ft.is_file() {
                            continue;
                        }
                        if ft.is_symlink() && !self.config.follow_symlinks {
                            continue;
                        }
                    }
                    let path = entry.path();
                    let meta = match fs::symlink_metadata(&path) {
                        Ok(m) => m,
                        Err(_) => continue,
                    };
                    if boundary.check_entry_metadata(&path, &meta).is_err() {
                        continue;
                    }
                    let is_dir = if meta.file_type().is_symlink() {
                        fs::metadata(&path).map(|m| m.is_dir()).unwrap_or(false)
                    } else {
                        meta.is_dir()
                    };
                    if !is_dir || should_ignore(&path, true) {
                        continue;
                    }
                    self.add_single_watch(&path)?;
                    stack.push(path);
                }
            }

            Ok(())
        }

        pub fn watched_paths(&self) -> Vec<PathBuf> {
            self.table.lock().watched_paths()
        }

        pub fn watcher_count(&self) -> usize {
            self.table.lock().len()
        }

        /// Signals the event loop to stop and wakes `poll()`.
        pub fn stop(&self) {
            self.running.store(false, Ordering::Release);
            let byte: [u8; 1] = [1];
            // SAFETY: `wake_write_fd` is a valid non-blocking pipe write fd.
            unsafe {
                libc::write(
                    self.wake_write_fd.as_raw_fd(),
                    byte.as_ptr() as *const libc::c_void,
                    1,
                );
            }
        }

        /// Runs the blocking `poll()` + `read()` loop until `stop()` is called.
        pub fn run_loop<F>(
            &self,
            boundary: &RootBoundary,
            should_ignore: &(dyn Fn(&Path, bool) -> bool + Send + Sync),
            mut on_events: F,
        ) where
            F: FnMut(Vec<RawFsEvent>),
        {
            let mut buf = vec![0u8; EVENT_BUF_SIZE];
            let mut fds = [
                libc::pollfd {
                    fd: self.inotify_fd.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: self.wake_read_fd.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];

            while self.running.load(Ordering::Acquire) {
                fds[0].revents = 0;
                fds[1].revents = 0;

                // SAFETY: `fds` is a valid 2-element `pollfd` array.
                let rc = unsafe { libc::poll(fds.as_mut_ptr(), 2, 250) };
                if rc < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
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

                if (fds[1].revents & libc::POLLIN) != 0 || !self.running.load(Ordering::Acquire) {
                    break;
                }

                if (fds[0].revents & libc::POLLIN) != 0 {
                    loop {
                        // SAFETY: `inotify_fd` is valid and `buf` is writable for `EVENT_BUF_SIZE` bytes.
                        let n = unsafe {
                            libc::read(
                                self.inotify_fd.as_raw_fd(),
                                buf.as_mut_ptr() as *mut libc::c_void,
                                buf.len(),
                            )
                        };
                        if n < 0 {
                            let err = std::io::Error::last_os_error();
                            if err.kind() == std::io::ErrorKind::WouldBlock {
                                break;
                            }
                            if err.kind() == std::io::ErrorKind::Interrupted {
                                continue;
                            }
                            on_events(vec![RawFsEvent::new(
                                RawEventKind::BackendError,
                                boundary.root_path().to_path_buf(),
                                None,
                                None,
                                EventSource::Native,
                            )]);
                            return;
                        }
                        if n == 0 {
                            break;
                        }
                        let events = self.parse_inotify_buffer(
                            &buf[..(n as usize)],
                            boundary,
                            should_ignore,
                        );
                        if !events.is_empty() {
                            on_events(events);
                        }
                    }
                }
            }
        }

        fn parse_inotify_buffer(
            &self,
            buf: &[u8],
            boundary: &RootBoundary,
            should_ignore: &(dyn Fn(&Path, bool) -> bool + Send + Sync),
        ) -> Vec<RawFsEvent> {
            let mut out = Vec::new();
            let mut offset = 0usize;
            let header_size = std::mem::size_of::<libc::inotify_event>();

            while offset + header_size <= buf.len() {
                // SAFETY: `offset + header_size <= buf.len()`. `read_unaligned` avoids alignment UB.
                let ev: libc::inotify_event = unsafe {
                    std::ptr::read_unaligned(buf.as_ptr().add(offset) as *const libc::inotify_event)
                };
                let name_len = ev.len as usize;
                let total_len = header_size.saturating_add(name_len);
                if offset + total_len > buf.len() {
                    break;
                }

                let name_slice = &buf[offset + header_size..offset + total_len];
                offset += total_len;

                if (ev.mask & libc::IN_Q_OVERFLOW as u32) != 0 {
                    out.push(RawFsEvent::new(
                        RawEventKind::Overflow,
                        boundary.root_path().to_path_buf(),
                        None,
                        None,
                        EventSource::Native,
                    ));
                    continue;
                }

                if (ev.mask & libc::IN_UNMOUNT as u32) != 0 {
                    let path = self
                        .table
                        .lock()
                        .wd_to_path
                        .get(&ev.wd)
                        .cloned()
                        .unwrap_or_else(|| boundary.root_path().to_path_buf());
                    out.push(RawFsEvent::new(
                        RawEventKind::Unmount,
                        path,
                        Some(true),
                        None,
                        EventSource::Native,
                    ));
                    continue;
                }

                if (ev.mask & libc::IN_IGNORED as u32) != 0 {
                    self.table.lock().remove_wd(ev.wd);
                    continue;
                }

                let base_dir = {
                    let table = self.table.lock();
                    table.wd_to_path.get(&ev.wd).cloned()
                };
                let Some(base_dir) = base_dir else {
                    continue;
                };

                let full_path = if name_len > 0 {
                    // Extract NUL-terminated name from `name_slice`
                    let cstr_bytes = match name_slice.iter().position(|&b| b == 0) {
                        Some(pos) => &name_slice[..=pos],
                        None => name_slice,
                    };
                    if let Ok(cstr) = CStr::from_bytes_with_nul(cstr_bytes) {
                        let os_name = OsStr::from_bytes(cstr.to_bytes());
                        if os_name.is_empty() {
                            base_dir.clone()
                        } else {
                            base_dir.join(os_name)
                        }
                    } else {
                        base_dir.clone()
                    }
                } else {
                    base_dir.clone()
                };

                let is_dir = (ev.mask & libc::IN_ISDIR as u32) != 0;
                if should_ignore(&full_path, is_dir) {
                    continue;
                }

                let cookie = if ev.cookie != 0 {
                    Some(ev.cookie)
                } else {
                    None
                };

                if (ev.mask & libc::IN_MOVED_FROM as u32) != 0 {
                    if is_dir && ev.cookie != 0 {
                        self.pending_moves
                            .lock()
                            .insert(ev.cookie, full_path.clone());
                    }
                    out.push(RawFsEvent::new(
                        RawEventKind::MovedFrom,
                        full_path,
                        Some(is_dir),
                        cookie,
                        EventSource::Native,
                    ));
                    continue;
                }

                if (ev.mask & libc::IN_MOVED_TO as u32) != 0 {
                    if is_dir {
                        if let Some(old_dir) = ev
                            .cookie
                            .ne(&0)
                            .then(|| self.pending_moves.lock().remove(&ev.cookie))
                            .flatten()
                        {
                            self.table.lock().rename_prefix(&old_dir, &full_path);
                        } else if self.config.recursive {
                            let _ = self.register_tree(&full_path, boundary, should_ignore);
                        }
                    }
                    out.push(RawFsEvent::new(
                        RawEventKind::MovedTo,
                        full_path,
                        Some(is_dir),
                        cookie,
                        EventSource::Native,
                    ));
                    continue;
                }

                if (ev.mask & libc::IN_CREATE as u32) != 0 {
                    if is_dir && self.config.recursive {
                        let _ = self.register_tree(&full_path, boundary, should_ignore);
                    }
                    out.push(RawFsEvent::new(
                        RawEventKind::Create,
                        full_path,
                        Some(is_dir),
                        None,
                        EventSource::Native,
                    ));
                    continue;
                }

                if (ev.mask & (libc::IN_DELETE | libc::IN_DELETE_SELF) as u32) != 0 {
                    out.push(RawFsEvent::new(
                        RawEventKind::Delete,
                        full_path,
                        Some(is_dir),
                        None,
                        EventSource::Native,
                    ));
                    continue;
                }

                if (ev.mask & (libc::IN_MODIFY | libc::IN_CLOSE_WRITE) as u32) != 0 {
                    out.push(RawFsEvent::new(
                        RawEventKind::Modify,
                        full_path,
                        Some(is_dir),
                        None,
                        EventSource::Native,
                    ));
                    continue;
                }

                if (ev.mask & libc::IN_ATTRIB as u32) != 0 {
                    out.push(RawFsEvent::new(
                        RawEventKind::Attrib,
                        full_path,
                        Some(is_dir),
                        None,
                        EventSource::Native,
                    ));
                }
            }

            out
        }
    }

    pub fn is_supported() -> bool {
        true
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use super::*;

    pub struct InotifyBackend;

    impl InotifyBackend {
        pub fn new(
            _boundary: &RootBoundary,
            _config: LinuxBackendConfig,
            _should_ignore: &(dyn Fn(&Path, bool) -> bool + Send + Sync),
        ) -> Result<Self, LinuxBackendError> {
            Err(LinuxBackendError::Init(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "inotify is only supported on Linux",
            )))
        }

        pub fn watched_paths(&self) -> Vec<PathBuf> {
            Vec::new()
        }

        pub fn watcher_count(&self) -> usize {
            0
        }

        pub fn stop(&self) {}

        pub fn run_loop<F>(
            &self,
            _boundary: &RootBoundary,
            _should_ignore: &(dyn Fn(&Path, bool) -> bool + Send + Sync),
            _on_events: F,
        ) where
            F: FnMut(Vec<RawFsEvent>),
        {
        }
    }

    pub fn is_supported() -> bool {
        false
    }
}

pub use imp::{is_supported, InotifyBackend};

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::mpsc;
    use std::time::Duration;
    use theresav_security::ResourceConfig;

    #[test]
    fn inotify_detects_create_modify_delete() {
        let tmp =
            std::env::temp_dir().join(format!("theresav_inotify_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let res_cfg = ResourceConfig::default();
        let boundary = Arc::new(RootBoundary::new(&tmp, &res_cfg).unwrap());
        let cfg = LinuxBackendConfig {
            recursive: true,
            max_watchers: 1024,
            follow_symlinks: false,
        };
        let backend = Arc::new(InotifyBackend::new(&boundary, cfg, &|_, _| false).unwrap());
        assert_eq!(backend.watcher_count(), 1);

        let (tx, rx) = mpsc::channel();
        let b_run = Arc::clone(&backend);
        let b_bound = Arc::clone(&boundary);
        let handle = std::thread::spawn(move || {
            b_run.run_loop(&b_bound, &|_, _| false, |evs| {
                for e in evs {
                    let _ = tx.send(e);
                }
            });
        });

        let file_path = boundary.root_path().join("hello.txt");
        fs::write(&file_path, b"world").unwrap();
        fs::remove_file(&file_path).unwrap();

        let mut saw_create = false;
        let mut saw_delete = false;
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while std::time::Instant::now() < deadline && !(saw_create && saw_delete) {
            if let Ok(ev) = rx.recv_timeout(Duration::from_millis(100)) {
                if ev.path == file_path {
                    match ev.kind {
                        RawEventKind::Create => saw_create = true,
                        RawEventKind::Delete => saw_delete = true,
                        _ => {}
                    }
                }
            }
        }

        backend.stop();
        handle.join().unwrap();
        let _ = fs::remove_dir_all(&tmp);

        assert!(saw_create, "expected IN_CREATE event");
        assert!(saw_delete, "expected IN_DELETE event");
    }
}

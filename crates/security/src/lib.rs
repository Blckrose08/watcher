//! Security layer for Theresav Watcher.
//!
//! Enforces:
//! - Path normalization and traversal prevention
//! - Root directory boundary containment
//! - Symlink opt-in, loop detection, and escape prevention
//! - TOCTOU-mitigated directory/file opening (`openat2` with `RESOLVE_BENEATH` on Linux,
//!   component-wise `openat` + `O_NOFOLLOW` fallback)
//! - Mount-point boundary checks
//! - Resource limit configuration and validation

use std::collections::HashSet;
use std::fs::{self, Metadata};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
#[cfg(unix)]
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};

pub const DEFAULT_MAX_WATCHERS: usize = 1_024;
pub const DEFAULT_EVENT_QUEUE_CAPACITY: usize = 10_000;
pub const DEFAULT_MAX_CONCURRENT_SCANS: usize = 16;
pub const DEFAULT_DEBOUNCE_MS: u64 = 50;
pub const DEFAULT_STABILITY_THRESHOLD_MS: u64 = 200;
pub const DEFAULT_MIN_POLLING_INTERVAL_MS: u64 = 500;
pub const DEFAULT_MAX_PENDING_EVENTS: usize = 10_000;
pub const DEFAULT_MAX_PATH_BYTES: usize = 4_096;
pub const DEFAULT_MAX_SYMLINK_DEPTH: usize = 16;

/// Validated resource and security limits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceConfig {
    pub max_watchers: usize,
    pub event_queue_capacity: usize,
    pub max_concurrent_scans: usize,
    pub debounce_ms: u64,
    pub stability_threshold_ms: u64,
    pub min_polling_interval_ms: u64,
    pub max_pending_events: usize,
    pub max_path_bytes: usize,
    pub max_symlink_depth: usize,
    pub follow_symlinks: bool,
    pub allow_mount_crossing: bool,
}

impl Default for ResourceConfig {
    fn default() -> Self {
        Self {
            max_watchers: DEFAULT_MAX_WATCHERS,
            event_queue_capacity: DEFAULT_EVENT_QUEUE_CAPACITY,
            max_concurrent_scans: DEFAULT_MAX_CONCURRENT_SCANS,
            debounce_ms: DEFAULT_DEBOUNCE_MS,
            stability_threshold_ms: DEFAULT_STABILITY_THRESHOLD_MS,
            min_polling_interval_ms: DEFAULT_MIN_POLLING_INTERVAL_MS,
            max_pending_events: DEFAULT_MAX_PENDING_EVENTS,
            max_path_bytes: DEFAULT_MAX_PATH_BYTES,
            max_symlink_depth: DEFAULT_MAX_SYMLINK_DEPTH,
            follow_symlinks: false,
            allow_mount_crossing: false,
        }
    }
}

impl ResourceConfig {
    /// Validates all configuration bounds to prevent resource exhaustion or invalid values.
    pub fn validate(&self) -> Result<(), SecurityError> {
        if self.max_watchers == 0 || self.max_watchers > 1_000_000 {
            return Err(SecurityError::InvalidConfig(
                "max_watchers must be between 1 and 1,000,000".into(),
            ));
        }
        if self.event_queue_capacity == 0 || self.event_queue_capacity > 1_000_000 {
            return Err(SecurityError::InvalidConfig(
                "event_queue_capacity must be between 1 and 1,000,000".into(),
            ));
        }
        if self.max_concurrent_scans == 0 || self.max_concurrent_scans > 256 {
            return Err(SecurityError::InvalidConfig(
                "max_concurrent_scans must be between 1 and 256".into(),
            ));
        }
        if self.debounce_ms > 60_000 {
            return Err(SecurityError::InvalidConfig(
                "debounce_ms must not exceed 60,000 ms".into(),
            ));
        }
        if self.stability_threshold_ms > 60_000 {
            return Err(SecurityError::InvalidConfig(
                "stability_threshold_ms must not exceed 60,000 ms".into(),
            ));
        }
        if self.min_polling_interval_ms < 50 || self.min_polling_interval_ms > 3_600_000 {
            return Err(SecurityError::InvalidConfig(
                "min_polling_interval_ms must be between 50 and 3,600,000 ms".into(),
            ));
        }
        if self.max_pending_events == 0 || self.max_pending_events > 1_000_000 {
            return Err(SecurityError::InvalidConfig(
                "max_pending_events must be between 1 and 1,000,000".into(),
            ));
        }
        if self.max_path_bytes < 64 || self.max_path_bytes > 65_536 {
            return Err(SecurityError::InvalidConfig(
                "max_path_bytes must be between 64 and 65,536".into(),
            ));
        }
        if self.max_symlink_depth > 64 {
            return Err(SecurityError::InvalidConfig(
                "max_symlink_depth must not exceed 64".into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Error)]
pub enum SecurityError {
    #[error("invalid configuration: {0}")]
    InvalidConfig(String),
    #[error("path is empty or invalid")]
    InvalidPath,
    #[error("path contains NUL byte")]
    NullByte,
    #[error("path exceeds configured limit of {limit} bytes")]
    PathTooLong { limit: usize },
    #[error("path traversal attempt detected: {0}")]
    PathTraversal(PathBuf),
    #[error("path escapes watched root boundary: {0}")]
    OutsideRoot(PathBuf),
    #[error("symlink blocked by security policy: {0}")]
    SymlinkBlocked(PathBuf),
    #[error("symlink loop detected at: {0}")]
    SymlinkLoop(PathBuf),
    #[error("mount point boundary crossed at: {0}")]
    MountBoundaryCrossed(PathBuf),
    #[error("permission denied: {0}")]
    PermissionDenied(PathBuf),
    #[error("root path does not exist or is not accessible: {0}")]
    InvalidRoot(String),
    #[error("I/O error during security check: {0}")]
    Io(#[from] std::io::Error),
}

/// Device + inode identifier used to detect symlink loops and mount boundaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileIdentity {
    pub dev: u64,
    pub ino: u64,
}

impl FileIdentity {
    pub fn from_metadata(meta: &Metadata) -> Option<Self> {
        #[cfg(unix)]
        {
            Some(Self {
                dev: meta.dev(),
                ino: meta.ino(),
            })
        }
        #[cfg(not(unix))]
        {
            let _ = meta;
            None
        }
    }
}

/// Tracks visited directory identities during a traversal to prevent symlink loops.
#[derive(Debug, Default)]
pub struct SymlinkLoopGuard {
    visited: HashSet<FileIdentity>,
    max_depth: usize,
}

impl SymlinkLoopGuard {
    pub fn new(max_depth: usize) -> Self {
        Self {
            visited: HashSet::new(),
            max_depth,
        }
    }

    /// Registers a directory identity. Returns `Err(SymlinkLoop)` if already visited.
    pub fn enter(
        &mut self,
        path: &Path,
        meta: &Metadata,
        depth: usize,
    ) -> Result<(), SecurityError> {
        if depth > self.max_depth {
            return Err(SecurityError::SymlinkLoop(path.to_path_buf()));
        }
        if let Some(id) = FileIdentity::from_metadata(meta) {
            if !self.visited.insert(id) {
                return Err(SecurityError::SymlinkLoop(path.to_path_buf()));
            }
        }
        Ok(())
    }
}

/// Anchored root directory boundary with TOCTOU-mitigated validation.
pub struct RootBoundary {
    root_path: PathBuf,
    root_dev: Option<u64>,
    follow_symlinks: bool,
    allow_mount_crossing: bool,
    max_path_bytes: usize,
    #[cfg(unix)]
    root_fd: Option<OwnedFd>,
}

impl std::fmt::Debug for RootBoundary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RootBoundary")
            .field("root_path", &self.root_path)
            .field("root_dev", &self.root_dev)
            .field("follow_symlinks", &self.follow_symlinks)
            .field("allow_mount_crossing", &self.allow_mount_crossing)
            .finish()
    }
}

impl RootBoundary {
    /// Creates a new `RootBoundary` anchored to `root`.
    /// Validates that `root` exists, is not a NUL-containing path, and captures a root FD on Unix.
    pub fn new(root: impl AsRef<Path>, config: &ResourceConfig) -> Result<Self, SecurityError> {
        config.validate()?;
        let raw_root = root.as_ref();
        check_path_basics(raw_root, config.max_path_bytes)?;

        let symlink_meta = fs::symlink_metadata(raw_root).map_err(|e| {
            if e.kind() == std::io::ErrorKind::PermissionDenied {
                SecurityError::PermissionDenied(raw_root.to_path_buf())
            } else {
                SecurityError::InvalidRoot(format!("{}: {e}", raw_root.display()))
            }
        })?;

        if symlink_meta.file_type().is_symlink() && !config.follow_symlinks {
            return Err(SecurityError::SymlinkBlocked(raw_root.to_path_buf()));
        }

        let canonical = fs::canonicalize(raw_root)
            .map_err(|e| SecurityError::InvalidRoot(format!("{}: {e}", raw_root.display())))?;
        // Windows canonicalize returns a verbatim \?\ path; strip it so
        // event paths match the paths callers passed in.
        #[cfg(windows)]
        let canonical = {
            let text = canonical.to_string_lossy();
            let bs = char::from(92u8);
            match text.strip_prefix(&format!("{bs}{bs}?{bs}")) {
                Some(stripped) => PathBuf::from(stripped),
                None => canonical,
            }
        };
        let meta = fs::metadata(&canonical)?;
        let root_dev = FileIdentity::from_metadata(&meta).map(|id| id.dev);

        #[cfg(unix)]
        let root_fd = open_dir_fd(&canonical, config.follow_symlinks)?;

        Ok(Self {
            root_path: canonical,
            root_dev,
            follow_symlinks: config.follow_symlinks,
            allow_mount_crossing: config.allow_mount_crossing,
            max_path_bytes: config.max_path_bytes,
            #[cfg(unix)]
            root_fd: Some(root_fd),
        })
    }

    pub fn root_path(&self) -> &Path {
        &self.root_path
    }

    pub fn follow_symlinks(&self) -> bool {
        self.follow_symlinks
    }

    pub fn allow_mount_crossing(&self) -> bool {
        self.allow_mount_crossing
    }

    /// Validates that `candidate` is lexically and structurally within `root_path`.
    /// Does not follow symlinks unless `follow_symlinks` is enabled.
    pub fn validate_path(&self, candidate: &Path) -> Result<PathBuf, SecurityError> {
        check_path_basics(candidate, self.max_path_bytes)?;

        let joined = if candidate.is_absolute() {
            normalize_lexical(candidate)?
        } else {
            normalize_lexical(&self.root_path.join(candidate))?
        };

        if !joined.starts_with(&self.root_path) {
            return Err(SecurityError::OutsideRoot(candidate.to_path_buf()));
        }

        Ok(joined)
    }

    /// Safely checks metadata for `candidate` relative to or inside `root_path`
    /// using TOCTOU-mitigated FD traversal on Unix when the path exists.
    pub fn safe_symlink_metadata(&self, candidate: &Path) -> Result<Metadata, SecurityError> {
        let normalized = self.validate_path(candidate)?;
        let rel = normalized
            .strip_prefix(&self.root_path)
            .map_err(|_| SecurityError::OutsideRoot(candidate.to_path_buf()))?;

        #[cfg(unix)]
        if let Some(ref root_fd) = self.root_fd {
            return self.stat_beneath_unix(root_fd, rel, &normalized);
        }

        // Non-Unix fallback
        let meta = fs::symlink_metadata(&normalized).map_err(|e| map_io_err(e, &normalized))?;
        if meta.file_type().is_symlink() && !self.follow_symlinks {
            return Err(SecurityError::SymlinkBlocked(normalized));
        }
        Ok(meta)
    }

    /// Validates an existing directory entry (from `read_dir` or backend event) against
    /// symlink policy and mount boundaries.
    pub fn check_entry_metadata(&self, path: &Path, meta: &Metadata) -> Result<(), SecurityError> {
        if meta.file_type().is_symlink() && !self.follow_symlinks {
            return Err(SecurityError::SymlinkBlocked(path.to_path_buf()));
        }
        if !self.allow_mount_crossing {
            if let (Some(root_dev), Some(id)) = (self.root_dev, FileIdentity::from_metadata(meta)) {
                if id.dev != root_dev {
                    return Err(SecurityError::MountBoundaryCrossed(path.to_path_buf()));
                }
            }
        }
        Ok(())
    }

    #[cfg(unix)]
    fn stat_beneath_unix(
        &self,
        root_fd: &OwnedFd,
        rel: &Path,
        full_path: &Path,
    ) -> Result<Metadata, SecurityError> {
        if rel.as_os_str().is_empty() {
            let meta = fs::symlink_metadata(&self.root_path)
                .map_err(|e| map_io_err(e, &self.root_path))?;
            return Ok(meta);
        }

        // On Linux, attempt openat2 with RESOLVE_BENEATH first.
        #[cfg(target_os = "linux")]
        {
            match openat2_beneath(
                root_fd.as_raw_fd(),
                rel,
                self.follow_symlinks,
                self.allow_mount_crossing,
            ) {
                Ok(fd) => {
                    let meta = fstat_fd(fd.as_raw_fd()).map_err(|e| map_io_err(e, full_path))?;
                    return Ok(meta);
                }
                Err(OpenAt2Result::Unsupported) => {
                    // Fall through to component-by-component openat fallback.
                }
                Err(OpenAt2Result::Security(err)) => return Err(err),
                Err(OpenAt2Result::Io(e)) => return Err(map_io_err(e, full_path)),
            }
        }

        // Portable Unix fallback: walk components using openat with O_NOFOLLOW.
        let mut cur_fd: Option<OwnedFd> = None;
        let components: Vec<_> = rel.components().collect();
        for (idx, comp) in components.iter().enumerate() {
            let name = match comp {
                Component::Normal(s) => s,
                Component::CurDir => continue,
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(SecurityError::PathTraversal(full_path.to_path_buf()));
                }
            };
            let is_last = idx + 1 == components.len();
            let base_fd = cur_fd
                .as_ref()
                .map(|f| f.as_raw_fd())
                .unwrap_or(root_fd.as_raw_fd());

            let c_name = os_str_to_cstring(name)?;
            let mut flags = libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW;
            if !is_last {
                flags |= libc::O_DIRECTORY;
            }
            // SAFETY: `base_fd` is an open directory FD owned by this scope or `self`,
            // `c_name` is a valid NUL-terminated C string.
            let next_raw = unsafe { libc::openat(base_fd, c_name.as_ptr(), flags) };
            if next_raw < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ELOOP) {
                    if !self.follow_symlinks {
                        return Err(SecurityError::SymlinkBlocked(full_path.to_path_buf()));
                    }
                    // If symlinks are explicitly allowed, resolve via canonicalize and verify containment.
                    let resolved =
                        fs::canonicalize(full_path).map_err(|e| map_io_err(e, full_path))?;
                    if !resolved.starts_with(&self.root_path) {
                        return Err(SecurityError::OutsideRoot(full_path.to_path_buf()));
                    }
                    return fs::metadata(&resolved).map_err(|e| map_io_err(e, full_path));
                }
                return Err(map_io_err(err, full_path));
            }
            // SAFETY: `next_raw` was just returned as a valid owned file descriptor by `openat`.
            let owned = unsafe { OwnedFd::from_raw_fd(next_raw) };
            if !self.allow_mount_crossing {
                let meta = fstat_fd(owned.as_raw_fd()).map_err(|e| map_io_err(e, full_path))?;
                if let (Some(root_dev), Some(id)) =
                    (self.root_dev, FileIdentity::from_metadata(&meta))
                {
                    if id.dev != root_dev {
                        return Err(SecurityError::MountBoundaryCrossed(full_path.to_path_buf()));
                    }
                }
                if is_last {
                    return Ok(meta);
                }
            } else if is_last {
                return fstat_fd(owned.as_raw_fd()).map_err(|e| map_io_err(e, full_path));
            }
            cur_fd = Some(owned);
        }

        fs::symlink_metadata(&self.root_path).map_err(|e| map_io_err(e, &self.root_path))
    }
}

/// Lexically normalizes a path without filesystem I/O.
/// Rejects `..` components that would escape the root.
pub fn normalize_lexical(path: &Path) -> Result<PathBuf, SecurityError> {
    let mut out = PathBuf::new();
    let mut has_root = false;

    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => {
                has_root = true;
                out.push(Component::RootDir.as_os_str());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() || (has_root && out.as_os_str() == "/") {
                    return Err(SecurityError::PathTraversal(path.to_path_buf()));
                }
            }
            Component::Normal(seg) => out.push(seg),
        }
    }

    Ok(out)
}

/// Validates basic path properties: non-empty, length limit, no NUL bytes.
pub fn check_path_basics(path: &Path, max_path_bytes: usize) -> Result<(), SecurityError> {
    let raw = path.as_os_str();
    if raw.is_empty() {
        return Err(SecurityError::InvalidPath);
    }
    let bytes = raw.as_encoded_bytes();
    if bytes.len() > max_path_bytes {
        return Err(SecurityError::PathTooLong {
            limit: max_path_bytes,
        });
    }
    if bytes.contains(&0) {
        return Err(SecurityError::NullByte);
    }
    Ok(())
}

fn map_io_err(err: std::io::Error, path: &Path) -> SecurityError {
    if err.kind() == std::io::ErrorKind::PermissionDenied {
        SecurityError::PermissionDenied(path.to_path_buf())
    } else {
        SecurityError::Io(err)
    }
}

#[cfg(unix)]
fn os_str_to_cstring(s: &std::ffi::OsStr) -> Result<std::ffi::CString, SecurityError> {
    use std::os::unix::ffi::OsStrExt;
    std::ffi::CString::new(s.as_bytes()).map_err(|_| SecurityError::NullByte)
}

#[cfg(unix)]
fn open_dir_fd(path: &Path, follow_symlinks: bool) -> Result<OwnedFd, SecurityError> {
    let c_path = os_str_to_cstring(path.as_os_str())?;
    let mut flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
    if !follow_symlinks {
        flags |= libc::O_NOFOLLOW;
    }
    // SAFETY: `c_path` is a valid NUL-terminated C string.
    let fd = unsafe { libc::open(c_path.as_ptr(), flags) };
    if fd < 0 {
        return Err(map_io_err(std::io::Error::last_os_error(), path));
    }
    // SAFETY: `fd` is a newly opened valid file descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

#[cfg(unix)]
fn fstat_fd(fd: std::os::unix::io::RawFd) -> std::io::Result<Metadata> {
    // Borrow fd without taking ownership using ManuallyDrop<File>.
    // SAFETY: `fd` is an open, valid file descriptor for the duration of this call;
    // `ManuallyDrop` ensures `File::drop` does not close it.
    let file = unsafe { std::mem::ManuallyDrop::new(fs::File::from_raw_fd(fd)) };
    file.metadata()
}

#[cfg(target_os = "linux")]
enum OpenAt2Result {
    Unsupported,
    Security(SecurityError),
    Io(std::io::Error),
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

#[cfg(target_os = "linux")]
const RESOLVE_NO_XDEV: u64 = 0x01;
#[cfg(target_os = "linux")]
const RESOLVE_NO_SYMLINKS: u64 = 0x04;
#[cfg(target_os = "linux")]
const RESOLVE_BENEATH: u64 = 0x08;

#[cfg(target_os = "linux")]
fn openat2_beneath(
    dirfd: std::os::unix::io::RawFd,
    rel: &Path,
    follow_symlinks: bool,
    allow_mount_crossing: bool,
) -> Result<OwnedFd, OpenAt2Result> {
    let c_rel = match os_str_to_cstring(rel.as_os_str()) {
        Ok(c) => c,
        Err(e) => return Err(OpenAt2Result::Security(e)),
    };

    let mut resolve = RESOLVE_BENEATH;
    if !follow_symlinks {
        resolve |= RESOLVE_NO_SYMLINKS;
    }
    if !allow_mount_crossing {
        resolve |= RESOLVE_NO_XDEV;
    }

    let how = OpenHow {
        flags: (libc::O_RDONLY | libc::O_CLOEXEC) as u64,
        mode: 0,
        resolve,
    };

    // SAFETY: `SYS_openat2` takes `(dirfd, pathname, &how, sizeof(how))`.
    // `c_rel` is a valid NUL-terminated string and `how` is a `#[repr(C)]` `open_how` struct.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dirfd,
            c_rel.as_ptr(),
            &how as *const OpenHow,
            std::mem::size_of::<OpenHow>(),
        )
    };

    if rc < 0 {
        let err = std::io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::ENOSYS) => Err(OpenAt2Result::Unsupported),
            Some(libc::EXDEV) => Err(OpenAt2Result::Security(SecurityError::OutsideRoot(
                rel.to_path_buf(),
            ))),
            Some(libc::ELOOP) => Err(OpenAt2Result::Security(SecurityError::SymlinkBlocked(
                rel.to_path_buf(),
            ))),
            _ => Err(OpenAt2Result::Io(err)),
        }
    } else {
        // SAFETY: `rc` is a valid non-negative file descriptor returned by `openat2`.
        Ok(unsafe { OwnedFd::from_raw_fd(rc as std::os::unix::io::RawFd) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resource_config_defaults_and_validation() {
        let cfg = ResourceConfig::default();
        assert_eq!(cfg.max_watchers, 1024);
        assert_eq!(cfg.event_queue_capacity, 10_000);
        assert_eq!(cfg.max_concurrent_scans, 16);
        assert_eq!(cfg.debounce_ms, 50);
        assert_eq!(cfg.stability_threshold_ms, 200);
        assert_eq!(cfg.min_polling_interval_ms, 500);
        assert_eq!(cfg.max_pending_events, 10_000);
        assert!(!cfg.follow_symlinks);
        assert!(cfg.validate().is_ok());

        let mut bad = cfg.clone();
        bad.max_watchers = 0;
        assert!(bad.validate().is_err());

        let mut bad_poll = cfg;
        bad_poll.min_polling_interval_ms = 10;
        assert!(bad_poll.validate().is_err());
    }

    #[test]
    fn lexical_traversal_rejected() {
        assert!(normalize_lexical(Path::new("/a/b/../../..")).is_err());
        assert_eq!(
            normalize_lexical(Path::new("/a/b/../c")).unwrap(),
            PathBuf::from("/a/c")
        );
    }

    #[test]
    fn root_boundary_blocks_escape_and_symlinks() {
        let tmp = std::env::temp_dir().join(format!("theresav_sec_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("sub")).unwrap();
        fs::write(tmp.join("sub/file.txt"), b"hello").unwrap();

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/etc/passwd", tmp.join("sub/evil_link")).unwrap();
        }

        let cfg = ResourceConfig::default();
        let boundary = RootBoundary::new(&tmp, &cfg).unwrap();

        assert!(boundary.validate_path(Path::new("../etc/passwd")).is_err());
        assert!(boundary.validate_path(Path::new("sub/file.txt")).is_ok());
        assert!(boundary
            .safe_symlink_metadata(Path::new("sub/file.txt"))
            .is_ok());

        #[cfg(unix)]
        {
            let res = boundary.safe_symlink_metadata(Path::new("sub/evil_link"));
            assert!(
                matches!(
                    res,
                    Err(SecurityError::SymlinkBlocked(_)) | Err(SecurityError::OutsideRoot(_))
                ),
                "expected symlink or outside-root block, got {res:?}"
            );
        }

        let _ = fs::remove_dir_all(&tmp);
    }
}

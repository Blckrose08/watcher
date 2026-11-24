# Security Policy

## Security Architecture

Theresav Watcher enforces security inside the Rust core engine (`crates/security`):

1. **Path Security**: Lexical normalization rejects `..` traversal escaping the watched root, NUL bytes, empty paths, and paths exceeding `maxPathBytes`.
2. **Symlink Protection**: Symlinks are **not** followed by default (`followSymlinks: false`). When explicitly enabled, a `(dev, ino)` loop guard prevents infinite cycles and targets resolving outside the watched root are rejected.
3. **TOCTOU Mitigation**: On Linux, path validation uses `openat2` with `RESOLVE_BENEATH` (plus `RESOLVE_NO_SYMLINKS` and `RESOLVE_NO_XDEV`), falling back to component-by-component `openat(..., O_NOFOLLOW | O_CLOEXEC)` on older kernels and non-Linux Unix systems.
4. **Permission Boundaries**: Never elevates privileges, never modifies file permissions, and handles `PermissionDenied` gracefully.
5. **Resource Limits**: Enforces bounded event queues (`eventQueueCapacity: 10,000`), bounded watcher counts (`maxWatchers: 1,024`), bounded concurrent scans (`maxConcurrentScans: 16`), and minimum polling intervals (`minPollingInterval: 500 ms`).
6. **Zero Side Effects**: Never executes detected files, never reads file contents, never modifies/deletes files, and opens no network listeners.

## Reporting a Vulnerability

Please report security vulnerabilities privately via GitHub Security Advisories or by emailing `security@theresav.dev` with reproduction details, affected platform, and impact assessment. Do not open public issues for undisclosed vulnerabilities.

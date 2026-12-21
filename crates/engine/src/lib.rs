//! Event processing engine for Theresav Watcher.
//!
//! Provides:
//! - Fast ignore pattern matching (segment + glob)
//! - Event deduplication & debouncing
//! - Rename correlation (cookie-based and heuristic)
//! - Atomic write detection
//! - Write stability detection (`awaitWriteFinish`)
//! - Bounded pending state to prevent memory exhaustion / event flooding

use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use theresav_events::{EventSource, EventType, RawEventKind, RawFsEvent, WatchEvent};

/// Fast glob & segment ignore matcher.
#[derive(Debug, Clone, Default)]
pub struct IgnoreMatcher {
    patterns: Vec<String>,
}

impl IgnoreMatcher {
    pub fn new(patterns: Vec<String>) -> Self {
        Self { patterns }
    }

    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    pub fn is_ignored(&self, path: &Path, _is_dir: bool) -> bool {
        if self.patterns.is_empty() {
            return false;
        }
        let path_str = path.to_string_lossy();
        for pat in &self.patterns {
            if pat.is_empty() {
                continue;
            }
            // Fast path: plain segment name (e.g., "node_modules", ".git", "dist")
            if !pat.contains('/') && !pat.contains('\\') && !pat.contains('*') && !pat.contains('?')
            {
                if path
                    .components()
                    .any(|c| c.as_os_str().to_string_lossy() == *pat)
                {
                    return true;
                }
                continue;
            }
            // Glob matching against full path or file name
            if glob_match(pat, &path_str) {
                return true;
            }
            if let Some(name) = path.file_name().map(|n| n.to_string_lossy()) {
                if glob_match(pat, &name) {
                    return true;
                }
            }
        }
        false
    }
}

/// Simple wildcard matcher supporting `*`, `**`, and `?`.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    glob_match_chars(&p, &t)
}

fn glob_match_chars(p: &[char], t: &[char]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }

    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// Configuration for the event processing engine.
#[derive(Debug, Clone)]
pub struct EngineConfig {
    pub debounce_ms: u64,
    pub atomic: bool,
    pub await_write_finish: bool,
    pub stability_threshold_ms: u64,
    pub max_pending_events: usize,
    pub emit_raw: bool,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            debounce_ms: 50,
            atomic: true,
            await_write_finish: true,
            stability_threshold_ms: 200,
            max_pending_events: 10_000,
            emit_raw: false,
        }
    }
}

#[derive(Debug, Clone)]
struct PendingEntry {
    event_type: EventType,
    source: EventSource,
    is_dir: bool,
    last_seen: Instant,
    first_seen: Instant,
    last_size: Option<u64>,
    stable_since: Instant,
}

#[derive(Debug, Clone)]
struct PendingMove {
    path: PathBuf,
    is_dir: bool,
    source: EventSource,
    timestamp: Instant,
}

/// Output from a processing cycle.
#[derive(Debug, Default)]
pub struct ProcessOutput {
    pub events: Vec<WatchEvent>,
    pub needs_rescan: bool,
    pub overflowed: bool,
    pub backend_error: bool,
}

/// Stateful event processor handling deduplication, debouncing, atomic writes,
/// rename correlation, and write stability.
pub struct EventProcessor {
    config: EngineConfig,
    pending: HashMap<PathBuf, PendingEntry>,
    pending_moves: HashMap<u32, PendingMove>,
    recent_deletes: HashMap<PathBuf, Instant>,
    ready_queue: VecDeque<WatchEvent>,
}

impl EventProcessor {
    pub fn new(config: EngineConfig) -> Self {
        Self {
            config,
            pending: HashMap::new(),
            pending_moves: HashMap::new(),
            recent_deletes: HashMap::new(),
            ready_queue: VecDeque::new(),
        }
    }

    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Ingests a batch of raw filesystem events.
    pub fn ingest(&mut self, raw_events: Vec<RawFsEvent>, now: Instant) -> ProcessOutput {
        let mut out = ProcessOutput::default();

        for raw in raw_events {
            if self.config.emit_raw {
                if let Ok(ev) = WatchEvent::new(
                    EventType::Raw,
                    raw.path.to_string_lossy().into_owned(),
                    raw.source,
                ) {
                    self.ready_queue.push_back(ev);
                }
            }

            match raw.kind {
                RawEventKind::Overflow | RawEventKind::MustScanSubDirs => {
                    out.overflowed = true;
                    out.needs_rescan = true;
                    continue;
                }
                RawEventKind::Unmount => {
                    out.needs_rescan = true;
                    continue;
                }
                RawEventKind::BackendError => {
                    out.backend_error = true;
                    continue;
                }
                _ => {}
            }

            // Enforce bounded pending capacity to prevent memory exhaustion under event flooding.
            if self.pending.len() >= self.config.max_pending_events
                && !self.pending.contains_key(&raw.path)
            {
                out.overflowed = true;
                out.needs_rescan = true;
                continue;
            }

            self.handle_raw_event(raw, now, &mut out);
        }

        self.flush_ready(now, &mut out);
        out
    }

    fn handle_raw_event(&mut self, raw: RawFsEvent, now: Instant, out: &mut ProcessOutput) {
        let is_dir = raw.is_dir.unwrap_or_else(|| raw.path.is_dir());

        // Zero-debounce fast path when write-stability is disabled.
        if self.config.debounce_ms == 0 && !self.config.await_write_finish {
            match raw.kind {
                RawEventKind::Create | RawEventKind::Modify | RawEventKind::Delete => {
                    if !(self.config.atomic && !is_dir && is_temp_artifact(&raw.path)) {
                        let ev_type = match raw.kind {
                            RawEventKind::Create => {
                                if is_dir {
                                    EventType::AddDir
                                } else {
                                    EventType::Add
                                }
                            }
                            RawEventKind::Modify => {
                                if is_dir {
                                    return;
                                } else {
                                    EventType::Change
                                }
                            }
                            RawEventKind::Delete => {
                                if is_dir {
                                    EventType::UnlinkDir
                                } else {
                                    EventType::Unlink
                                }
                            }
                            _ => unreachable!(),
                        };
                        if let Ok(ev) = WatchEvent::new(
                            ev_type,
                            raw.path.to_string_lossy().into_owned(),
                            raw.source,
                        ) {
                            out.events.push(ev);
                        }
                        return;
                    }
                }
                _ => {}
            }
        }

        match raw.kind {
            RawEventKind::MovedFrom => {
                if let Some(cookie) = raw.cookie {
                    self.pending_moves.insert(
                        cookie,
                        PendingMove {
                            path: raw.path,
                            is_dir,
                            source: raw.source,
                            timestamp: now,
                        },
                    );
                } else {
                    self.record_delete(raw.path, is_dir, raw.source, now);
                }
            }
            RawEventKind::MovedTo => {
                if let Some(cookie) = raw.cookie {
                    if let Some(old) = self.pending_moves.remove(&cookie) {
                        // If atomic write from a temp file onto a real target, emit Change/Add on target.
                        if self.config.atomic && !is_dir && is_temp_artifact(&old.path) {
                            let ev_type = if self.recent_deletes.contains_key(&raw.path) {
                                EventType::Change
                            } else {
                                EventType::Add
                            };
                            self.upsert_pending(raw.path, ev_type, false, raw.source, now);
                            return;
                        }
                        self.record_delete(old.path, old.is_dir, old.source, now);
                    }
                }
                let ev_type = if is_dir {
                    EventType::AddDir
                } else if self.config.atomic && self.was_recently_deleted(&raw.path, now) {
                    EventType::Change
                } else {
                    EventType::Add
                };
                self.upsert_pending(raw.path, ev_type, is_dir, raw.source, now);
            }
            RawEventKind::Create => {
                if self.config.atomic && !is_dir && is_temp_artifact(&raw.path) {
                    // Suppress transient temp file creation; if it's renamed to target, MovedTo handles it.
                    return;
                }
                let ev_type = if is_dir {
                    EventType::AddDir
                } else if self.config.atomic && self.was_recently_deleted(&raw.path, now) {
                    EventType::Change
                } else {
                    EventType::Add
                };
                self.upsert_pending(raw.path, ev_type, is_dir, raw.source, now);
            }
            RawEventKind::Modify | RawEventKind::Attrib => {
                if self.config.atomic && !is_dir && is_temp_artifact(&raw.path) {
                    return;
                }
                let ev_type = if is_dir {
                    return; // Directory attrib/mtime noise is ignored unless structural
                } else {
                    EventType::Change
                };
                self.upsert_pending(raw.path, ev_type, false, raw.source, now);
            }
            RawEventKind::Delete => {
                if self.config.atomic && !is_dir && is_temp_artifact(&raw.path) {
                    return;
                }
                self.record_delete(raw.path, is_dir, raw.source, now);
            }
            RawEventKind::Overflow
            | RawEventKind::MustScanSubDirs
            | RawEventKind::Unmount
            | RawEventKind::BackendError => {}
        }
    }

    fn record_delete(&mut self, path: PathBuf, is_dir: bool, source: EventSource, now: Instant) {
        if self.config.atomic && !is_dir {
            self.recent_deletes.insert(path.clone(), now);
        }
        let ev_type = if is_dir {
            EventType::UnlinkDir
        } else {
            EventType::Unlink
        };
        self.upsert_pending(path, ev_type, is_dir, source, now);
    }

    fn was_recently_deleted(&mut self, path: &Path, now: Instant) -> bool {
        if let Some(ts) = self.recent_deletes.get(path).copied() {
            if now.duration_since(ts) <= Duration::from_millis(self.config.debounce_ms.max(100) * 2)
            {
                self.recent_deletes.remove(path);
                return true;
            }
        }
        false
    }

    fn upsert_pending(
        &mut self,
        path: PathBuf,
        new_type: EventType,
        is_dir: bool,
        source: EventSource,
        now: Instant,
    ) {
        let size = if !is_dir && self.config.await_write_finish {
            fs::metadata(&path).ok().map(|m| m.len())
        } else {
            None
        };

        if let Some(entry) = self.pending.get_mut(&path) {
            // Coalesce transitions:
            // Add + Change -> Add
            // Unlink + Add -> Change (atomic replace)
            entry.event_type = match (entry.event_type, new_type) {
                (EventType::Add, EventType::Change) => EventType::Add,
                (EventType::Unlink, EventType::Add) => EventType::Change,
                (EventType::UnlinkDir, EventType::AddDir) => EventType::AddDir,
                _ => new_type,
            };
            entry.last_seen = now;
            entry.source = source;
            if size != entry.last_size {
                entry.last_size = size;
                entry.stable_since = now;
            }
        } else {
            self.pending.insert(
                path,
                PendingEntry {
                    event_type: new_type,
                    source,
                    is_dir,
                    last_seen: now,
                    first_seen: now,
                    last_size: size,
                    stable_since: now,
                },
            );
        }
    }

    /// Returns the duration until the next pending event is eligible to flush,
    /// or `None` if there are no pending events or moves.
    pub fn next_wake_delay(&self, now: Instant) -> Option<Duration> {
        let mut earliest: Option<Duration> = None;
        let debounce = Duration::from_millis(self.config.debounce_ms);
        let stability = Duration::from_millis(self.config.stability_threshold_ms);

        for entry in self.pending.values() {
            let deb_rem = debounce.saturating_sub(now.duration_since(entry.last_seen));
            let stab_rem = if self.config.await_write_finish
                && !entry.is_dir
                && matches!(entry.event_type, EventType::Add | EventType::Change)
            {
                stability.saturating_sub(now.duration_since(entry.stable_since))
            } else {
                Duration::ZERO
            };
            let rem = deb_rem.max(stab_rem);
            earliest = Some(match earliest {
                Some(cur) => cur.min(rem),
                None => rem,
            });
        }

        let move_timeout = Duration::from_millis(100);
        for m in self.pending_moves.values() {
            let rem = move_timeout.saturating_sub(now.duration_since(m.timestamp));
            earliest = Some(match earliest {
                Some(cur) => cur.min(rem),
                None => rem,
            });
        }

        earliest
    }

    /// Flushes any debounced / write-stabilized events whose timers have elapsed.
    pub fn tick(&mut self, now: Instant) -> ProcessOutput {
        let mut out = ProcessOutput::default();
        self.flush_ready(now, &mut out);
        out
    }

    fn flush_ready(&mut self, now: Instant, out: &mut ProcessOutput) {
        // Expire stale unpaired MovedFrom entries after 100ms
        let move_timeout = Duration::from_millis(100);
        let expired_cookies: Vec<u32> = self
            .pending_moves
            .iter()
            .filter(|(_, m)| now.duration_since(m.timestamp) >= move_timeout)
            .map(|(&c, _)| c)
            .collect();
        for c in expired_cookies {
            if let Some(m) = self.pending_moves.remove(&c) {
                self.record_delete(m.path, m.is_dir, m.source, now);
            }
        }

        // Prune old recent_deletes
        let delete_ttl = Duration::from_millis(self.config.debounce_ms.max(100) * 4);
        self.recent_deletes
            .retain(|_, ts| now.duration_since(*ts) <= delete_ttl);

        let debounce = Duration::from_millis(self.config.debounce_ms);
        let stability = Duration::from_millis(self.config.stability_threshold_ms);

        let mut ready_paths = Vec::new();
        for (path, entry) in &mut self.pending {
            if now.duration_since(entry.last_seen) < debounce {
                continue;
            }

            let needs_stability = self.config.await_write_finish
                && !entry.is_dir
                && matches!(entry.event_type, EventType::Add | EventType::Change);

            if needs_stability {
                let current_size = fs::metadata(path).ok().map(|m| m.len());
                if current_size != entry.last_size {
                    entry.last_size = current_size;
                    entry.stable_since = now;
                    continue;
                }
                if now.duration_since(entry.stable_since) < stability {
                    continue;
                }
            }

            ready_paths.push(path.clone());
        }

        // Sort deterministically by (first_seen, path)
        ready_paths.sort_by(|a, b| {
            let ea = &self.pending[a];
            let eb = &self.pending[b];
            ea.first_seen.cmp(&eb.first_seen).then_with(|| a.cmp(b))
        });

        while let Some(ev) = self.ready_queue.pop_front() {
            out.events.push(ev);
        }

        for path in ready_paths {
            if let Some(entry) = self.pending.remove(&path) {
                if let Ok(ev) = WatchEvent::new(
                    entry.event_type,
                    path.to_string_lossy().into_owned(),
                    entry.source,
                ) {
                    out.events.push(ev);
                }
            }
        }
    }
}

fn is_temp_artifact(path: &Path) -> bool {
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

    #[test]
    fn ignore_matcher_handles_segments_and_globs() {
        let m = IgnoreMatcher::new(vec!["node_modules".into(), ".git".into(), "*.log".into()]);
        assert!(m.is_ignored(Path::new("/proj/node_modules/pkg/index.js"), false));
        assert!(m.is_ignored(Path::new("/proj/.git/HEAD"), false));
        assert!(m.is_ignored(Path::new("/proj/app.log"), false));
        assert!(!m.is_ignored(Path::new("/proj/src/index.ts"), false));
    }

    #[test]
    fn atomic_write_via_temp_rename_emits_single_event() {
        let mut proc = EventProcessor::new(EngineConfig {
            debounce_ms: 10,
            atomic: true,
            await_write_finish: false,
            ..Default::default()
        });
        let t0 = Instant::now();
        let tmp_file = PathBuf::from("/proj/file.txt.tmp");
        let target = PathBuf::from("/proj/file.txt");

        proc.ingest(
            vec![
                RawFsEvent::new(
                    RawEventKind::Create,
                    tmp_file.clone(),
                    Some(false),
                    None,
                    EventSource::Native,
                ),
                RawFsEvent::new(
                    RawEventKind::MovedFrom,
                    tmp_file,
                    Some(false),
                    Some(42),
                    EventSource::Native,
                ),
                RawFsEvent::new(
                    RawEventKind::MovedTo,
                    target.clone(),
                    Some(false),
                    Some(42),
                    EventSource::Native,
                ),
            ],
            t0,
        );

        let out = proc.tick(t0 + Duration::from_millis(20));
        assert_eq!(out.events.len(), 1);
        assert_eq!(out.events[0].event_type, EventType::Add);
        assert_eq!(out.events[0].path, "/proj/file.txt");
    }

    #[test]
    fn debounces_repeated_modifies() {
        let mut proc = EventProcessor::new(EngineConfig {
            debounce_ms: 50,
            await_write_finish: false,
            ..Default::default()
        });
        let t0 = Instant::now();
        let p = PathBuf::from("/proj/a.js");
        proc.ingest(
            vec![
                RawFsEvent::new(
                    RawEventKind::Modify,
                    p.clone(),
                    Some(false),
                    None,
                    EventSource::Native,
                ),
                RawFsEvent::new(
                    RawEventKind::Modify,
                    p.clone(),
                    Some(false),
                    None,
                    EventSource::Native,
                ),
            ],
            t0,
        );
        assert!(proc.tick(t0 + Duration::from_millis(20)).events.is_empty());
        let out = proc.tick(t0 + Duration::from_millis(60));
        assert_eq!(out.events.len(), 1);
        assert_eq!(out.events[0].event_type, EventType::Change);
    }
}

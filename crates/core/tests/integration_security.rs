use std::fs;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use theresav_core::{WatchOptions, Watcher};
use theresav_events::EventType;
use theresav_security::{ResourceConfig, RootBoundary, SecurityError};

#[test]
fn polling_fallback_detects_changes() {
    let tmp = std::env::temp_dir().join(format!("theresav_poll_int_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();

    let (tx, rx) = mpsc::channel();
    let opts = WatchOptions {
        use_polling: true,
        min_polling_interval: 50,
        polling_interval: Some(60),
        debounce: 10,
        await_write_finish: false,
        ..Default::default()
    };

    let watcher = Watcher::start(
        vec![&tmp],
        opts,
        Some(move |ev| {
            let _ = tx.send(ev);
        }),
    )
    .unwrap();

    assert_eq!(watcher.get_status().backend, "polling");

    fs::write(tmp.join("polled.txt"), b"abc").unwrap();

    let mut saw_add = false;
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if let Ok(ev) = rx.recv_timeout(Duration::from_millis(50)) {
            if ev.event_type == EventType::Add && ev.path.ends_with("polled.txt") {
                saw_add = true;
                break;
            }
        }
    }

    watcher.close();
    let _ = fs::remove_dir_all(&tmp);
    assert!(saw_add, "expected polling backend to detect polled.txt");
}

#[test]
fn security_symlink_loop_and_escape_blocked() {
    let tmp = std::env::temp_dir().join(format!("theresav_loop_int_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(tmp.join("a")).unwrap();

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(tmp.join("a"), tmp.join("a/self_loop")).unwrap();
    }

    let cfg = ResourceConfig {
        follow_symlinks: false,
        ..Default::default()
    };
    let boundary = RootBoundary::new(&tmp, &cfg).unwrap();

    #[cfg(unix)]
    {
        let res = boundary.safe_symlink_metadata(std::path::Path::new("a/self_loop"));
        assert!(matches!(res, Err(SecurityError::SymlinkBlocked(_))));
    }

    let _ = fs::remove_dir_all(&tmp);
}

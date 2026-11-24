![Theresav Watcher](./assets/banner.svg)

# Theresav Watcher (`@theresav/watcher`)

An independent, high-performance, cross-platform filesystem watching library powered by Rust and Node-API, designed as a secure, memory-efficient alternative to Chokidar and `@parcel/watcher`.

## Key Features

- **Native OS Backends**: `inotify` (Linux), `ReadDirectoryChangesW` (Windows), `FSEvents` (macOS), plus a configurable polling fallback.
- **Security by Default**: Root boundary containment, path traversal prevention, symlink opt-in (`followSymlinks: false` default) with loop detection, mount-point boundary checks, and Linux `openat2(RESOLVE_BENEATH)` TOCTOU mitigation.
- **Event Processing Engine**: Normalization, deduplication, debouncing, atomic write detection, write stability (`awaitWriteFinish`), rename correlation, and bounded queues.
- **Snapshot & Recovery**: Metadata-only filesystem snapshots (never reads file contents) with overflow recovery and reconciliation.
- **Zero Rust Required for Users**: Distributed as prebuilt native `.node` binaries with an ESM JavaScript API and TypeScript declarations for Node.js and Bun.

## Installation

```bash
npm install @theresav/watcher
```

## Quick Start

```js
import { watch } from '@theresav/watcher';

const watcher = await watch('./src', {
  recursive: true,
  ignore: ['node_modules', '.git', 'dist'],
  followSymlinks: false,
  atomic: true,
  awaitWriteFinish: true,
  debounce: 50,
  stabilityThreshold: 200,
  maxWatchers: 1024,
});

watcher.on('add', (event) => console.log('add:', event.path));
watcher.on('change', (event) => console.log('change:', event.path));
watcher.on('unlink', (event) => console.log('unlink:', event.path));
watcher.on('addDir', (event) => console.log('addDir:', event.path));
watcher.on('unlinkDir', (event) => console.log('unlinkDir:', event.path));
watcher.on('error', (error) => console.error('error:', error));

// Later:
await watcher.close();
```

## Documentation

- [API Reference](docs/API.md)
- [Security Model](SECURITY.md)
- [Release & Publishing](docs/RELEASE.md)

## License

MIT

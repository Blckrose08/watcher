# API Reference

## `watch(paths, options?)`

Starts watching one or more directory paths. Returns `Promise<TheresavWatcher>`.

### Options & Defaults

| Option | Type | Default | Description |
| --- | --- | --- | --- |
| `recursive` | `boolean` | `true` | Watch subdirectories recursively |
| `ignore` | `string[]` | `[]` | Segment names or glob patterns to ignore |
| `followSymlinks` | `boolean` | `false` | Follow symlinks (still bounded to root) |
| `allowMountCrossing` | `boolean` | `false` | Allow crossing filesystem mount boundaries |
| `atomic` | `boolean` | `true` | Coalesce editor/tool atomic temp-file writes |
| `awaitWriteFinish` | `boolean` | `true` | Wait for file size stability before emitting `add`/`change` |
| `debounce` | `number` | `50` | Debounce window in ms |
| `stabilityThreshold` | `number` | `200` | Stability window in ms for `awaitWriteFinish` |
| `maxWatchers` | `number` | `1024` | Maximum native directory watches |
| `eventQueueCapacity` | `number` | `10000` | Bounded event queue capacity |
| `maxConcurrentScans` | `number` | `16` | Maximum concurrent snapshot scans |
| `minPollingInterval` | `number` | `500` | Minimum polling interval in ms |
| `usePolling` | `boolean` | `false` | Force polling backend |
| `emitRaw` | `boolean` | `false` | Emit `raw` backend events |

### `TheresavWatcher` Methods

- `on(event, listener)` / `off(event, listener)` / `once(event, listener)`
- `add(path): Promise<void>`
- `unwatch(path): Promise<boolean>`
- `getWatched(): Promise<string[]>`
- `getStatus(): Promise<WatcherStatus>`
- `rescan(): Promise<WatchEvent[]>`
- `close(): Promise<void>`

### Event Schema

```ts
{
  type: 'add' | 'change' | 'unlink' | 'addDir' | 'unlinkDir' | 'ready' | 'raw' | 'error' | 'overflow' | 'rescan' | 'close',
  path: string,
  timestamp: number,
  platform: 'linux' | 'windows' | 'macos' | 'other',
  source: 'native' | 'polling' | 'snapshot' | 'recovery'
}
```

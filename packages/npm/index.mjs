import { loadNativeBinding } from './loader.mjs';

const binding = loadNativeBinding();

const VALID_EVENTS = new Set([
  'add',
  'change',
  'unlink',
  'addDir',
  'unlinkDir',
  'ready',
  'raw',
  'error',
  'overflow',
  'rescan',
  'close',
]);

function normalizePaths(paths) {
  if (typeof paths === 'string') {
    if (paths.length === 0) {
      throw new TypeError('watch() path must be a non-empty string');
    }
    return [paths];
  }
  if (Array.isArray(paths) && paths.length > 0 && paths.every((p) => typeof p === 'string' && p.length > 0)) {
    return [...paths];
  }
  throw new TypeError('watch() paths must be a non-empty string or an array of non-empty strings');
}

function normalizeOptions(options = {}) {
  if (options === null || typeof options !== 'object' || Array.isArray(options)) {
    throw new TypeError('watch() options must be an object');
  }

  const out = {
    recursive: options.recursive ?? true,
    ignore: Array.isArray(options.ignore) ? options.ignore.map(String) : [],
    followSymlinks: Boolean(options.followSymlinks ?? false),
    allowMountCrossing: Boolean(options.allowMountCrossing ?? false),
    atomic: Boolean(options.atomic ?? true),
    awaitWriteFinish: Boolean(options.awaitWriteFinish ?? true),
    debounce: options.debounce ?? 50,
    stabilityThreshold: options.stabilityThreshold ?? 200,
    maxWatchers: options.maxWatchers ?? 1024,
    eventQueueCapacity: options.eventQueueCapacity ?? 10000,
    maxConcurrentScans: options.maxConcurrentScans ?? 16,
    minPollingInterval: options.minPollingInterval ?? 500,
    pollingInterval: options.pollingInterval ?? null,
    usePolling: Boolean(options.usePolling ?? false),
    emitRaw: Boolean(options.emitRaw ?? false),
  };

  return out;
}

export class TheresavWatcher {
  #handle;
  #listeners = new Map();
  #closed = false;

  constructor(paths, options) {
    const normalizedPaths = normalizePaths(paths);
    const normalizedOptions = normalizeOptions(options);

    this.#handle = binding.createWatcher(
      JSON.stringify(normalizedPaths),
      JSON.stringify(normalizedOptions),
      (rawEvent) => {
        let event = rawEvent;
        if (typeof rawEvent === 'string') {
          try {
            event = JSON.parse(rawEvent);
          } catch (err) {
            this.#dispatch('error', err);
            return;
          }
        }
        this.#dispatch(event.type, event);
      }
    );
  }

  #dispatch(eventName, payload) {
    const set = this.#listeners.get(eventName);
    if (!set || set.size === 0) {
      return;
    }
    const payloadArg =
      eventName === 'error' && !(payload instanceof Error)
        ? Object.assign(new Error(payload?.message || 'Watcher error'), payload)
        : payload;

    for (const fn of [...set]) {
      try {
        fn(payloadArg);
      } catch (err) {
        if (eventName !== 'error') {
          this.#dispatch('error', err);
        }
      }
    }
  }

  on(eventName, listener) {
    if (!VALID_EVENTS.has(eventName)) {
      throw new TypeError(`Unsupported event type: ${String(eventName)}`);
    }
    if (typeof listener !== 'function') {
      throw new TypeError('Event listener must be a function');
    }
    let set = this.#listeners.get(eventName);
    if (!set) {
      set = new Set();
      this.#listeners.set(eventName, set);
    }
    set.add(listener);
    return this;
  }

  off(eventName, listener) {
    const set = this.#listeners.get(eventName);
    if (set) {
      set.delete(listener);
    }
    return this;
  }

  once(eventName, listener) {
    const wrapper = (payload) => {
      this.off(eventName, wrapper);
      listener(payload);
    };
    return this.on(eventName, wrapper);
  }

  async add(path) {
    if (this.#closed) throw new Error('Watcher is closed');
    if (typeof path !== 'string' || path.length === 0) {
      throw new TypeError('add() path must be a non-empty string');
    }
    binding.watcherAddPath(this.#handle, path);
  }

  async unwatch(path) {
    if (this.#closed) return false;
    if (typeof path !== 'string' || path.length === 0) {
      throw new TypeError('unwatch() path must be a non-empty string');
    }
    return binding.watcherUnwatch(this.#handle, path);
  }

  async getWatched() {
    if (this.#closed) return [];
    return JSON.parse(binding.watcherGetWatched(this.#handle));
  }

  async getStatus() {
    return JSON.parse(binding.watcherGetStatus(this.#handle));
  }

  async rescan() {
    if (this.#closed) throw new Error('Watcher is closed');
    return JSON.parse(binding.watcherRescan(this.#handle));
  }

  async close() {
    if (this.#closed) return;
    this.#closed = true;
    binding.watcherClose(this.#handle);
  }
}

export async function watch(paths, options = {}) {
  return new TheresavWatcher(paths, options);
}

export default { watch, TheresavWatcher };

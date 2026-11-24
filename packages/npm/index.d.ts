export type EventType =
  | 'add'
  | 'change'
  | 'unlink'
  | 'addDir'
  | 'unlinkDir'
  | 'ready'
  | 'raw'
  | 'error'
  | 'overflow'
  | 'rescan'
  | 'close';

export type Platform = 'linux' | 'windows' | 'macos' | 'other';
export type EventSource = 'native' | 'polling' | 'snapshot' | 'recovery';

export interface WatchEvent {
  type: EventType;
  path: string;
  timestamp: number;
  platform: Platform;
  source: EventSource;
  message?: string;
}

export interface WatchOptions {
  recursive?: boolean;
  ignore?: string[];
  followSymlinks?: boolean;
  allowMountCrossing?: boolean;
  atomic?: boolean;
  awaitWriteFinish?: boolean;
  debounce?: number;
  stabilityThreshold?: number;
  maxWatchers?: number;
  eventQueueCapacity?: number;
  maxConcurrentScans?: number;
  minPollingInterval?: number;
  pollingInterval?: number | null;
  usePolling?: boolean;
  emitRaw?: boolean;
}

export interface QueueMetrics {
  len: number;
  capacity: number;
  enqueued: number;
  dropped: number;
  overflows: number;
}

export interface WatcherStatus {
  running: boolean;
  backend: string;
  watchedRoots: string[];
  watchedCount: number;
  queueMetrics: QueueMetrics;
  recoveryCount: number;
  backendRestarts: number;
}

export class TheresavWatcher {
  on(event: 'error', listener: (error: Error) => void): this;
  on(event: Exclude<EventType, 'error'>, listener: (event: WatchEvent) => void): this;
  on(event: EventType, listener: (payload: any) => void): this;

  off(event: EventType, listener: (payload: any) => void): this;

  once(event: 'error', listener: (error: Error) => void): this;
  once(event: Exclude<EventType, 'error'>, listener: (event: WatchEvent) => void): this;
  once(event: EventType, listener: (payload: any) => void): this;

  add(path: string): Promise<void>;
  unwatch(path: string): Promise<boolean>;
  getWatched(): Promise<string[]>;
  getStatus(): Promise<WatcherStatus>;
  rescan(): Promise<WatchEvent[]>;
  close(): Promise<void>;
}

export function watch(paths: string | string[], options?: WatchOptions): Promise<TheresavWatcher>;

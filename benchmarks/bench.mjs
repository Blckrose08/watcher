import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createRequire } from 'node:module';
import { performance } from 'node:perf_hooks';
import { watch } from '../packages/npm/index.mjs';

const require = createRequire(import.meta.url);

function createTree(root, count) {
  const dirs = 10;
  for (let d = 0; d < dirs; d++) {
    mkdirSync(join(root, `dir_${d}`), { recursive: true });
  }
  for (let i = 0; i < count; i++) {
    writeFileSync(join(root, `dir_${i % dirs}`, `f_${i}.txt`), `data_${i}`);
  }
}

async function tryImport(pkg) {
  try {
    require.resolve(pkg);
    return await import(pkg);
  } catch {
    return null;
  }
}

async function benchTheresav(dir, fileCount) {
  const memBefore = process.memoryUsage().rss;
  const t0 = performance.now();
  const watcher = await watch(dir, {
    recursive: true,
    debounce: 20,
    awaitWriteFinish: false,
  });
  const startupMs = performance.now() - t0;

  const target = join(dir, 'dir_0', 'latency_probe_theresav.txt');
  const latencyMs = await new Promise((resolve) => {
    const start = performance.now();
    watcher.on('add', (ev) => {
      if (ev.path === target) resolve(performance.now() - start);
    });
    writeFileSync(target, 'probe');
  });

  const r0 = performance.now();
  await watcher.rescan();
  const rescanMs = performance.now() - r0;

  const memAfter = process.memoryUsage().rss;
  const status = await watcher.getStatus();
  await watcher.close();

  return {
    library: '@theresav/watcher',
    fileCount,
    backend: status.backend,
    startupMs: Number(startupMs.toFixed(2)),
    eventLatencyMs: Number(latencyMs.toFixed(2)),
    rescanMs: Number(rescanMs.toFixed(2)),
    rssDeltaMb: Number(((memAfter - memBefore) / (1024 * 1024)).toFixed(2)),
  };
}

async function benchChokidar(chokidar, dir, fileCount) {
  const memBefore = process.memoryUsage().rss;
  const t0 = performance.now();
  const watcher = chokidar.watch(dir, { ignoreInitial: false, persistent: true });
  await new Promise((resolve) => watcher.on('ready', resolve));
  const startupMs = performance.now() - t0;

  const target = join(dir, 'dir_0', 'latency_probe_chokidar.txt');
  const latencyMs = await new Promise((resolve) => {
    const start = performance.now();
    watcher.on('add', (p) => {
      if (p === target) resolve(performance.now() - start);
    });
    writeFileSync(target, 'probe');
  });

  const memAfter = process.memoryUsage().rss;
  await watcher.close();

  return {
    library: 'chokidar',
    fileCount,
    backend: 'fs.watch',
    startupMs: Number(startupMs.toFixed(2)),
    eventLatencyMs: Number(latencyMs.toFixed(2)),
    rescanMs: null,
    rssDeltaMb: Number(((memAfter - memBefore) / (1024 * 1024)).toFixed(2)),
  };
}

async function benchParcel(parcel, dir, fileCount) {
  const memBefore = process.memoryUsage().rss;
  const target = join(dir, 'dir_0', 'latency_probe_parcel.txt');
  let resolveLatency;
  let latencyStart = 0;
  const latencyPromise = new Promise((r) => {
    resolveLatency = r;
  });

  const t0 = performance.now();
  const sub = await parcel.subscribe(dir, (err, events) => {
    if (err) return;
    if (events.some((e) => e.path === target)) {
      resolveLatency(performance.now() - latencyStart);
    }
  });
  const startupMs = performance.now() - t0;

  latencyStart = performance.now();
  writeFileSync(target, 'probe');
  const latencyMs = await latencyPromise;

  const memAfter = process.memoryUsage().rss;
  await sub.unsubscribe();

  return {
    library: '@parcel/watcher',
    fileCount,
    backend: 'native',
    startupMs: Number(startupMs.toFixed(2)),
    eventLatencyMs: Number(latencyMs.toFixed(2)),
    rescanMs: null,
    rssDeltaMb: Number(((memAfter - memBefore) / (1024 * 1024)).toFixed(2)),
  };
}

const chokidar = await tryImport('chokidar');
const parcel = await tryImport('@parcel/watcher');
const results = [];

for (const n of [1000, 10000]) {
  const dir = mkdtempSync(join(tmpdir(), `theresav-bench-${n}-`));
  try {
    createTree(dir, n);
    results.push(await benchTheresav(dir, n));
    if (chokidar) results.push(await benchChokidar(chokidar.default ?? chokidar, dir, n));
    if (parcel) results.push(await benchParcel(parcel.default ?? parcel, dir, n));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

console.log(
  JSON.stringify(
    {
      runtime: typeof Bun !== 'undefined' ? `bun ${Bun.version}` : `node ${process.version}`,
      chokidarInstalled: Boolean(chokidar),
      parcelInstalled: Boolean(parcel),
      results,
    },
    null,
    2
  )
);

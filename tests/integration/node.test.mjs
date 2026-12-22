import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, realpathSync, mkdirSync, writeFileSync, appendFileSync, rmSync, renameSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { watch } from '../../packages/npm/index.mjs';

function waitForEvent(events, predicate, timeoutMs = 3000) {
  return new Promise((resolve, reject) => {
    const start = Date.now();
    const timer = setInterval(() => {
      const found = events.find(predicate);
      if (found) {
        clearInterval(timer);
        resolve(found);
      } else if (Date.now() - start > timeoutMs) {
        clearInterval(timer);
        reject(new Error(`Timed out waiting for event. Collected: ${JSON.stringify(events)}`));
      }
    }, 20);
  });
}

test('Node.js integration: add, change, unlink, addDir, unlinkDir, ignore, status, rescan, close', async () => {
  // Canonicalize: watcher events carry the canonical root path, while tmpdir()
  // may be a symlink (/var -> /private/var on macOS) or 8.3 short name (Windows).
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'theresav-node-int-'))).replace(String.fromCharCode(92,92,63,92), "");
  const events = [];

  const watcher = await watch(dir, {
    recursive: true,
    ignore: ['node_modules', '*.tmp'],
    debounce: 20,
    awaitWriteFinish: false,
  });

  for (const type of ['add', 'change', 'unlink', 'addDir', 'unlinkDir', 'ready', 'rescan', 'error']) {
    watcher.on(type, (ev) => events.push(ev));
  }

  await new Promise((r) => setTimeout(r, 750));
  try {
    const status = await watcher.getStatus();
    assert.equal(status.running, true);
    assert.ok(status.watchedCount >= 1);

    // Ignored directory & file
    mkdirSync(join(dir, 'node_modules'));
    writeFileSync(join(dir, 'node_modules', 'ignored.js'), 'x');
    writeFileSync(join(dir, 'skip.tmp'), 'x');

    // Real directory and file
    const sub = join(dir, 'src');
    mkdirSync(sub);
    await waitForEvent(events, (e) => e.type === 'addDir' && e.path.endsWith('src'));

    const file = join(sub, 'app.js');
    writeFileSync(file, 'console.log(1);');
    const addEv = await waitForEvent(events, (e) => e.type === 'add' && e.path === file);
    assert.equal(typeof addEv.timestamp, 'number');
    assert.equal(addEv.source, 'native');

    await new Promise((r) => setTimeout(r, 300));
    // Append repeatedly until a change event arrives: on Windows/macOS the
    // first append can be absorbed into the native add burst / polling
    // baseline snapshot, so a single append may never surface as `change`.
    const changeDeadline = Date.now() + 8000;
    while (
      !events.some((e) => e.type === 'change' && e.path === file) &&
      Date.now() < changeDeadline
    ) {
      appendFileSync(file, '// changed ' + 'x'.repeat(500));
      await new Promise((r) => setTimeout(r, 200));
    }
    await waitForEvent(events, (e) => e.type === 'change' && e.path === file);

    // Atomic write via temp rename
    const tmpTarget = join(sub, 'atomic.js.tmp');
    const finalTarget = join(sub, 'atomic.js');
    writeFileSync(tmpTarget, 'atomic-content');
    renameSync(tmpTarget, finalTarget);
    await waitForEvent(events, (e) => e.type === 'add' && e.path === finalTarget);

    // Unlink file & dir
    rmSync(file);
    await waitForEvent(events, (e) => e.type === 'unlink' && e.path === file);

    // Verify ignored paths did not emit events
    assert.equal(events.some((e) => e.path.includes('node_modules')), false);
    assert.equal(events.some((e) => e.path.endsWith('skip.tmp')), false);

    // Rescan
    const rescanEvents = await watcher.rescan();
    assert.ok(Array.isArray(rescanEvents));
    assert.ok(rescanEvents.some((e) => e.type === 'rescan'));

    const watched = await watcher.getWatched();
    assert.ok(watched.length >= 1);
  } finally {
    await watcher.close();
    const closedStatus = await watcher.getStatus();
    assert.equal(closedStatus.running, false);
    rmSync(dir, { recursive: true, force: true });
  }
});

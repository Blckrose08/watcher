import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, symlinkSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { watch } from '../../packages/npm/index.mjs';

test('Security: rejects invalid inputs and enforces symlink / resource limits', async () => {
  await assert.rejects(() => watch(''), TypeError);
  await assert.rejects(() => watch([]), TypeError);
  await assert.rejects(() => watch('/tmp', { maxWatchers: 0 }));
  await assert.rejects(() => watch('/tmp', { minPollingInterval: 5 }));

  const dir = mkdtempSync(join(tmpdir(), 'theresav-sec-node-'));
  const outside = mkdtempSync(join(tmpdir(), 'theresav-sec-out-'));
  writeFileSync(join(outside, 'secret.txt'), 'secret');
  symlinkSync(outside, join(dir, 'escape_link'));

  const events = [];
  const watcher = await watch(dir, {
    recursive: true,
    followSymlinks: false,
    debounce: 20,
    awaitWriteFinish: false,
  });
  watcher.on('add', (e) => events.push(e));
  watcher.on('addDir', (e) => events.push(e));

  try {
    // Symlink target outside root must not be traversed or watched
    const watched = await watcher.getWatched();
    assert.equal(watched.some((p) => p.includes('escape_link')), false);
    assert.equal(watched.some((p) => p.includes(outside)), false);
  } finally {
    await watcher.close();
    rmSync(dir, { recursive: true, force: true });
    rmSync(outside, { recursive: true, force: true });
  }
});

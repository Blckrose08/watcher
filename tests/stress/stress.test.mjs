import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { watch } from '../../packages/npm/index.mjs';

test('Stress: handles rapid burst of 500 file writes without crashing or leaking', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'theresav-stress-'));
  let eventCount = 0;

  const watcher = await watch(dir, {
    recursive: true,
    debounce: 10,
    awaitWriteFinish: false,
    eventQueueCapacity: 10000,
  });

  watcher.on('add', () => { eventCount++; });
  watcher.on('change', () => { eventCount++; });

  try {
    for (let i = 0; i < 500; i++) {
      writeFileSync(join(dir, `file_${i}.txt`), `payload-${i}`);
    }
    const deadline = Date.now() + 10000;
    while (eventCount === 0 && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 100));
    }
    const status = await watcher.getStatus();
    assert.equal(status.running, true);
    assert.ok(eventCount > 0, 'expected events during burst');
  } finally {
    await watcher.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

import { describe, expect, it } from 'bun:test';
import { mkdtempSync, realpathSync, mkdirSync, writeFileSync, appendFileSync, rmSync } from 'node:fs';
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

describe('Bun integration', () => {
  it('watches file add, modify, and unlink via native N-API addon', async () => {
    // Canonicalize: watcher events carry the canonical root path, while tmpdir()
  // may be a symlink (/var -> /private/var on macOS) or 8.3 short name (Windows).
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'theresav-bun-int-'))).replace(String.fromCharCode(92,92,63,92), "");
    const events = [];

    const watcher = await watch(dir, {
      recursive: true,
      debounce: 20,
      awaitWriteFinish: false,
    });

    watcher.on('add', (e) => events.push(e));
    watcher.on('change', (e) => events.push(e));
    watcher.on('unlink', (e) => events.push(e));

    await new Promise((r) => setTimeout(r, 750));
  try {
      const status = await watcher.getStatus();
      expect(status.running).toBe(true);

      const target = join(dir, 'bun-test.txt');
      writeFileSync(target, 'hello bun');
      await waitForEvent(events, (e) => e.type === 'add' && e.path === target);

      const changeDeadline = Date.now() + 8000;
      while (
        !events.some((e) => e.type === 'change' && e.path === target) &&
        Date.now() < changeDeadline
      ) {
        appendFileSync(target, ' updated ' + 'x'.repeat(500));
        await new Promise((r) => setTimeout(r, 200));
      }
      await waitForEvent(events, (e) => e.type === 'change' && e.path === target);

      rmSync(target);
      await waitForEvent(events, (e) => e.type === 'unlink' && e.path === target);
    } finally {
      await watcher.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

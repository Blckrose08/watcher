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

process.on('SIGINT', async () => {
  await watcher.close();
  process.exit(0);
});

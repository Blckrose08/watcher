import { createRequire } from 'node:module';
import { existsSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const __dirname = dirname(fileURLToPath(import.meta.url));

function getPlatformTriplet() {
  const { platform, arch } = process;
  if (platform === 'linux' && arch === 'x64') return 'linux-x64-gnu';
  if (platform === 'linux' && arch === 'arm64') return 'linux-arm64-gnu';
  if (platform === 'darwin' && arch === 'x64') return 'darwin-x64';
  if (platform === 'darwin' && arch === 'arm64') return 'darwin-arm64';
  if (platform === 'win32' && arch === 'x64') return 'win32-x64-msvc';
  if (platform === 'win32' && arch === 'arm64') return 'win32-arm64-msvc';
  throw new Error(`Unsupported platform/architecture: ${platform}-${arch}`);
}

export function loadNativeBinding() {
  const triplet = getPlatformTriplet();
  const candidates = [
    join(__dirname, 'native', `theresav-watcher.${triplet}.node`),
    join(__dirname, 'native', 'theresav-watcher.node'),
  ];

  for (const candidate of candidates) {
    if (existsSync(candidate)) {
      return require(candidate);
    }
  }

  const pkgName = `@theresav/watcher-${triplet}`;
  try {
    return require(pkgName);
  } catch (err) {
    throw new Error(
      `Failed to load @theresav/watcher native binary for ${triplet}. ` +
      `Checked ${candidates.join(', ')} and package ${pkgName}. Original error: ${err.message}`
    );
  }
}

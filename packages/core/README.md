# @mediasweep/core

The core analysis, reference detection, and safe pruning engine powering MediaSweep.

## Overview

`@mediasweep/core` detects unreferenced static media assets by analyzing project source files against assets located in a target directory (such as `public/` or `dist/`).

It incorporates a fail-safe, defense-in-depth architecture:
- Protection against path traversal and malicious path injection
- Symlink and junction escape prevention
- Descriptor-level file verification (`lstat` and `fstat` identity checks)
- Fail-closed bounded backup streaming
- Sensitive file patterns shield

## Installation

```bash
pnpm add @mediasweep/core
# or
npm install @mediasweep/core
```

## API Usage

### `scanAssets(options)`

Scans for asset references across source files and categorizes them.

```ts
import { scanAssets } from '@mediasweep/core';

const scanResult = await scanAssets({
  publicDir: './public',
  srcDirs: ['src'],
  preserve: ['robots.txt', 'favicon.ico']
});

console.log(scanResult.unreferenced);
```

### `pruneAssets(options)`

Safely prunes unreferenced assets. Incomplete scans or validation failures prevent deletion.

```ts
import { pruneAssets } from '@mediasweep/core';

const result = await pruneAssets({
  targetDir: './dist',
  assets: scanResult.unreferenced,
  dryRun: false,
  backupDir: './.backup'
});
```

## License

MIT

# vite-plugin-mediasweep

Vite plugin to automatically tree-shake and prune unreferenced public media assets from production `dist/` builds.

## Highlights

- **Audit-only by default**: Analyzes bundle chunks during `vite build` without deleting files unless explicitly enabled (`prune: true`).
- **Target `dist/` only**: Never modifies your original `public/` directory during development.
- **Fail-safe**: Halts pruning if any bundle chunk or source file cannot be read.
- **Preserves Critical Assets**: Protects `robots.txt`, `favicon.ico`, web manifests, and sitemaps by default.

## Installation

```bash
pnpm add -D vite-plugin-mediasweep
# or
npm install -D vite-plugin-mediasweep
```

## Quick Start

In your `vite.config.ts`:

```ts
import { defineConfig } from 'vite';
import { mediaSweep } from 'vite-plugin-mediasweep';

export default defineConfig({
  plugins: [
    mediaSweep({
      // Explicit opt-in required for pruning from dist/ (default: false)
      prune: true,
      logLevel: 'verbose',
    }),
  ],
});
```

## Configuration Options

| Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `prune` | `boolean` | `false` | When `true`, removes unreferenced assets from `dist/`. Default is audit-only. |
| `dryRun` | `boolean` | `false` | When `true`, logs what would be removed without deleting files. |
| `backupDir` | `string` | `undefined` | Directory to back up pruned assets before deletion. |
| `preserve` | `(string \| RegExp)[]` | `[]` | Additional glob patterns or regexes to preserve. |
| `logLevel` | `'silent' \| 'summary' \| 'verbose'` | `'summary'` | Output verbosity. |

## License

MIT

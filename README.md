# MediaSweep 🧹

> Safe, automatic tree-shaking and pruning of unreferenced `public/` media assets for Vite and modern web apps.

[![npm version](https://img.shields.io/npm/v/vite-plugin-mediasweep.svg?style=flat-square)](https://www.npmjs.com/package/vite-plugin-mediasweep)
[![npm version](https://img.shields.io/npm/v/mediasweep.svg?style=flat-square)](https://www.npmjs.com/package/mediasweep)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg?style=flat-square)](LICENSE)

---

## The Problem

By default in Vite:
> **Everything inside `public/` is copied as-is into `dist/` during `vite build`, completely untouched.**

Even if you have 100 MB of abandoned test images, old mock videos, or temporary uploads in `public/`, Vite **will not tree-shake them**. They end up directly in your production build, inflating Docker images, slowing down CDN deployments (Vercel, Cloudflare, Netlify), and wasting bandwidth.

## The Solutions

MediaSweep offers two complementary tools sharing the exact same battle-tested engine:

| Tool | Purpose | Git Repo Effect | Production `dist/` |
| :--- | :--- | :--- | :--- |
| **`vite-plugin-mediasweep`** | Build-time tree-shaking plugin | **Zero changes** to your git repo | Prunes unreferenced assets from `dist/` |
| **`mediasweep`** CLI | Repository hygiene & cleanup | Interactive prune with backup | Cleans `public/` directly |

---

## 1. Vite Plugin (`vite-plugin-mediasweep`)

Non-destructive tree-shaking during `vite build`.

### Installation

```bash
pnpm add -D vite-plugin-mediasweep
# or
npm install -D vite-plugin-mediasweep
```

### Usage

Add it to your `vite.config.ts`:

```ts
import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import { mediaSweep } from 'vite-plugin-mediasweep';

export default defineConfig({
  plugins: [
    react(),
    // Audit-only by default (non-destructive)
    mediaSweep({ prune: true }), // <-- Set prune: true to enable automatic pruning from dist/
  ],
});
```

By default, MediaSweep runs in **Audit Mode** without modifying any files:
```bash
[vite-plugin-mediasweep] (Audit Mode) Found 14 unreferenced public assets (18.42 MB potential savings in dist/). Pass { prune: true } to enable deletion.
```

When `{ prune: true }` is enabled:
```bash
[vite-plugin-mediasweep] Excluded 14 unreferenced public assets (18.42 MB saved from dist/)
```

### Options

```ts
mediaSweep({
  // Pruning Mode:
  // - false (default): Non-destructive audit mode. Reports savings, leaves files 100% untouched.
  // - true: Explicit opt-in. Prunes verified unreferenced assets from dist/.
  prune: false,

  // Dry-run mode: alias for audit mode (default: true)
  dryRun: true,

  // Custom directories to scan for references (default: ['src'])
  srcDirs: ['src', 'components', 'pages'],

  // Additional globs to always keep (in addition to robots.txt, favicon, sitemap, etc.)
  preserve: ['downloads/**', 'custom-feed.xml'],

  // Verbosity: 'summary' | 'verbose' | 'silent'
  logLevel: 'summary',
})
```

---

## 2. CLI Tool (`mediasweep`)

Interactive CLI for on-demand hygiene or pre-commit / CI checks across **any** frontend project (Vite, Next.js, Remix, Astro, SvelteKit).

### Quick Run

```bash
npx mediasweep
```

### Features

- 🔍 **Interactive Prompts**: Review list of unreferenced files and confirm `[y/N]` before deletion.
- 📦 **Safety Backups**: `--backup <dir>` moves files rather than permanent deletion.
- 🧪 **Dry Run**: `npx mediasweep --dry-run` to inspect without touching files.
- 🤖 **CI Ready**: `npx mediasweep --json` or `npx mediasweep --yes`.

### CLI Options

```bash
mediasweep [publicDir] [options]

Options:
  --src <dirs>         Source directories to scan (comma-separated, default: "src")
  --dry-run            Analyze and report unreferenced media without deleting anything
  -y, --yes            Delete unreferenced assets without interactive confirmation
  --backup <dir>       Move pruned files to backup directory
  --preserve <globs>   Extra patterns to preserve (comma-separated)
  --json               Output results as JSON
  -h, --help           Display help
  -v, --version        Display version
```

---

## Default Safelist

MediaSweep automatically preserves critical web standards without any manual configuration:
- `robots.txt`
- `sitemap*.xml`
- `favicon.ico`, `favicon.svg`, `favicon*.png`
- `apple-touch-icon*.png`
- `manifest*.json`, `site.webmanifest`
- `CNAME`, `_headers`, `_redirects`
- `.well-known/**`

---

## Monorepo Packages

- **[`@mediasweep/core`](./packages/core)**: Core reference detection, search indexer, and asset pruner.
- **[`vite-plugin-mediasweep`](./packages/vite-plugin)**: Official Vite plugin wrapper.
- **[`mediasweep`](./packages/cli)**: Standalone command-line tool.

---

## License

MIT © 2026 MediaSweep contributors

import fs from 'node:fs';
import path from 'node:path';
import fg from 'fast-glob';
import pc from 'picocolors';
import type { Plugin, ResolvedConfig } from 'vite';
import {
  formatBytes,
  pruneAssets,
  scanAssets,
} from '@mediasweep/core';

export interface MediaSweepOptions {
  /**
   * Whether to enable automatic pruning (deletion) of unreferenced assets from dist/.
   * When `false` (default), runs in non-destructive audit/report mode.
   * @default false
   */
  prune?: boolean;
  /**
   * Whether to run in dry-run mode (alias for `prune: false`).
   * @default true
   */
  dryRun?: boolean;
  /**
   * Directories to scan for references relative to project root.
   * @default ['src']
   */
  srcDirs?: string[];
  /**
   * Additional asset patterns/globs to preserve and never prune from dist/.
   * (e.g. ['custom-feed.xml', 'static-downloads/**'])
   */
  preserve?: string[];
  /**
   * Output verbosity.
   * - 'summary': Prints one clean line of pruned count and saved megabytes.
   * - 'verbose': Lists every pruned file and its size.
   * - 'silent': Logs nothing.
   * @default 'summary'
   */
  logLevel?: 'summary' | 'verbose' | 'silent';
  /**
   * Custom asset file extensions to inspect.
   */
  assetExtensions?: string[];
}

/**
 * Vite plugin that intercepts production builds and removes unreferenced
 * public assets from the output directory (dist/).
 */
export function mediaSweep(options: MediaSweepOptions = {}): Plugin {
  let config: ResolvedConfig;
  const logLevel = options.logLevel ?? 'summary';

  return {
    name: 'vite-plugin-mediasweep',
    apply: 'build', // Only run during production vite build

    configResolved(resolvedConfig) {
      config = resolvedConfig;
    },

    async closeBundle() {
      if (!config) return;

      const root = config.root || process.cwd();
      const publicDir = config.publicDir;
      const outDir = path.isAbsolute(config.build.outDir)
        ? config.build.outDir
        : path.join(root, config.build.outDir);

      if (!publicDir || !fs.existsSync(publicDir) || !fs.existsSync(outDir)) {
        return;
      }

      // Read compiled bundle files in dist/ (e.g. CSS url() references or minified JS)
      const distFiles = await fg(['**/*.{js,css,html}'], {
        cwd: outDir,
        absolute: true,
      });

      const bundleContents: string[] = [];
      const unreadableBundleFiles: string[] = [];

      for (const file of distFiles) {
        try {
          bundleContents.push(fs.readFileSync(file, 'utf-8'));
        } catch {
          unreadableBundleFiles.push(file);
        }
      }

      // Fail-safe: Abort pruning if any bundle file cannot be inspected
      if (unreadableBundleFiles.length > 0) {
        if (logLevel !== 'silent') {
          console.warn(
            `\n${pc.yellow('[vite-plugin-mediasweep]')} ⚠ Aborting prune: Could not read ${unreadableBundleFiles.length} bundle file(s). Fail-safe: No assets modified in dist/.`
          );
          for (const f of unreadableBundleFiles) {
            console.warn(`  ${pc.gray('-')} ${f}`);
          }
        }
        return;
      }

      const scanResult = await scanAssets({
        publicDir,
        srcDirs: options.srcDirs ?? ['src'],
        cwd: root,
        base: config.base,
        preserve: options.preserve,
        assetExtensions: options.assetExtensions,
        additionalContent: bundleContents,
      });

      // Fail-safe: Abort pruning if any source file could not be read
      if (scanResult.unreadableFiles.length > 0) {
        if (logLevel !== 'silent') {
          console.warn(
            `\n${pc.yellow('[vite-plugin-mediasweep]')} ⚠ Aborting prune: ${scanResult.unreadableFiles.length} source file(s) could not be read. Fail-safe: No assets modified in dist/.`
          );
          for (const file of scanResult.unreadableFiles) {
            console.warn(`  ${pc.gray('-')} ${file}`);
          }
        }
        return;
      }

      if (scanResult.unreferencedAssets.length === 0) {
        if (logLevel === 'verbose') {
          console.log(`\n${pc.cyan('[vite-plugin-mediasweep]')} ✨ All public assets are referenced or safelisted.`);
        }
        return;
      }

      // Security: Audit-only (dry-run) by default! Requires explicit destructive opt-in { prune: true }.
      const isPruneEnabled = options.prune === true || options.dryRun === false;
      const isDryRun = !isPruneEnabled;

      const pruneResult = await pruneAssets({
        targetDir: outDir,
        assets: scanResult.unreferencedAssets,
        dryRun: isDryRun,
      });

      if (pruneResult.failed.length > 0 && logLevel !== 'silent') {
        for (const item of pruneResult.failed) {
          console.warn(
            pc.yellow(`[vite-plugin-mediasweep] ⚠ Warning: Could not prune ${item.path}: ${item.error}`)
          );
        }
      }

      if (logLevel !== 'silent') {
        const count = scanResult.unreferencedAssets.length;
        const savedFormatted = formatBytes(pruneResult.prunedBytes);

        if (isDryRun) {
          console.log(
            `\n${pc.bold(pc.cyan('[vite-plugin-mediasweep]'))} ${pc.yellow('(Audit Mode)')} Found ${pc.bold(count.toString())} unreferenced public assets (${pc.bold(savedFormatted)} potential savings in dist/). Pass ${pc.cyan('{ prune: true }')} to enable deletion.`
          );
        } else {
          console.log(
            `\n${pc.bold(pc.cyan('[vite-plugin-mediasweep]'))} ${pc.green('Excluded')} ${pc.bold(count.toString())} unreferenced public assets (${pc.bold(savedFormatted)} saved from dist/)`
          );
        }

        if (logLevel === 'verbose') {
          for (const asset of scanResult.unreferencedAssets) {
            console.log(
              `  ${pc.red('-')} ${asset.relativePath} ${pc.gray(`(${formatBytes(asset.size)})`)}`
            );
          }
        }
      }
    },
  };
}

/**
 * Convenient aliases for discoverability and user preference.
 */
export const prunePublicMedia = mediaSweep;
export const treeShakePublic = mediaSweep;
export default mediaSweep;

import fs from 'node:fs';
import path from 'node:path';
import pc from 'picocolors';
import type { PruneOptions, PruneResult, ScanResult } from './types.js';

/**
 * Formats bytes to human-readable string (e.g. "14.26 MB")
 */
export function formatBytes(bytes: number, decimals: number = 2): string {
  if (bytes === 0) return '0 B';
  const k = 1024;
  const dm = decimals < 0 ? 0 : decimals;
  const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.floor(Math.log(bytes) / Math.log(k));
  return `${parseFloat((bytes / Math.pow(k, i)).toFixed(dm))} ${sizes[i]}`;
}

/**
 * Prunes unreferenced assets from targetDir (e.g. dist/ or public/).
 */
export async function pruneAssets(options: PruneOptions): Promise<PruneResult> {
  const { targetDir, assets, dryRun = false, backupDir } = options;

  const pruned: string[] = [];
  const failed: { path: string; error: string }[] = [];
  let prunedBytes = 0;

  if (backupDir && !dryRun && !fs.existsSync(backupDir)) {
    fs.mkdirSync(backupDir, { recursive: true });
  }

  for (const asset of assets) {
    const targetPath = path.join(targetDir, asset.relativePath);

    if (!fs.existsSync(targetPath)) {
      continue;
    }

    if (dryRun) {
      pruned.push(targetPath);
      prunedBytes += asset.size;
      continue;
    }

    try {
      if (backupDir) {
        const destPath = path.join(backupDir, asset.relativePath);
        const destDir = path.dirname(destPath);
        if (!fs.existsSync(destDir)) {
          fs.mkdirSync(destDir, { recursive: true });
        }
        fs.copyFileSync(targetPath, destPath);
      }

      fs.unlinkSync(targetPath);
      pruned.push(targetPath);
      prunedBytes += asset.size;

      // Clean empty parent directories if any
      let parentDir = path.dirname(targetPath);
      while (parentDir !== targetDir && parentDir.startsWith(targetDir)) {
        const entries = fs.readdirSync(parentDir);
        if (entries.length === 0) {
          fs.rmdirSync(parentDir);
          parentDir = path.dirname(parentDir);
        } else {
          break;
        }
      }
    } catch (err) {
      failed.push({
        path: targetPath,
        error: (err as Error).message,
      });
    }
  }

  return {
    pruned,
    failed,
    prunedBytes,
    dryRun,
    backupDir,
  };
}

/**
 * Creates a clean visual report of scan results.
 */
export function formatScanSummary(scanResult: ScanResult): string {
  const {
    allAssets,
    referencedAssets,
    unreferencedAssets,
    preservedAssets,
    totalBytes,
    unreferencedBytes,
    savingsPercentage,
  } = scanResult;

  const lines: string[] = [];
  lines.push('');
  lines.push(pc.bold(pc.cyan('⚡ MediaSweep Analysis Report')));
  lines.push(pc.gray('─'.repeat(50)));
  lines.push(
    `  Total assets:       ${pc.bold(allAssets.length.toString())} (${formatBytes(totalBytes)})`
  );
  lines.push(
    `  ${pc.green('✔')} Referenced:       ${pc.green(referencedAssets.length.toString())}`
  );
  lines.push(
    `  ${pc.blue('ℹ')} Preserved:        ${pc.blue(preservedAssets.length.toString())} (safelist)`
  );
  lines.push(
    `  ${pc.yellow('⚠')} Unreferenced:     ${pc.bold(pc.yellow(unreferencedAssets.length.toString()))} (${pc.yellow(formatBytes(unreferencedBytes))})`
  );
  lines.push(pc.gray('─'.repeat(50)));

  if (unreferencedBytes > 0) {
    lines.push(
      pc.bold(
        pc.green(
          `  Potential Savings:  ${formatBytes(unreferencedBytes)} (${savingsPercentage}% reduction)`
        )
      )
    );
  } else {
    lines.push(pc.bold(pc.green('  ✨ Your public assets are 100% lean!')));
  }
  lines.push('');

  return lines.join('\n');
}

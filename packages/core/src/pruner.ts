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
 * Validates that candidatePath is strictly contained inside baseDir.
 * Protects against path traversal attacks (e.g. ../../etc/passwd or symlink escapes).
 */
export function isPathContained(baseDir: string, candidatePath: string): boolean {
  const resolvedBase = path.resolve(baseDir);
  const resolvedCandidate = path.resolve(candidatePath);

  // 1. Lexical path containment check
  const rel = path.relative(resolvedBase, resolvedCandidate);
  if (rel.startsWith('..') || path.isAbsolute(rel) || rel === '') {
    return false;
  }

  // 2. Realpath check if candidate exists to prevent symlink traversal
  try {
    if (fs.existsSync(resolvedBase) && fs.existsSync(resolvedCandidate)) {
      const realBase = fs.realpathSync(resolvedBase);
      const realCandidate = fs.realpathSync(resolvedCandidate);
      const realRel = path.relative(realBase, realCandidate);
      if (realRel.startsWith('..') || path.isAbsolute(realRel) || realRel === '') {
        return false;
      }
    }
  } catch {
    // If realpath resolution fails, rely on lexical containment
  }

  return true;
}

/**
 * Finds a collision-free backup path inside backupDir.
 */
function getCollisionFreeBackupPath(backupDir: string, relativePath: string): string {
  const baseDestPath = path.resolve(backupDir, relativePath);
  if (!fs.existsSync(baseDestPath)) {
    return baseDestPath;
  }

  const ext = path.extname(baseDestPath);
  const baseName = path.basename(baseDestPath, ext);
  const destDir = path.dirname(baseDestPath);

  let counter = 1;
  let candidate = path.join(destDir, `${baseName}_${counter}${ext}`);
  while (fs.existsSync(candidate)) {
    counter++;
    candidate = path.join(destDir, `${baseName}_${counter}${ext}`);
  }

  return candidate;
}

/**
 * Prunes unreferenced assets from targetDir (e.g. dist/ or public/).
 * Fully hardened against path traversal, symlink escapes, and backup collisions.
 */
export async function pruneAssets(options: PruneOptions): Promise<PruneResult> {
  const { targetDir, assets, dryRun = false, backupDir } = options;

  const resolvedTargetDir = path.resolve(targetDir);
  const resolvedBackupDir = backupDir ? path.resolve(backupDir) : undefined;

  const pruned: string[] = [];
  const failed: { path: string; error: string }[] = [];
  let prunedBytes = 0;

  if (resolvedBackupDir && !dryRun && !fs.existsSync(resolvedBackupDir)) {
    fs.mkdirSync(resolvedBackupDir, { recursive: true });
  }

  for (const asset of assets) {
    const targetPath = path.resolve(resolvedTargetDir, asset.relativePath);

    // 1. Path traversal protection: Ensure target is inside targetDir
    if (!isPathContained(resolvedTargetDir, targetPath)) {
      failed.push({
        path: targetPath,
        error: `Path traversal detected: "${asset.relativePath}" targets outside directory "${resolvedTargetDir}"`,
      });
      continue;
    }

    if (!fs.existsSync(targetPath)) {
      continue;
    }

    if (dryRun) {
      pruned.push(targetPath);
      prunedBytes += asset.size;
      continue;
    }

    try {
      if (resolvedBackupDir) {
        // Validate backup path containment
        const initialDestPath = path.resolve(resolvedBackupDir, asset.relativePath);
        if (!isPathContained(resolvedBackupDir, initialDestPath)) {
          failed.push({
            path: targetPath,
            error: `Path traversal detected in backup target: "${asset.relativePath}" targets outside "${resolvedBackupDir}"`,
          });
          continue;
        }

        // Collision-safe destination
        const destPath = getCollisionFreeBackupPath(resolvedBackupDir, asset.relativePath);
        const destDir = path.dirname(destPath);
        if (!fs.existsSync(destDir)) {
          fs.mkdirSync(destDir, { recursive: true });
        }
        fs.copyFileSync(targetPath, destPath);
      }

      fs.unlinkSync(targetPath);
      pruned.push(targetPath);
      prunedBytes += asset.size;

      // Clean empty parent directories if any, strictly staying within resolvedTargetDir
      let parentDir = path.dirname(targetPath);
      while (parentDir !== resolvedTargetDir) {
        const rel = path.relative(resolvedTargetDir, parentDir);
        if (rel.startsWith('..') || path.isAbsolute(rel) || rel === '') {
          break;
        }

        try {
          const entries = fs.readdirSync(parentDir);
          if (entries.length === 0) {
            fs.rmdirSync(parentDir);
            parentDir = path.dirname(parentDir);
          } else {
            break;
          }
        } catch {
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
    unreadableFiles = [],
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
  if (unreadableFiles.length > 0) {
    lines.push(
      `  ${pc.magenta('!')} Unreadable files: ${pc.bold(pc.magenta(unreadableFiles.length.toString()))} (check file permissions)`
    );
  }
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

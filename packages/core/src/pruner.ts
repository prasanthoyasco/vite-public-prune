import fs from 'node:fs';
import path from 'node:path';
import pc from 'picocolors';
import {
  isSensitiveFile,
  safeUnlinkFile,
  validateContainedPath,
  verifyFileBeforeDeletion,
} from './security.js';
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
  return validateContainedPath(baseDir, candidatePath).valid;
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

    // 1. Path traversal & sensitive file protection
    const pathValidation = validateContainedPath(resolvedTargetDir, asset.relativePath);
    if (!pathValidation.valid) {
      failed.push({
        path: targetPath,
        error: pathValidation.error || 'Path validation failed',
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
      // 2. Pre-verification before backup or deletion: verify file identity, type, hard-link count, and containment
      const preDeletionCheck = verifyFileBeforeDeletion(targetPath, resolvedTargetDir);
      if (!preDeletionCheck.safe) {
        failed.push({
          path: targetPath,
          error: preDeletionCheck.error || 'Pre-deletion verification failed',
        });
        continue;
      }

      // 3. Backup: Only executed AFTER the target file has been strictly verified safe!
      if (resolvedBackupDir) {
        // Validate backup path containment & sensitive files
        const backupValidation = validateContainedPath(resolvedBackupDir, asset.relativePath);
        if (!backupValidation.valid) {
          failed.push({
            path: targetPath,
            error: backupValidation.error || 'Backup path validation failed',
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

      // 4. Safe unlink with descriptor-level TOCTOU verification
      const unlinkResult = safeUnlinkFile(targetPath, resolvedTargetDir);
      if (!unlinkResult.success) {
        failed.push({
          path: targetPath,
          error: unlinkResult.error || 'Unlink failed',
        });
        continue;
      }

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

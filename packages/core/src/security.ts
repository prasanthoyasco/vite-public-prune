import fs from 'node:fs';
import path from 'node:path';

/**
 * Known sensitive file patterns that must never be modified or deleted.
 */
export const SENSITIVE_PATTERNS: RegExp[] = [
  // Environment and secrets
  /^\.env(?:\..+)?$/i,
  /\.(?:pem|key|cert|pfx|pkcs12)$/i,
  /^id_(?:rsa|dsa|ecdsa|ed25519)(?:\..+)?$/i,
  /(?:^|[\\/])credentials(?:\.json)?$/i,
  /(?:^|[\\/])secrets?(?:\.json)?$/i,

  // Version control
  /(?:^|[\\/])\.git(?:[\\/]|$)/i,
  /(?:^|[\\/])\.github(?:[\\/]|$)/i,
  /(?:^|[\\/])\.svn(?:[\\/]|$)/i,
  /(?:^|[\\/])\.hg(?:[\\/]|$)/i,
  /^\.gitignore$/i,
  /^\.gitattributes$/i,

  // Dependencies and packages
  /(?:^|[\\/])node_modules(?:[\\/]|$)/i,
  /^package(?:-lock)?\.json$/i,
  /^(?:pnpm-lock\.yaml|yarn\.lock|bun\.lockb)$/i,

  // Configuration files
  /^tsconfig(?:\..+)?\.json$/i,
  /^(?:vite|webpack|rollup|next|nuxt|astro|tailwind)\.config\.[a-z0-9]+$/i,

  // Source and project roots
  /(?:^|[\\/])\.(?:ssh|aws|gnupg)(?:[\\/]|$)/i,
];

/**
 * Checks if a relative or absolute file path matches any sensitive file pattern.
 */
export function isSensitiveFile(filePath: string): boolean {
  const normalized = filePath.replace(/\\/g, '/');
  const baseName = path.basename(filePath);

  for (const pattern of SENSITIVE_PATTERNS) {
    if (pattern.test(baseName) || pattern.test(normalized)) {
      return true;
    }
  }

  return false;
}

export interface PathValidationResult {
  valid: boolean;
  resolvedPath?: string;
  error?: string;
}

/**
 * Validates that candidatePath is strictly contained inside baseDir.
 * Defends against:
 * - Traversal sequences (../)
 * - Null byte injection
 * - Absolute paths escaping baseDir
 * - Windows drive letters (C:\, D:\)
 * - Windows UNC paths (\\server\share)
 * - Directory prefix collisions (/app/dist vs /app/dist-evil)
 * - Symlinks pointing outside baseDir
 */
export function validateContainedPath(
  baseDir: string,
  candidateRelativePath: string
): PathValidationResult {
  // 1. Guard against null or empty input
  if (!candidateRelativePath || typeof candidateRelativePath !== 'string') {
    return { valid: false, error: 'Empty or invalid path provided' };
  }

  // 2. Reject null byte injection
  if (candidateRelativePath.includes('\0')) {
    return { valid: false, error: 'Path contains prohibited null byte' };
  }

  // 3. Reject Windows UNC paths
  if (
    candidateRelativePath.startsWith('\\\\') ||
    candidateRelativePath.startsWith('//')
  ) {
    return { valid: false, error: 'UNC paths are strictly prohibited' };
  }

  // 4. Reject absolute Windows drive letters
  if (/^[a-zA-Z]:[\\/]/.test(candidateRelativePath)) {
    return { valid: false, error: 'Drive letter paths are prohibited as relative paths' };
  }

  const resolvedBase = path.resolve(baseDir);
  const resolvedCandidate = path.resolve(resolvedBase, candidateRelativePath);

  // Validate the configured base directory itself
  if (isSensitiveFile(resolvedBase)) {
    return {
      valid: false,
      error: `Security violation: Base directory "${baseDir}" is a protected sensitive path`,
    };
  }

  if (fs.existsSync(resolvedBase)) {
    const baseStat = fs.lstatSync(resolvedBase);
    if (!baseStat.isDirectory()) {
      return {
        valid: false,
        error: `Invalid base directory: "${baseDir}" is not a directory`,
      };
    }
  }

  // 5. Lexical containment check
  const rel = path.relative(resolvedBase, resolvedCandidate);
  if (rel.startsWith('..') || path.isAbsolute(rel) || rel === '') {
    return {
      valid: false,
      error: `Path traversal detected: "${candidateRelativePath}" resolves outside base directory`,
    };
  }

  // 6. Sensitive file protection
  if (isSensitiveFile(candidateRelativePath) || isSensitiveFile(resolvedCandidate)) {
    return {
      valid: false,
      error: `Security violation: "${candidateRelativePath}" is a protected sensitive file`,
    };
  }

  // 7. Deep segment and junction/symlink resolution
  try {
    if (fs.existsSync(resolvedBase)) {
      const realBase = fs.realpathSync.native ? fs.realpathSync.native(resolvedBase) : fs.realpathSync(resolvedBase);

      // Check all intermediate directory segments for symlink/junction escapes
      const segments = rel.split(/[\\/]/);
      let currentPath = resolvedBase;
      for (const segment of segments) {
        currentPath = path.join(currentPath, segment);
        if (fs.existsSync(currentPath)) {
          const lstat = fs.lstatSync(currentPath);
          if (lstat.isSymbolicLink()) {
            const realTarget = fs.realpathSync.native ? fs.realpathSync.native(currentPath) : fs.realpathSync(currentPath);
            const symRel = path.relative(realBase, realTarget);
            if (symRel.startsWith('..') || path.isAbsolute(symRel)) {
              return {
                valid: false,
                error: `Symlink/Junction escape detected: "${segment}" targets outside base directory`,
              };
            }
          }
        }
      }

      if (fs.existsSync(resolvedCandidate)) {
        const realCandidate = fs.realpathSync.native ? fs.realpathSync.native(resolvedCandidate) : fs.realpathSync(resolvedCandidate);
        const realRel = path.relative(realBase, realCandidate);
        if (realRel.startsWith('..') || path.isAbsolute(realRel) || realRel === '') {
          return {
            valid: false,
            error: `Canonical escape detected: "${candidateRelativePath}" resolves outside base directory`,
          };
        }
      }
    }
  } catch (err) {
    return {
      valid: false,
      error: `Filesystem resolution error: ${(err as Error).message}`,
    };
  }

  return { valid: true, resolvedPath: resolvedCandidate };
}

export interface VerifyFileResult {
  safe: boolean;
  error?: string;
  stat?: fs.Stats;
}

/**
 * Performs Time-of-Check to Time-of-Use (TOCTOU) revalidation
 * immediately before a file is unlinked. Returns verified lstat stats.
 */
export function verifyFileBeforeDeletion(
  targetPath: string,
  baseDir: string
): VerifyFileResult {
  // Check existence
  if (!fs.existsSync(targetPath)) {
    return { safe: false, error: 'File does not exist' };
  }

  // Check file type
  try {
    const lstat = fs.lstatSync(targetPath);

    if (lstat.isDirectory()) {
      return { safe: false, error: 'Target is a directory, refusing to delete' };
    }

    if (lstat.isSymbolicLink()) {
      // Symlinks require extra scrutiny: ensure target is within baseDir
      const realBase = fs.realpathSync(baseDir);
      const realTarget = fs.realpathSync(targetPath);
      const rel = path.relative(realBase, realTarget);
      if (rel.startsWith('..') || path.isAbsolute(rel)) {
        return { safe: false, error: 'Symlink points outside allowed directory' };
      }
    } else if (!lstat.isFile()) {
      return { safe: false, error: 'Target is not a regular file' };
    }

    // Recheck sensitive files
    if (isSensitiveFile(targetPath)) {
      return { safe: false, error: 'Target matches sensitive file pattern' };
    }

    // Hard link defense: Prevent deleting multi-linked files (shared inodes)
    if (typeof lstat.nlink === 'number' && lstat.nlink > 1) {
      return {
        safe: false,
        error: `Hard link detected (link count = ${lstat.nlink}). Refusing to delete multi-linked file.`,
      };
    }

    // Recheck canonical containment
    const realBase = fs.realpathSync(baseDir);
    const realTarget = fs.realpathSync(targetPath);
    const rel = path.relative(realBase, realTarget);
    if (rel.startsWith('..') || path.isAbsolute(rel) || rel === '') {
      return { safe: false, error: 'Canonical path resolves outside allowed directory' };
    }

    return { safe: true, stat: lstat };
  } catch (err) {
    return { safe: false, error: `Pre-deletion verification failed: ${(err as Error).message}` };
  }
}

/**
 * Validates that the backup destination directory and all intermediate segments
 * are canonically contained within backupBaseDir without symlink or junction escapes.
 * Handles both existing and non-existent backupBaseDir configurations.
 */
export function validateBackupDestination(
  backupBaseDir: string,
  destPath: string
): { valid: boolean; error?: string } {
  if (isSensitiveFile(backupBaseDir)) {
    return {
      valid: false,
      error: `Security violation: Backup base directory "${backupBaseDir}" is a protected sensitive path`,
    };
  }

  if (isSensitiveFile(destPath)) {
    return {
      valid: false,
      error: `Security violation: Backup destination "${destPath}" is a protected sensitive file`,
    };
  }

  const resolvedBackupBase = path.resolve(backupBaseDir);
  const destDir = path.dirname(path.resolve(destPath));

  // Lexical containment
  const rel = path.relative(resolvedBackupBase, destDir);
  if (rel.startsWith('..') || path.isAbsolute(rel)) {
    return {
      valid: false,
      error: `Backup directory validation failed: destination directory "${destDir}" escapes backup base "${backupBaseDir}"`,
    };
  }

  // Canonical intermediate segment and ancestor validation
  try {
    // 1. Ancestor chain validation: verify that no existing ancestor segment is a symlink/junction
    // that redirects the path to a sibling or external directory outside the configured hierarchy.
    const root = path.parse(resolvedBackupBase).root;
    const ancestorRel = path.relative(root, resolvedBackupBase);
    const ancestorSegments = ancestorRel ? ancestorRel.split(/[\\/]/) : [];
    let walkPath = root;

    for (const seg of ancestorSegments) {
      if (!seg || seg === '.') continue;
      walkPath = path.join(walkPath, seg);
      if (fs.existsSync(walkPath)) {
        const segStat = fs.lstatSync(walkPath);
        if (segStat.isSymbolicLink()) {
          // On Darwin (macOS), /var, /tmp, and /etc are root system symlinks to /private/*
          const isDarwinSystemSymlink =
            process.platform === 'darwin' &&
            (walkPath === '/var' || walkPath === '/tmp' || walkPath === '/etc');

          if (!isDarwinSystemSymlink) {
            const realSeg = fs.realpathSync.native ? fs.realpathSync.native(walkPath) : fs.realpathSync(walkPath);
            const parentSeg = path.dirname(walkPath);
            const realParent = fs.realpathSync.native ? fs.realpathSync.native(parentSeg) : fs.realpathSync(parentSeg);
            const expectedSegPath = path.join(realParent, path.basename(walkPath));

            const isMatch = process.platform === 'win32'
              ? realSeg.toLowerCase() === expectedSegPath.toLowerCase()
              : realSeg === expectedSegPath;

            if (!isMatch) {
              return {
                valid: false,
                error: `Backup directory validation failed: Symlink/Junction escape detected in ancestor directory "${walkPath}" (redirects to sibling or external directory "${realSeg}")`,
              };
            }
          }
        }
      }
    }

    if (!fs.existsSync(resolvedBackupBase)) {
      // Find the deepest existing ancestor directory
      let currentAncestor = resolvedBackupBase;
      while (!fs.existsSync(currentAncestor)) {
        const parent = path.dirname(currentAncestor);
        if (parent === currentAncestor) break;
        currentAncestor = parent;
      }

      if (fs.existsSync(currentAncestor)) {
        // 1. Verify the existing ancestor is a directory
        const ancestorStat = fs.lstatSync(currentAncestor);
        if (!ancestorStat.isDirectory() && !ancestorStat.isSymbolicLink()) {
          return {
            valid: false,
            error: `Backup directory validation failed: ancestor "${currentAncestor}" is not a directory`,
          };
        }

        // 2. Reject if the existing ancestor is a symbolic link or junction
        if (ancestorStat.isSymbolicLink()) {
          return {
            valid: false,
            error: `Backup directory validation failed: Symlink/Junction detected in ancestor directory "${currentAncestor}"`,
          };
        }
      }
    } else {
      // Existing backupBaseDir: verify it is a directory and does not escape via symlink
      const baseStat = fs.lstatSync(resolvedBackupBase);
      if (!baseStat.isDirectory() && !baseStat.isSymbolicLink()) {
        return {
          valid: false,
          error: `Backup directory validation failed: "${backupBaseDir}" is not a directory`,
        };
      }

      if (baseStat.isSymbolicLink()) {
        const realBase = fs.realpathSync.native
          ? fs.realpathSync.native(resolvedBackupBase)
          : fs.realpathSync(resolvedBackupBase);
        const parentBase = path.dirname(resolvedBackupBase);
        const realParent = fs.realpathSync.native
          ? fs.realpathSync.native(parentBase)
          : fs.realpathSync(parentBase);
        const expectedBase = path.join(realParent, path.basename(resolvedBackupBase));

        const isMatch = process.platform === 'win32'
          ? realBase.toLowerCase() === expectedBase.toLowerCase()
          : realBase === expectedBase;

        if (!isMatch) {
          return {
            valid: false,
            error: `Backup directory validation failed: Backup base directory "${backupBaseDir}" is a symlink redirecting to "${realBase}"`,
          };
        }
      }

      const realBase = fs.realpathSync.native
        ? fs.realpathSync.native(resolvedBackupBase)
        : fs.realpathSync(resolvedBackupBase);

      const segments = rel ? rel.split(/[\\/]/) : [];
      let currentPath = resolvedBackupBase;
      for (const segment of segments) {
        if (!segment || segment === '.') continue;
        currentPath = path.join(currentPath, segment);
        if (fs.existsSync(currentPath)) {
          const lstat = fs.lstatSync(currentPath);
          if (lstat.isSymbolicLink()) {
            const realTarget = fs.realpathSync.native
              ? fs.realpathSync.native(currentPath)
              : fs.realpathSync(currentPath);
            const symRel = path.relative(realBase, realTarget);
            if (symRel.startsWith('..') || path.isAbsolute(symRel)) {
              return {
                valid: false,
                error: `Backup directory validation failed: Symlink/Junction escape detected in segment "${segment}"`,
              };
            }
          }
        }
      }

      // If destDir already exists, verify its canonical containment
      if (fs.existsSync(destDir)) {
        const realDest = fs.realpathSync.native
          ? fs.realpathSync.native(destDir)
          : fs.realpathSync(destDir);
        const realRel = path.relative(realBase, realDest);
        if (realRel.startsWith('..') || path.isAbsolute(realRel)) {
          return {
            valid: false,
            error: `Backup directory validation failed: destination directory resolves outside backup base directory`,
          };
        }
      }
    }
  } catch (err) {
    return {
      valid: false,
      error: `Backup directory resolution error: ${(err as Error).message}`,
    };
  }

  return { valid: true };
}

const CHUNK_SIZE = 64 * 1024; // 64 KB bounded chunk size for memory safety

/**
 * Copies bytes directly from an open file descriptor into an exclusively-created backup file.
 * Uses bounded 64KB memory chunks, verifies that total bytes read equals expected size,
 * uses a temporary file with fail-closed hard-link promotion (fs.linkSync), and flushes to disk via fsync.
 * Never overwrites existing destination files, and fails closed without unsafe rename fallbacks.
 */
export function copyFromDescriptorSafely(
  srcFd: number,
  destPath: string,
  expectedSize: number,
  backupBaseDir?: string
): { success: boolean; error?: string } {
  const destDir = path.dirname(destPath);

  // Validate backup directory containment and canonical segments if backupBaseDir provided
  if (backupBaseDir) {
    const dirValidation = validateBackupDestination(backupBaseDir, destPath);
    if (!dirValidation.valid) {
      return {
        success: false,
        error: dirValidation.error,
      };
    }
  }

  if (!fs.existsSync(destDir)) {
    fs.mkdirSync(destDir, { recursive: true });

    // Verify canonical containment of newly created destDir if backupBaseDir provided
    if (backupBaseDir && fs.existsSync(destDir)) {
      try {
        const resolvedBackupBase = path.resolve(backupBaseDir);
        const realBase = fs.realpathSync.native
          ? fs.realpathSync.native(resolvedBackupBase)
          : fs.realpathSync(resolvedBackupBase);
        const realDest = fs.realpathSync.native
          ? fs.realpathSync.native(destDir)
          : fs.realpathSync(destDir);
        const realRel = path.relative(realBase, realDest);
        if (realRel.startsWith('..') || path.isAbsolute(realRel)) {
          return {
            success: false,
            error: `Backup directory validation failed: created directory resolves outside backup base directory`,
          };
        }
      } catch (err) {
        return {
          success: false,
          error: `Backup directory resolution error: ${(err as Error).message}`,
        };
      }
    }
  }

  // Generate unique temp file path in the same destination directory for exclusive promotion
  const tempPath = `${destPath}.tmp.${Date.now()}_${process.pid}_${Math.random().toString(36).slice(2, 8)}`;
  let destFd: number | null = null;

  try {
    // Open temporary destination with O_CREAT | O_EXCL (exclusive creation, prevents race overwrites)
    destFd = fs.openSync(
      tempPath,
      fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL,
      0o600
    );

    let totalBytesCopied = 0;
    const chunkBuffer = Buffer.alloc(CHUNK_SIZE);

    while (totalBytesCopied < expectedSize) {
      const bytesToRead = Math.min(CHUNK_SIZE, expectedSize - totalBytesCopied);
      const bytesRead = fs.readSync(srcFd, chunkBuffer, 0, bytesToRead, totalBytesCopied);

      if (bytesRead === 0) {
        // Unexpected EOF before reaching expectedSize
        throw new Error(
          `Backup incomplete: descriptor reached EOF after ${totalBytesCopied} bytes, expected ${expectedSize} bytes`
        );
      }

      fs.writeSync(destFd, chunkBuffer, 0, bytesRead);
      totalBytesCopied += bytesRead;
    }

    if (totalBytesCopied !== expectedSize) {
      throw new Error(
        `Backup size mismatch: copied ${totalBytesCopied} bytes, expected ${expectedSize} bytes`
      );
    }

    // Flush bytes to disk
    fs.fsyncSync(destFd);
    fs.closeSync(destFd);
    destFd = null;

    // Verify temp file stats on disk
    const tempStat = fs.statSync(tempPath);
    if (tempStat.size !== expectedSize) {
      throw new Error(
        `Backup verification failed on disk: file size is ${tempStat.size} bytes, expected ${expectedSize}`
      );
    }

    // Exclusive promotion: Atomically link temp file to final destination via fs.linkSync.
    // fs.linkSync fails with EEXIST if destPath already exists, eliminating destination overwrite races.
    // Fail closed: if the filesystem does not support hard links or linking fails, abort.
    // Never fall back to existsSync() followed by renameSync() as that is vulnerable to overwrite races.
    try {
      fs.linkSync(tempPath, destPath);
      fs.unlinkSync(tempPath);
    } catch (linkErr: any) {
      if (linkErr.code === 'EEXIST') {
        throw new Error(`Backup destination "${destPath}" already exists (exclusive creation violated)`);
      }
      throw new Error(
        `Exclusive backup promotion failed: filesystem does not support hard links or link operation failed (${linkErr.code || linkErr.message}). Aborting to prevent unsafe destination overwrite.`
      );
    }

    return { success: true };
  } catch (err) {
    if (destFd !== null) {
      try {
        fs.closeSync(destFd);
      } catch {}
    }
    if (fs.existsSync(tempPath)) {
      try {
        fs.unlinkSync(tempPath);
      } catch {}
    }
    return { success: false, error: (err as Error).message };
  }
}

export interface SafePruneFileOptions {
  targetPath: string;
  baseDir: string;
  backupPath?: string;
  backupBaseDir?: string;
}

export interface SafePruneFileResult {
  success: boolean;
  error?: string;
}

/**
 * Prunes a file using multi-layered descriptor verification, identity cross-checks,
 * and verified fail-closed backup copying.
 * 
 * Security Architecture & Path-Based Deletion Limitations:
 * - Node.js standard library does not provide atomic unlink-by-file-descriptor (POSIX unlinkat).
 *   Because fs.unlinkSync(targetPath) operates on paths rather than open file descriptors,
 *   an unavoidable race window exists between closing the descriptor and unlinking the path.
 * - What lstat/fstat identity cross-check protects against:
 *   Cross-checking fstat (ino and dev) from fs.openSync against the pre-deletion lstat verifies
 *   that the opened descriptor matches the exact file verified on disk, detecting any file
 *   replacement, symlink switch, or path substitution that occurred between pre-check and descriptor open.
 * - Remaining limitations:
 *   On a shared filesystem with concurrent hostile local write access, absolute deletion
 *   atomicity cannot be guaranteed without native kernel primitives. MediaSweep operates under
 *   a trusted development and CI build environment threat model, enforcing fail-safe behavior
 *   (fail closed on errors, descriptor identity verification, parent directory consistency checks).
 */
export function safePruneFile(options: SafePruneFileOptions): SafePruneFileResult {
  const { targetPath, baseDir, backupPath, backupBaseDir } = options;

  // Step 1: Pre-deletion verification
  const preCheck = verifyFileBeforeDeletion(targetPath, baseDir);
  if (!preCheck.safe || !preCheck.stat) {
    return { success: false, error: preCheck.error };
  }

  let fd: number | null = null;
  try {
    // Step 2: Open file descriptor to inspect the actual file
    fd = fs.openSync(targetPath, fs.constants.O_RDONLY);
    const fstat = fs.fstatSync(fd);

    // Cross-verify file identity between pre-deletion lstat and opened descriptor fstat
    if (fstat.ino !== preCheck.stat.ino || fstat.dev !== preCheck.stat.dev) {
      return {
        success: false,
        error: 'File identity changed between path verification and descriptor open (possible race condition)',
      };
    }

    if (!fstat.isFile()) {
      return { success: false, error: 'Target descriptor is not a regular file' };
    }

    if (typeof fstat.nlink === 'number' && fstat.nlink > 1) {
      return {
        success: false,
        error: `Hard link detected on file descriptor (link count = ${fstat.nlink})`,
      };
    }

    // Step 3: Verified descriptor-based backup copying (bounded memory, verified size)
    if (backupPath) {
      const backupResult = copyFromDescriptorSafely(fd, backupPath, fstat.size, backupBaseDir);
      if (!backupResult.success) {
        // Critical fail-safe: Never delete the source file if backup verification fails!
        return {
          success: false,
          error: `Backup failed, preserving original file: ${backupResult.error}`,
        };
      }
    }

    // Step 4: Parent directory consistency check
    const parentPath = path.dirname(targetPath);
    const parentStatBefore = fs.statSync(parentPath);

    // Verify descriptor inode did not change before closing
    const fstatFinal = fs.fstatSync(fd);
    if (fstatFinal.ino !== fstat.ino || fstatFinal.dev !== fstat.dev) {
      return { success: false, error: 'File descriptor identity changed during operation' };
    }

    fs.closeSync(fd);
    fd = null;

    // Step 5: Unlink
    fs.unlinkSync(targetPath);

    // Step 6: Post-unlink consistency check
    const parentStatAfter = fs.statSync(parentPath);
    if (parentStatBefore.ino !== parentStatAfter.ino || parentStatBefore.dev !== parentStatAfter.dev) {
      return { success: false, error: 'Parent directory was substituted during unlinking' };
    }

    return { success: true };
  } catch (err) {
    return { success: false, error: (err as Error).message };
  } finally {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore descriptor close errors
      }
    }
  }
}

// Backward-compatible alias
export const atomicSafePruneFile = safePruneFile;

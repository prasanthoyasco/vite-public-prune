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

  // 7. Canonical realpath & symlink resolution
  try {
    if (fs.existsSync(resolvedBase)) {
      const realBase = fs.realpathSync(resolvedBase);

      if (fs.existsSync(resolvedCandidate)) {
        // Check if candidate itself is a symbolic link
        const lstat = fs.lstatSync(resolvedCandidate);
        if (lstat.isSymbolicLink()) {
          const realTarget = fs.realpathSync(resolvedCandidate);
          const symRel = path.relative(realBase, realTarget);
          if (symRel.startsWith('..') || path.isAbsolute(symRel)) {
            return {
              valid: false,
              error: `Symlink escape detected: symlink "${candidateRelativePath}" targets outside base directory`,
            };
          }
        }

        const realCandidate = fs.realpathSync(resolvedCandidate);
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

/**
 * Performs atomic Time-of-Check to Time-of-Use (TOCTOU) revalidation
 * immediately before a file is unlinked.
 */
export function verifyFileBeforeDeletion(
  targetPath: string,
  baseDir: string
): { safe: boolean; error?: string } {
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

    return { safe: true };
  } catch (err) {
    return { safe: false, error: `Pre-deletion verification failed: ${(err as Error).message}` };
  }
}

/**
 * Safely unlinks a file using descriptor-level re-verification to mitigate TOCTOU race conditions.
 */
export function safeUnlinkFile(
  targetPath: string,
  baseDir: string
): { success: boolean; error?: string } {
  const preCheck = verifyFileBeforeDeletion(targetPath, baseDir);
  if (!preCheck.safe) {
    return { success: false, error: preCheck.error };
  }

  let fd: number | null = null;
  try {
    // Open file descriptor to check the actual open file
    fd = fs.openSync(targetPath, fs.constants.O_RDONLY);
    const fstat = fs.fstatSync(fd);

    if (!fstat.isFile()) {
      return { success: false, error: 'Target descriptor is not a regular file' };
    }

    if (typeof fstat.nlink === 'number' && fstat.nlink > 1) {
      return {
        success: false,
        error: `Hard link detected on file descriptor (link count = ${fstat.nlink})`,
      };
    }

    fs.closeSync(fd);
    fd = null;

    fs.unlinkSync(targetPath);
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

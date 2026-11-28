import fs from 'node:fs';
import path from 'node:path';
import fg from 'fast-glob';
import { DEFAULT_SCAN_EXTENSIONS } from './defaults.js';

export interface CodeSearchIndex {
  /** Set of all unique words/tokens found across all source files */
  tokens: Set<string>;
  /** Concatenated contents for regex and substring searches */
  combinedSource: string;
  /** Number of source files scanned */
  scannedFilesCount: number;
}

/**
 * Normalizes a file path to POSIX format (forward slashes).
 */
export function toPosix(filePath: string): string {
  return filePath.split(path.sep).join('/');
}

/**
 * Builds a search index from all source files in the specified source directories.
 */
export async function buildCodeSearchIndex(
  srcDirs: string[],
  scanExtensions: string[] = DEFAULT_SCAN_EXTENSIONS,
  cwd: string = process.cwd(),
  additionalContent: string[] = []
): Promise<CodeSearchIndex> {
  const patterns: string[] = [];

  for (const dir of srcDirs) {
    const absDir = path.isAbsolute(dir) ? dir : path.join(cwd, dir);
    if (!fs.existsSync(absDir)) continue;

    const stat = fs.statSync(absDir);
    if (stat.isDirectory()) {
      const extGlob = scanExtensions.map((e) => e.replace(/^\./, '')).join(',');
      patterns.push(`${toPosix(dir)}/**/*.{${extGlob}}`);
    } else {
      patterns.push(toPosix(dir));
    }
  }

  // Also match root index.html if present
  if (fs.existsSync(path.join(cwd, 'index.html')) && !srcDirs.includes('index.html')) {
    patterns.push('index.html');
  }

  const files = await fg(patterns, {
    cwd,
    dot: false,
    absolute: true,
    ignore: ['**/node_modules/**', '**/dist/**', '**/.git/**', '**/.next/**', '**/.nuxt/**'],
  });

  const tokens = new Set<string>();
  const sourceChunks: string[] = [];

  for (const file of files) {
    try {
      const content = fs.readFileSync(file, 'utf-8');
      sourceChunks.push(content);

      // Fast tokenization for words, filenames, paths
      // Extracts tokens matching alphanumeric, dashes, underscores, slashes, and dots
      const matches = content.match(/[A-Za-z0-9_\-\./]+/g);
      if (matches) {
        for (const token of matches) {
          tokens.add(token);
        }
      }
    } catch {
      // Ignore unreadable files
    }
  }

  for (const content of additionalContent) {
    sourceChunks.push(content);
    const matches = content.match(/[A-Za-z0-9_\-\./]+/g);
    if (matches) {
      for (const token of matches) {
        tokens.add(token);
      }
    }
  }

  const combinedSource = sourceChunks.join('\n');

  return {
    tokens,
    combinedSource,
    scannedFilesCount: files.length,
  };
}

/**
 * Checks whether an asset is referenced in the code index.
 * Matches:
 * 1. Exact relative path: e.g. "images/banner.png"
 * 2. URL path: e.g. "/images/banner.png"
 * 3. Filename if unique: e.g. "banner.png"
 * 4. Substring in combined source (handles query strings, hashes, templates like `/images/banner.png?v=1`)
 */
export function isAssetReferenced(
  relativePath: string,
  fileName: string,
  index: CodeSearchIndex
): boolean {
  const urlPath = `/${relativePath}`;

  // 1. Quick token match
  if (index.tokens.has(relativePath) || index.tokens.has(urlPath)) {
    return true;
  }

  // 2. Direct exact or template substring checks in combined content
  if (
    index.combinedSource.includes(relativePath) ||
    index.combinedSource.includes(urlPath)
  ) {
    return true;
  }

  // 3. Check for encoded URI paths (e.g., spaces converted to %20)
  const encodedRel = encodeURI(relativePath);
  if (encodedRel !== relativePath && index.combinedSource.includes(encodedRel)) {
    return true;
  }

  // 4. Filename check with boundaries (to avoid matching partial words)
  // e.g. reference to "hero.png" inside import or path
  if (fileName.length >= 4) {
    // Escape regex special chars in filename
    const escapedName = fileName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const regex = new RegExp(`['"\`/(]${escapedName}['"\`?\\s)]`, 'i');
    if (regex.test(index.combinedSource)) {
      return true;
    }
  }

  return false;
}

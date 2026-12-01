import fs from 'node:fs';
import path from 'node:path';
import { DEFAULT_SCAN_EXTENSIONS } from './defaults.js';
import { walkFiles } from './glob.js';
import type { AssetInfo } from './types.js';

const DEFAULT_IGNORED_SOURCE_DIRS = ['node_modules', 'dist', '.git', '.next', '.nuxt'];

export interface CodeSearchIndex {
  /** Set of all unique words/tokens found across all source files */
  tokens: Set<string>;
  /** Set of explicit URLs extracted from CSS url() and HTML attributes */
  extractedUrls: Set<string>;
  /** Set of dynamic directory prefixes detected in template literals or string concatenation */
  dynamicPrefixes: Set<string>;
  /** Concatenated contents for regex and substring searches */
  combinedSource: string;
  /** Files that failed to read (permissions, locks, etc.) */
  unreadableFiles: string[];
  /** Number of source files successfully scanned */
  scannedFilesCount: number;
}

/**
 * Normalizes a file path to POSIX format (forward slashes).
 */
export function toPosix(filePath: string): string {
  return filePath.split(path.sep).join('/');
}

/**
 * Strips URL query parameters (?v=...) and hash fragments (#...) from an asset URL.
 */
export function cleanUrl(url: string): string {
  return url.split(/[?#]/)[0].trim();
}

/**
 * Extracts URLs and candidate references from CSS url() calls, HTML srcset attributes,
 * and dynamic template literals.
 */
export function extractStructuredReferences(content: string): {
  urls: string[];
  dynamicPrefixes: string[];
} {
  const urls: string[] = [];
  const dynamicPrefixes: string[] = [];

  // 1. CSS url(...) references: url('...'), url("..."), url(...)
  const cssUrlRegex = /url\(\s*(?:['"]?)([^'")]+)(?:['"]?)\s*\)/gi;
  let match: RegExpExecArray | null;
  while ((match = cssUrlRegex.exec(content)) !== null) {
    const raw = match[1].trim();
    if (!raw.startsWith('data:') && !raw.startsWith('http:') && !raw.startsWith('https:')) {
      const cleaned = cleanUrl(raw);
      urls.push(cleaned);
      urls.push(cleaned.replace(/^\/+/, '')); // without leading slash
    }
  }

  // 2. HTML srcset attributes: srcset="img1.jpg 1x, img2.jpg 2x" or <source srcset="...">
  const srcsetRegex = /srcset\s*=\s*['"]([^'"]+)['"]/gi;
  while ((match = srcsetRegex.exec(content)) !== null) {
    const candidates = match[1].split(',');
    for (const candidate of candidates) {
      const parts = candidate.trim().split(/\s+/);
      if (parts[0]) {
        const cleaned = cleanUrl(parts[0]);
        urls.push(cleaned);
        urls.push(cleaned.replace(/^\/+/, ''));
      }
    }
  }

  // 3. HTML video/audio poster, src, href, data-src attributes
  const attrRegex = /(?:poster|src|href|data-src|content)\s*=\s*['"]([^'"]+)['"]/gi;
  while ((match = attrRegex.exec(content)) !== null) {
    const raw = match[1].trim();
    if (!raw.startsWith('http:') && !raw.startsWith('https:') && !raw.startsWith('data:')) {
      const cleaned = cleanUrl(raw);
      urls.push(cleaned);
      urls.push(cleaned.replace(/^\/+/, ''));
    }
  }

  // 4. Dynamic template literal directory prefixes
  // e.g. `/icons/${name}.svg` or `/images/${id}` or '/icons/' + name or `./media/${file}`
  const dynamicTemplateRegex = /[`'"]([A-Za-z0-9_\-\./]+(?:\/))(?:\$|['"]\s*\+)/g;
  while ((match = dynamicTemplateRegex.exec(content)) !== null) {
    const prefix = match[1].replace(/^\/+/, '');
    if (prefix && prefix.includes('/')) {
      dynamicPrefixes.push(prefix);
    }
  }

  return { urls, dynamicPrefixes };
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
  const filesSet = new Set<string>();

  for (const dir of srcDirs) {
    const absDir = path.isAbsolute(dir) ? dir : path.join(cwd, dir);
    if (!fs.existsSync(absDir)) continue;

    const stat = fs.statSync(absDir);
    if (stat.isDirectory()) {
      const discovered = walkFiles(absDir, {
        dot: false,
        absolute: true,
        extensions: scanExtensions,
        ignoreDirs: DEFAULT_IGNORED_SOURCE_DIRS,
      });
      for (const file of discovered) {
        filesSet.add(file);
      }
    } else if (stat.isFile()) {
      filesSet.add(absDir);
    }
  }

  // Also check for index.html in cwd if not already included
  const indexHtmlPath = path.join(cwd, 'index.html');
  if (fs.existsSync(indexHtmlPath)) {
    try {
      if (fs.statSync(indexHtmlPath).isFile()) {
        filesSet.add(indexHtmlPath);
      }
    } catch {
      // Ignore stat errors on index.html
    }
  }

  const files = Array.from(filesSet);

  const tokens = new Set<string>();
  const extractedUrls = new Set<string>();
  const dynamicPrefixes = new Set<string>();
  const sourceChunks: string[] = [];
  const unreadableFiles: string[] = [];

  for (const file of files) {
    try {
      const content = fs.readFileSync(file, 'utf-8');
      sourceChunks.push(content);

      // Fast tokenization
      const matches = content.match(/[A-Za-z0-9_\-\./]+/g);
      if (matches) {
        for (const token of matches) {
          tokens.add(token);
        }
      }

      // Extract structured references (CSS urls, srcset, HTML attributes, dynamic prefixes)
      const structured = extractStructuredReferences(content);
      for (const u of structured.urls) extractedUrls.add(u);
      for (const p of structured.dynamicPrefixes) dynamicPrefixes.add(p);
    } catch {
      unreadableFiles.push(file);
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
    const structured = extractStructuredReferences(content);
    for (const u of structured.urls) extractedUrls.add(u);
    for (const p of structured.dynamicPrefixes) dynamicPrefixes.add(p);
  }

  const combinedSource = sourceChunks.join('\n');

  return {
    tokens,
    extractedUrls,
    dynamicPrefixes,
    combinedSource,
    unreadableFiles,
    scannedFilesCount: files.length - unreadableFiles.length,
  };
}

export interface AssetMatchOptions {
  /** Optional base path (e.g. '/subpath/' from vite config) */
  base?: string;
}

/**
 * Checks whether an asset is referenced in the code index.
 * Matches:
 * 1. Exact relative path: e.g. "images/banner.png"
 * 2. Root-relative URL path: e.g. "/images/banner.png"
 * 3. Base-prefixed path: e.g. "/subpath/images/banner.png"
 * 4. Extracted CSS url() and HTML srcset / poster / src attributes
 * 5. Dynamic template directory prefixes: e.g. `/icons/${name}.svg`
 * 6. URI encoded variants: e.g. "my%20folder/image.png"
 * 7. Substring and boundary checks in combined source
 */
export function isAssetReferenced(
  asset: AssetInfo,
  index: CodeSearchIndex,
  options: AssetMatchOptions = {}
): boolean {
  const { relativePath, fileName } = asset;
  const urlPath = `/${relativePath}`;
  const dotRelativePath = `./${relativePath}`;

  // 1. Exact matches in token set or extracted structured URLs
  if (
    index.tokens.has(relativePath) ||
    index.tokens.has(urlPath) ||
    index.extractedUrls.has(relativePath) ||
    index.extractedUrls.has(urlPath)
  ) {
    return true;
  }

  // 2. Base path support (e.g. Vite's base: '/my-app/')
  if (options.base && options.base !== '/') {
    const cleanBase = options.base.endsWith('/') ? options.base : `${options.base}/`;
    const basePrefixed = `${cleanBase}${relativePath}`;
    if (index.tokens.has(basePrefixed) || index.extractedUrls.has(basePrefixed) || index.combinedSource.includes(basePrefixed)) {
      return true;
    }
  }

  // 3. Substring checks in combined source (handles query strings & hashes, e.g. `/banner.png?v=2`)
  if (
    index.combinedSource.includes(relativePath) ||
    index.combinedSource.includes(urlPath) ||
    index.combinedSource.includes(dotRelativePath)
  ) {
    return true;
  }

  // 4. URL encoding handling (spaces, special characters)
  const encodedRel = encodeURI(relativePath);
  if (encodedRel !== relativePath) {
    if (
      index.tokens.has(encodedRel) ||
      index.extractedUrls.has(encodedRel) ||
      index.combinedSource.includes(encodedRel) ||
      index.combinedSource.includes(`/${encodedRel}`)
    ) {
      return true;
    }
  }

  // 5. Dynamic directory prefix protection
  // If the code contains dynamic expressions like `/icons/${...}` or `icons/` + ...,
  // any asset inside that directory is conservatively preserved!
  for (const prefix of index.dynamicPrefixes) {
    if (relativePath.startsWith(prefix) || relativePath.startsWith(prefix.replace(/^\/+/, ''))) {
      return true;
    }
  }

  // 6. Filename check with word boundaries (for root-level assets, e.g. imported or referenced directly)
  if (!relativePath.includes('/') && fileName.length >= 4) {
    const escapedName = fileName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const regex = new RegExp(`['"\`/(]${escapedName}['"\`?\\s)#]`, 'i');
    if (regex.test(index.combinedSource)) {
      return true;
    }
  }

  return false;
}

import fs from 'node:fs';
import path from 'node:path';
import fg from 'fast-glob';
import {
  DEFAULT_ASSET_EXTENSIONS,
  DEFAULT_PRESERVE_PATTERNS,
  DEFAULT_SCAN_EXTENSIONS,
} from './defaults.js';
import { buildCodeSearchIndex, isAssetReferenced, toPosix } from './scanner.js';
import type { AssetInfo, ScanOptions, ScanResult } from './types.js';

/**
 * Resolves all assets in publicDir and determines which are referenced, unreferenced, or preserved.
 */
export async function scanAssets(options: ScanOptions): Promise<ScanResult> {
  const cwd = options.cwd || process.cwd();
  const publicDir = path.isAbsolute(options.publicDir)
    ? options.publicDir
    : path.join(cwd, options.publicDir);

  const srcDirs = options.srcDirs && options.srcDirs.length > 0 ? options.srcDirs : ['src'];
  const assetExtensions = options.assetExtensions || DEFAULT_ASSET_EXTENSIONS;
  const preservePatterns = options.preserve || DEFAULT_PRESERVE_PATTERNS;
  const scanExtensions = options.scanExtensions || DEFAULT_SCAN_EXTENSIONS;

  if (!fs.existsSync(publicDir)) {
    return {
      referencedAssets: [],
      unreferencedAssets: [],
      preservedAssets: [],
      allAssets: [],
      unreadableFiles: [],
      totalBytes: 0,
      unreferencedBytes: 0,
      savingsPercentage: 0,
    };
  }

  // 1. Collect all assets in public directory
  const extGlob = assetExtensions.map((e) => e.replace(/^\./, '')).join(',');
  const assetFiles = await fg(`**/*.{${extGlob}}`, {
    cwd: publicDir,
    dot: true,
    absolute: false,
  });

  // Also collect non-media preserve files (e.g., robots.txt, CNAME)
  const preserveFiles = await fg(preservePatterns, {
    cwd: publicDir,
    dot: true,
    absolute: false,
  });

  const allRelativePaths = Array.from(new Set([...assetFiles, ...preserveFiles]));

  // Build AssetInfo for each file
  const allAssets: AssetInfo[] = [];
  for (const rel of allRelativePaths) {
    const fullPath = path.join(publicDir, rel);
    try {
      const stat = fs.statSync(fullPath);
      if (!stat.isFile()) continue;

      const posixRel = toPosix(rel);
      allAssets.push({
        path: fullPath,
        relativePath: posixRel,
        urlPath: `/${posixRel}`,
        fileName: path.basename(rel),
        size: stat.size,
        extension: path.extname(rel).toLowerCase(),
      });
    } catch {
      // Skip unreadable files
    }
  }

  // 2. Build code index from source files
  const searchIndex = await buildCodeSearchIndex(
    srcDirs,
    scanExtensions,
    cwd,
    options.additionalContent
  );

  const referencedAssets: AssetInfo[] = [];
  const unreferencedAssets: AssetInfo[] = [];
  const preservedAssets: AssetInfo[] = [];

  // Check matching for preserve patterns using fast-glob match
  const preservedSet = new Set(
    fg.sync(preservePatterns, {
      cwd: publicDir,
      dot: true,
    }).map(toPosix)
  );

  for (const asset of allAssets) {
    if (preservedSet.has(asset.relativePath) || preservedSet.has(asset.fileName)) {
      preservedAssets.push(asset);
    } else if (isAssetReferenced(asset, searchIndex, { base: options.base })) {
      referencedAssets.push(asset);
    } else {
      unreferencedAssets.push(asset);
    }
  }

  const totalBytes = allAssets.reduce((sum, a) => sum + a.size, 0);
  const unreferencedBytes = unreferencedAssets.reduce((sum, a) => sum + a.size, 0);
  const savingsPercentage = totalBytes > 0 ? (unreferencedBytes / totalBytes) * 100 : 0;

  return {
    referencedAssets,
    unreferencedAssets,
    preservedAssets,
    allAssets,
    unreadableFiles: searchIndex.unreadableFiles,
    totalBytes,
    unreferencedBytes,
    savingsPercentage: Math.round(savingsPercentage * 10) / 10,
  };
}

import fs from 'node:fs';
import path from 'node:path';
import {
  DEFAULT_ASSET_EXTENSIONS,
  DEFAULT_PRESERVE_PATTERNS,
  DEFAULT_SCAN_EXTENSIONS,
} from './defaults.js';
import { globToRegExp, matchesAnyGlob, walkFiles } from './glob.js';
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

  // 1. Collect all assets and preserved files in public directory (single walk)
  const extSet = new Set(
    assetExtensions.map((e) => (e.startsWith('.') ? e.toLowerCase() : `.${e.toLowerCase()}`))
  );
  const preserveMatchers = preservePatterns.map(globToRegExp);
  const allRelativePaths = walkFiles(publicDir, { dot: true, absolute: false });

  // Build AssetInfo for each tracked or preserved file
  const allAssets: AssetInfo[] = [];
  const preservedSet = new Set<string>();
  for (const rel of allRelativePaths) {
    const posixRel = toPosix(rel);
    const fileName = path.basename(rel);
    const ext = path.extname(rel).toLowerCase();
    const isPreserved =
      matchesAnyGlob(posixRel, preserveMatchers) || matchesAnyGlob(fileName, preserveMatchers);
    const isTrackedAsset = extSet.has(ext);

    if (!isTrackedAsset && !isPreserved) {
      continue;
    }

    const fullPath = path.join(publicDir, rel);
    try {
      const stat = fs.statSync(fullPath);
      if (!stat.isFile()) continue;

      if (isPreserved) {
        preservedSet.add(posixRel);
      }

      allAssets.push({
        path: fullPath,
        relativePath: posixRel,
        urlPath: `/${posixRel}`,
        fileName,
        size: stat.size,
        extension: ext,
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

  for (const asset of allAssets) {
    if (preservedSet.has(asset.relativePath)) {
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

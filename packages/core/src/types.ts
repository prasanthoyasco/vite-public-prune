export interface AssetInfo {
  /** Full absolute path to the asset file */
  path: string;
  /** Path relative to the public directory (POSIX style, e.g. "images/banner.png") */
  relativePath: string;
  /** Normalized URL path (e.g. "/images/banner.png") */
  urlPath: string;
  /** Filename without path (e.g. "banner.png") */
  fileName: string;
  /** Size in bytes */
  size: number;
  /** File extension with dot (e.g. ".png") */
  extension: string;
}

export interface ScanOptions {
  /** Public assets directory (default: 'public') */
  publicDir: string;
  /** Directories to scan for references (e.g. ['src', 'index.html']) */
  srcDirs?: string[];
  /** File extensions to scan in source code for references */
  scanExtensions?: string[];
  /** Asset extensions to analyze (defaults to common media, font, document types) */
  assetExtensions?: string[];
  /** Globs to always preserve and never prune (e.g. ['robots.txt', 'favicon.ico']) */
  preserve?: string[];
  /** Base public URL path (e.g. '/' or '/subpath/') */
  base?: string;
  /** Working directory (default: process.cwd()) */
  cwd?: string;
  /** Additional custom text or bundle chunks to search for references */
  additionalContent?: string[];
}

export interface ScanResult {
  /** Assets that are referenced in source code or bundles */
  referencedAssets: AssetInfo[];
  /** Assets that are unreferenced and safe to prune */
  unreferencedAssets: AssetInfo[];
  /** Assets preserved due to safelist/glob matching */
  preservedAssets: AssetInfo[];
  /** All inspected assets */
  allAssets: AssetInfo[];
  /** Source files that failed to read (assets may be preserved conservatively) */
  unreadableFiles: string[];
  /** Total bytes of all inspected assets */
  totalBytes: number;
  /** Total bytes of unreferenced assets */
  unreferencedBytes: number;
  /** Percentage of media bytes that can be saved */
  savingsPercentage: number;
}

export interface PruneOptions {
  /** Directory where files should be removed from (e.g. 'dist' or 'public') */
  targetDir: string;
  /** Unreferenced assets to prune */
  assets: AssetInfo[];
  /** Whether to simulate without deleting files */
  dryRun?: boolean;
  /** Optional directory to move pruned files into instead of deleting */
  backupDir?: string;
}

export interface PruneResult {
  /** Paths of successfully pruned or backed up files */
  pruned: string[];
  /** Files that failed to prune */
  failed: { path: string; error: string }[];
  /** Total bytes pruned */
  prunedBytes: number;
  /** Whether this was a dry run */
  dryRun: boolean;
  /** Backup directory used, if any */
  backupDir?: string;
}

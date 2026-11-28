/**
 * Common files in public/ that should by default never be pruned.
 */
export const DEFAULT_PRESERVE_PATTERNS = [
  'robots.txt',
  'sitemap*.xml',
  'favicon.ico',
  'favicon.svg',
  'favicon*.png',
  'apple-touch-icon*.png',
  'manifest*.json',
  'manifest*.webmanifest',
  'site.webmanifest',
  'CNAME',
  '_headers',
  '_redirects',
  '.well-known/**',
];

/**
 * Standard media, font, and document extensions tracked by MediaSweep.
 */
export const DEFAULT_ASSET_EXTENSIONS = [
  // Images
  '.png',
  '.jpg',
  '.jpeg',
  '.webp',
  '.avif',
  '.gif',
  '.svg',
  '.ico',
  '.bmp',
  '.tiff',
  // Videos & Audio
  '.mp4',
  '.webm',
  '.ogv',
  '.mov',
  '.mp3',
  '.wav',
  '.ogg',
  '.aac',
  '.flac',
  // Documents & Data
  '.pdf',
  // Fonts
  '.woff',
  '.woff2',
  '.ttf',
  '.eot',
  '.otf',
];

/**
 * Extensions of source files that could contain asset references.
 */
export const DEFAULT_SCAN_EXTENSIONS = [
  '.js',
  '.jsx',
  '.ts',
  '.tsx',
  '.mjs',
  '.cjs',
  '.vue',
  '.svelte',
  '.astro',
  '.html',
  '.htm',
  '.css',
  '.scss',
  '.sass',
  '.less',
  '.styl',
  '.json',
  '.md',
  '.mdx',
  '.yaml',
  '.yml',
];

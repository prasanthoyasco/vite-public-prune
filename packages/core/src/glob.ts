import fs from 'node:fs';
import path from 'node:path';

/**
 * Compiles a glob sub-expression into a RegExp source string.
 * Designed to be paired with the `s` (dotAll) flag so `**` matches line terminators
 * (`\n`, `\r`, `\u2028`, `\u2029`), preventing CWE-185 / CVE-2026-138148 newline bypasses.
 */
function compileGlobSegment(pattern: string): string {
  let regex = '';
  let i = 0;

  while (i < pattern.length) {
    const ch = pattern[i];

    // Globstar: **
    if (ch === '*' && pattern[i + 1] === '*') {
      let end = i + 2;
      while (end < pattern.length && pattern[end] === '*') {
        end++;
      }

      const prevIsSlashOrStart = i === 0 || pattern[i - 1] === '/';
      const nextIsSlash = pattern[end] === '/';
      const nextIsEnd = end === pattern.length;

      if (prevIsSlashOrStart && nextIsSlash) {
        // Matches zero or more directory segments (e.g. "**/foo" or "a/**/b")
        regex += '(?:.*/)?';
        i = end + 1;
        continue;
      }

      if (prevIsSlashOrStart && nextIsEnd) {
        // Trailing "**" (e.g. ".well-known/**" or "**")
        regex += '.*';
        i = end;
        continue;
      }

      regex += '.*';
      i = end;
      continue;
    }

    // Single-segment wildcard: *
    if (ch === '*') {
      regex += '[^/]*';
      i++;
      continue;
    }

    // Single non-slash character: ?
    if (ch === '?') {
      regex += '[^/]';
      i++;
      continue;
    }

    // Character class: [abc], [a-z], [!a-z]
    if (ch === '[') {
      const closeIdx = pattern.indexOf(']', i + 1);
      if (closeIdx !== -1) {
        let body = pattern.slice(i + 1, closeIdx);
        if (body.startsWith('!') || body.startsWith('^')) {
          body = `^${body.slice(1)}`;
        }
        regex += `[${body}]`;
        i = closeIdx + 1;
        continue;
      }
      regex += '\\[';
      i++;
      continue;
    }

    // Brace expansion: {a,b,c}
    if (ch === '{') {
      let depth = 1;
      let j = i + 1;
      const parts: string[] = [];
      let currentStart = i + 1;

      while (j < pattern.length && depth > 0) {
        if (pattern[j] === '{') {
          depth++;
        } else if (pattern[j] === '}') {
          depth--;
          if (depth === 0) {
            parts.push(pattern.slice(currentStart, j));
          }
        } else if (pattern[j] === ',' && depth === 1) {
          parts.push(pattern.slice(currentStart, j));
          currentStart = j + 1;
        }
        j++;
      }

      if (depth === 0 && parts.length > 0) {
        const compiled = parts.map((part) => compileGlobSegment(part));
        regex += `(?:${compiled.join('|')})`;
        i = j;
        continue;
      }

      regex += '\\{';
      i++;
      continue;
    }

    // Escape RegExp metacharacters
    if ('\\^$.|+()[]{}'.includes(ch)) {
      regex += `\\${ch}`;
    } else {
      regex += ch;
    }
    i++;
  }

  return regex;
}

/**
 * Compiles a glob pattern into a RegExp with the `s` (dotAll) flag enabled.
 */
export function globToRegExp(pattern: string): RegExp {
  const normalized = pattern
    .trim()
    .replace(/\\/g, '/')
    .replace(/^\.\//, '')
    .replace(/\/{2,}/g, '/')
    .replace(/(\*\*\/)+/g, '**/')
    .replace(/(\/\*\*)+$/g, '/**');

  const source = compileGlobSegment(normalized);
  return new RegExp(`^${source}$`, 's');
}

/**
 * Tests whether a POSIX file path matches a single glob pattern.
 */
export function matchesGlob(filePath: string, pattern: string | RegExp): boolean {
  const normalized = filePath.replace(/\\/g, '/').replace(/^\.\//, '');
  const regex = typeof pattern === 'string' ? globToRegExp(pattern) : pattern;
  return regex.test(normalized);
}

/**
 * Tests whether a POSIX file path matches any of the provided glob patterns or compiled RegExps.
 */
export function matchesAnyGlob(filePath: string, patterns: ReadonlyArray<string | RegExp>): boolean {
  const normalized = filePath.replace(/\\/g, '/').replace(/^\.\//, '');
  for (const pattern of patterns) {
    const regex = typeof pattern === 'string' ? globToRegExp(pattern) : pattern;
    if (regex.test(normalized)) {
      return true;
    }
  }
  return false;
}

export interface WalkFilesOptions {
  /** Include dotfiles and dot-directories (default: false) */
  dot?: boolean;
  /** Return absolute filesystem paths instead of POSIX paths relative to rootDir (default: false) */
  absolute?: boolean;
  /** Only include files matching these extensions (case-insensitive, with or without leading dot) */
  extensions?: string[];
  /** Directory names to skip without descending (e.g. ['node_modules', 'dist', '.git']) */
  ignoreDirs?: string[];
  /** Additional glob patterns to exclude */
  ignorePatterns?: string[];
}

/**
 * Recursively walks a directory using native Node `fs` APIs (zero external glob dependencies).
 */
export function walkFiles(rootDir: string, options: WalkFilesOptions = {}): string[] {
  const {
    dot = false,
    absolute = false,
    extensions,
    ignoreDirs = [],
    ignorePatterns = [],
  } = options;

  if (!fs.existsSync(rootDir)) {
    return [];
  }

  const extSet = extensions
    ? new Set(extensions.map((e) => (e.startsWith('.') ? e.toLowerCase() : `.${e.toLowerCase()}`)))
    : null;
  const ignoreDirSet = new Set(ignoreDirs);
  const ignoreRegexes = ignorePatterns.map(globToRegExp);
  const results: string[] = [];

  function visit(currentDir: string, relPrefix: string): void {
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(currentDir, { withFileTypes: true });
    } catch {
      return;
    }

    for (const entry of entries) {
      if (!dot && entry.name.startsWith('.')) {
        continue;
      }

      const relPosix = relPrefix ? `${relPrefix}/${entry.name}` : entry.name;
      const fullPath = path.join(currentDir, entry.name);

      if (entry.isDirectory()) {
        if (ignoreDirSet.has(entry.name)) {
          continue;
        }
        if (
          ignoreRegexes.length > 0 &&
          ignoreRegexes.some((re) => re.test(relPosix) || re.test(`${relPosix}/`))
        ) {
          continue;
        }
        visit(fullPath, relPosix);
        continue;
      }

      let isRegularFile = entry.isFile();
      if (!isRegularFile && entry.isSymbolicLink()) {
        try {
          isRegularFile = fs.statSync(fullPath).isFile();
        } catch {
          isRegularFile = false;
        }
      }

      if (!isRegularFile) {
        continue;
      }

      if (ignoreRegexes.length > 0 && ignoreRegexes.some((re) => re.test(relPosix))) {
        continue;
      }

      if (extSet && !extSet.has(path.extname(entry.name).toLowerCase())) {
        continue;
      }

      results.push(absolute ? fullPath : relPosix);
    }
  }

  visit(rootDir, '');
  return results;
}

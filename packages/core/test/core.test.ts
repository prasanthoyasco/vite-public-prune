import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import {
  scanAssets,
  pruneAssets,
  formatBytes,
  DEFAULT_PRESERVE_PATTERNS,
} from '../src/index.js';

describe('@mediasweep/core', () => {
  const testDir = path.join(__dirname, '__temp_test__');
  const publicDir = path.join(testDir, 'public');
  const srcDir = path.join(testDir, 'src');

  beforeEach(() => {
    fs.mkdirSync(publicDir, { recursive: true });
    fs.mkdirSync(srcDir, { recursive: true });

    // Create public test assets
    fs.writeFileSync(path.join(publicDir, 'robots.txt'), 'User-agent: *');
    fs.writeFileSync(path.join(publicDir, 'favicon.ico'), 'fake-ico-bytes');
    fs.writeFileSync(path.join(publicDir, 'used-logo.svg'), '<svg>logo</svg>');
    fs.writeFileSync(path.join(publicDir, 'hero-banner.png'), 'banner-bytes');
    fs.writeFileSync(path.join(publicDir, 'abandoned-image.png'), 'abandoned-bytes-1');
    fs.writeFileSync(path.join(publicDir, 'unused-video.mp4'), 'large-video-bytes-mock');

    // Create nested unused asset
    const nestedDir = path.join(publicDir, 'legacy');
    fs.mkdirSync(nestedDir, { recursive: true });
    fs.writeFileSync(path.join(nestedDir, 'old-chart.png'), 'nested-abandoned-bytes');

    // Create source files referencing only used assets
    fs.writeFileSync(
      path.join(srcDir, 'App.tsx'),
      `
      import React from 'react';
      export function App() {
        return (
          <div>
            <img src="/used-logo.svg" alt="logo" />
            <img src="/hero-banner.png" alt="hero" />
          </div>
        );
      }
      `
    );
  });

  afterEach(() => {
    if (fs.existsSync(testDir)) {
      fs.rmSync(testDir, { recursive: true, force: true });
    }
  });

  it('correctly partitions assets into preserved, referenced, and unreferenced', async () => {
    const result = await scanAssets({
      publicDir,
      srcDirs: [srcDir],
      cwd: testDir,
    });

    const preservedNames = result.preservedAssets.map((a) => a.fileName);
    expect(preservedNames).toContain('robots.txt');
    expect(preservedNames).toContain('favicon.ico');

    const referencedNames = result.referencedAssets.map((a) => a.fileName);
    expect(referencedNames).toContain('used-logo.svg');
    expect(referencedNames).toContain('hero-banner.png');

    const unreferencedNames = result.unreferencedAssets.map((a) => a.fileName);
    expect(unreferencedNames).toContain('abandoned-image.png');
    expect(unreferencedNames).toContain('unused-video.mp4');
    expect(unreferencedNames).toContain('old-chart.png');

    expect(result.unreferencedAssets.length).toBe(3);
    expect(result.unreferencedBytes).toBeGreaterThan(0);
  });

  it('safely simulates dryRun pruning without deleting files', async () => {
    const scanResult = await scanAssets({
      publicDir,
      srcDirs: [srcDir],
      cwd: testDir,
    });

    const pruneResult = await pruneAssets({
      targetDir: publicDir,
      assets: scanResult.unreferencedAssets,
      dryRun: true,
    });

    expect(pruneResult.dryRun).toBe(true);
    expect(pruneResult.pruned.length).toBe(3);
    // Files should still exist
    expect(fs.existsSync(path.join(publicDir, 'abandoned-image.png'))).toBe(true);
  });

  it('successfully prunes unreferenced assets when dryRun is false', async () => {
    const scanResult = await scanAssets({
      publicDir,
      srcDirs: [srcDir],
      cwd: testDir,
    });

    const pruneResult = await pruneAssets({
      targetDir: publicDir,
      assets: scanResult.unreferencedAssets,
      dryRun: false,
    });

    expect(pruneResult.dryRun).toBe(false);
    expect(pruneResult.pruned.length).toBe(3);
    // Unreferenced files should be removed
    expect(fs.existsSync(path.join(publicDir, 'abandoned-image.png'))).toBe(false);
    expect(fs.existsSync(path.join(publicDir, 'unused-video.mp4'))).toBe(false);

    // Referenced and preserved files must remain untouched
    expect(fs.existsSync(path.join(publicDir, 'robots.txt'))).toBe(true);
    expect(fs.existsSync(path.join(publicDir, 'used-logo.svg'))).toBe(true);
    expect(fs.existsSync(path.join(publicDir, 'hero-banner.png'))).toBe(true);
  });

  it('correctly supports backup directory', async () => {
    const backupDir = path.join(testDir, 'backup');
    const scanResult = await scanAssets({
      publicDir,
      srcDirs: [srcDir],
      cwd: testDir,
    });

    await pruneAssets({
      targetDir: publicDir,
      assets: scanResult.unreferencedAssets,
      backupDir,
      dryRun: false,
    });

    // Check that backup folder has the pruned file
    expect(fs.existsSync(path.join(backupDir, 'abandoned-image.png'))).toBe(true);
    // Check that original is deleted
    expect(fs.existsSync(path.join(publicDir, 'abandoned-image.png'))).toBe(false);
  });

  it('blocks path traversal attacks and rejects deletion of files outside targetDir', async () => {
    // Attempt malicious relative path trying to traverse up out of targetDir
    const outsideFile = path.join(testDir, 'secret.txt');
    fs.writeFileSync(outsideFile, 'secret-data');

    const maliciousAsset = {
      path: outsideFile,
      relativePath: '../../secret.txt',
      urlPath: '/../../secret.txt',
      fileName: 'secret.txt',
      size: 11,
      extension: '.txt',
    };

    const pruneResult = await pruneAssets({
      targetDir: publicDir,
      assets: [maliciousAsset],
      dryRun: false,
    });

    expect(pruneResult.pruned.length).toBe(0);
    expect(pruneResult.failed.length).toBe(1);
    expect(pruneResult.failed[0].error).toContain('Path traversal detected');
    // Secret file must remain intact
    expect(fs.existsSync(outsideFile)).toBe(true);
    expect(fs.readFileSync(outsideFile, 'utf-8')).toBe('secret-data');
  });

  it('protects against backup collision by generating unique filenames', async () => {
    const backupDir = path.join(testDir, 'backup');
    fs.mkdirSync(backupDir, { recursive: true });

    // Pre-create a file with the same name in backup directory
    fs.writeFileSync(path.join(backupDir, 'abandoned-image.png'), 'existing-backup-data');

    const scanResult = await scanAssets({
      publicDir,
      srcDirs: [srcDir],
      cwd: testDir,
    });

    await pruneAssets({
      targetDir: publicDir,
      assets: scanResult.unreferencedAssets,
      backupDir,
      dryRun: false,
    });

    // Original backup must remain intact
    expect(fs.readFileSync(path.join(backupDir, 'abandoned-image.png'), 'utf-8')).toBe('existing-backup-data');
    // New backup must have a collision-free name like abandoned-image_1.png
    expect(fs.existsSync(path.join(backupDir, 'abandoned-image_1.png'))).toBe(true);
  });

  it('formats byte quantities accurately', () => {
    expect(formatBytes(0)).toBe('0 B');
    expect(formatBytes(1024)).toBe('1 KB');
    expect(formatBytes(1024 * 1024 * 14.26)).toBe('14.26 MB');
  });

  it('detects CSS url() references with query strings, hashes, and relative paths', async () => {
    // Add assets in publicDir
    fs.mkdirSync(path.join(publicDir, 'fonts'), { recursive: true });
    fs.writeFileSync(path.join(publicDir, 'fonts', 'custom.woff2'), 'font-bytes');
    fs.writeFileSync(path.join(publicDir, 'bg-pattern.svg'), '<svg>bg</svg>');

    // Add CSS file in srcDir referencing these assets
    fs.writeFileSync(
      path.join(srcDir, 'styles.css'),
      `
      @font-face {
        font-family: 'Custom';
        src: url('/fonts/custom.woff2?v=1.2.3#iefix') format('woff2');
      }
      .hero {
        background-image: url("bg-pattern.svg");
      }
      `
    );

    const result = await scanAssets({
      publicDir,
      srcDirs: [srcDir],
      cwd: testDir,
    });

    const referencedNames = result.referencedAssets.map((a) => a.fileName);
    expect(referencedNames).toContain('custom.woff2');
    expect(referencedNames).toContain('bg-pattern.svg');
  });

  it('detects HTML srcset and video poster attributes with multiple resolutions', async () => {
    fs.mkdirSync(path.join(publicDir, 'images'), { recursive: true });
    fs.writeFileSync(path.join(publicDir, 'images', 'banner-480w.webp'), '480w-bytes');
    fs.writeFileSync(path.join(publicDir, 'images', 'banner-800w.webp'), '800w-bytes');
    fs.writeFileSync(path.join(publicDir, 'video-thumb.jpg'), 'thumb-bytes');

    fs.writeFileSync(
      path.join(srcDir, 'MediaSection.html'),
      `
      <picture>
        <source srcset="/images/banner-480w.webp 480w, /images/banner-800w.webp 800w" sizes="50vw">
        <img src="/images/banner-800w.webp" alt="Banner">
      </picture>
      <video poster="/video-thumb.jpg" controls>
        <source src="/used-logo.svg" type="image/svg+xml">
      </video>
      `
    );

    const result = await scanAssets({
      publicDir,
      srcDirs: [srcDir],
      cwd: testDir,
    });

    const referencedNames = result.referencedAssets.map((a) => a.fileName);
    expect(referencedNames).toContain('banner-480w.webp');
    expect(referencedNames).toContain('banner-800w.webp');
    expect(referencedNames).toContain('video-thumb.jpg');
  });

  it('conservatively detects dynamic directory prefixes in template literals', async () => {
    fs.mkdirSync(path.join(publicDir, 'icons'), { recursive: true });
    fs.writeFileSync(path.join(publicDir, 'icons', 'user.svg'), '<svg>user</svg>');
    fs.writeFileSync(path.join(publicDir, 'icons', 'settings.svg'), '<svg>settings</svg>');

    // Code uses dynamic lookup: `/icons/${iconName}.svg`
    fs.writeFileSync(
      path.join(srcDir, 'Icon.tsx'),
      `
      export function DynamicIcon({ name }: { name: string }) {
        return <img src={\`/icons/\${name}.svg\`} alt="icon" />;
      }
      `
    );

    const result = await scanAssets({
      publicDir,
      srcDirs: [srcDir],
      cwd: testDir,
    });

    const referencedNames = result.referencedAssets.map((a) => a.fileName);
    // Assets inside /icons/ must be preserved conservatively
    expect(referencedNames).toContain('user.svg');
    expect(referencedNames).toContain('settings.svg');
  });

  it('matches URL-encoded paths correctly', async () => {
    fs.mkdirSync(path.join(publicDir, 'brand assets'), { recursive: true });
    fs.writeFileSync(path.join(publicDir, 'brand assets', 'company logo.png'), 'logo-data');

    fs.writeFileSync(
      path.join(srcDir, 'Header.tsx'),
      `
      export function Header() {
        return <img src="/brand%20assets/company%20logo.png" alt="Company" />;
      }
      `
    );

    const result = await scanAssets({
      publicDir,
      srcDirs: [srcDir],
      cwd: testDir,
    });

    const referencedNames = result.referencedAssets.map((a) => a.fileName);
    expect(referencedNames).toContain('company logo.png');
  });

  it('supports custom base URL path', async () => {
    fs.mkdirSync(path.join(publicDir, 'docs'), { recursive: true });
    fs.writeFileSync(path.join(publicDir, 'docs', 'manual.pdf'), 'pdf-data');

    fs.writeFileSync(
      path.join(srcDir, 'Footer.tsx'),
      `
      export function Footer() {
        return <a href="/my-app/docs/manual.pdf">User Manual</a>;
      }
      `
    );

    const result = await scanAssets({
      publicDir,
      srcDirs: [srcDir],
      cwd: testDir,
      base: '/my-app/',
    });

    const referencedNames = result.referencedAssets.map((a) => a.fileName);
    expect(referencedNames).toContain('manual.pdf');
  });

  it('handles duplicate filenames in different directories accurately', async () => {
    fs.mkdirSync(path.join(publicDir, 'theme-a'), { recursive: true });
    fs.mkdirSync(path.join(publicDir, 'theme-b'), { recursive: true });
    fs.writeFileSync(path.join(publicDir, 'theme-a', 'icon.png'), 'theme-a-icon');
    fs.writeFileSync(path.join(publicDir, 'theme-b', 'icon.png'), 'theme-b-icon');

    // Only theme-a/icon.png is explicitly referenced
    fs.writeFileSync(
      path.join(srcDir, 'Theme.tsx'),
      `export const themeIcon = '/theme-a/icon.png';`
    );

    const result = await scanAssets({
      publicDir,
      srcDirs: [srcDir],
      cwd: testDir,
    });

    const referencedRelPaths = result.referencedAssets.map((a) => a.relativePath);
    const unreferencedRelPaths = result.unreferencedAssets.map((a) => a.relativePath);

    expect(referencedRelPaths).toContain('theme-a/icon.png');
    expect(unreferencedRelPaths).toContain('theme-b/icon.png');
  });

  it('gracefully handles missing publicDir and empty folders without crashing', async () => {
    const nonExistentDir = path.join(testDir, 'does-not-exist');
    const result = await scanAssets({
      publicDir: nonExistentDir,
      srcDirs: [srcDir],
      cwd: testDir,
    });

    expect(result.allAssets.length).toBe(0);
    expect(result.referencedAssets.length).toBe(0);
    expect(result.unreferencedAssets.length).toBe(0);
    expect(result.totalBytes).toBe(0);
    expect(result.unreadableFiles).toEqual([]);
  });

  it('reports failed deletions when target file cannot be removed', async () => {
    // Attempt to prune an asset where target is a non-empty directory or invalid path
    const fakeAsset = {
      path: path.join(publicDir, 'not-removable'),
      relativePath: 'not-removable',
      urlPath: '/not-removable',
      fileName: 'not-removable',
      size: 100,
      extension: '',
    };

    // Create a directory at that path instead of a file so fs.unlinkSync fails
    const dirAsFile = path.join(publicDir, 'not-removable');
    fs.mkdirSync(dirAsFile, { recursive: true });
    fs.writeFileSync(path.join(dirAsFile, 'child.txt'), 'child');

    const pruneResult = await pruneAssets({
      targetDir: publicDir,
      assets: [fakeAsset],
      dryRun: false,
    });

    expect(pruneResult.failed.length).toBe(1);
    expect(pruneResult.failed[0].path).toBe(dirAsFile);
    expect(pruneResult.pruned.length).toBe(0);
  });
});

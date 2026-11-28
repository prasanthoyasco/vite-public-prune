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

  it('formats byte quantities accurately', () => {
    expect(formatBytes(0)).toBe('0 B');
    expect(formatBytes(1024)).toBe('1 KB');
    expect(formatBytes(1024 * 1024 * 14.26)).toBe('14.26 MB');
  });
});

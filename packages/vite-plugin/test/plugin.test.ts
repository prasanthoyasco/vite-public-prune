import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import { build } from 'vite';
import { mediaSweep } from '../src/index.js';

describe('vite-plugin-mediasweep', () => {
  const projectDir = path.join(__dirname, '__temp_vite_project__');

  beforeEach(() => {
    fs.mkdirSync(projectDir, { recursive: true });
  });

  afterEach(() => {
    if (fs.existsSync(projectDir)) {
      fs.rmSync(projectDir, { recursive: true, force: true });
    }
  });

  it('prunes unreferenced assets from dist/ during vite build while keeping source public/ intact', async () => {
    const publicDir = path.join(projectDir, 'public');
    const srcDir = path.join(projectDir, 'src');
    const outDir = path.join(projectDir, 'dist');

    fs.mkdirSync(publicDir, { recursive: true });
    fs.mkdirSync(srcDir, { recursive: true });

    // Public files
    fs.writeFileSync(path.join(publicDir, 'robots.txt'), 'User-agent: *');
    fs.writeFileSync(path.join(publicDir, 'logo.svg'), '<svg>logo</svg>');
    fs.writeFileSync(path.join(publicDir, 'abandoned-video.mp4'), 'mock-video-bytes');

    // Source files
    fs.writeFileSync(
      path.join(projectDir, 'index.html'),
      `<!DOCTYPE html><html><body><script type="module" src="/src/main.js"></script></body></html>`
    );
    fs.writeFileSync(
      path.join(srcDir, 'main.js'),
      `console.log("App using", "/logo.svg");`
    );

    await build({
      root: projectDir,
      plugins: [mediaSweep({ logLevel: 'silent' })],
      build: {
        outDir,
      },
      logLevel: 'silent',
    });

    // Check output dist
    expect(fs.existsSync(path.join(outDir, 'logo.svg'))).toBe(true);
    expect(fs.existsSync(path.join(outDir, 'robots.txt'))).toBe(true);
    // Unreferenced asset must be pruned from dist
    expect(fs.existsSync(path.join(outDir, 'abandoned-video.mp4'))).toBe(false);

    // Source public/ must remain 100% untouched
    expect(fs.existsSync(path.join(publicDir, 'abandoned-video.mp4'))).toBe(true);
  });

  it('supports custom publicDir and custom outDir', async () => {
    const customStaticDir = path.join(projectDir, 'static');
    const customOutDir = path.join(projectDir, 'custom-dist');
    const srcDir = path.join(projectDir, 'src');

    fs.mkdirSync(customStaticDir, { recursive: true });
    fs.mkdirSync(srcDir, { recursive: true });

    fs.writeFileSync(path.join(customStaticDir, 'used-graphic.png'), 'graphic-data');
    fs.writeFileSync(path.join(customStaticDir, 'old-banner.png'), 'banner-data');

    fs.writeFileSync(
      path.join(projectDir, 'index.html'),
      `<!DOCTYPE html><html><body><script type="module" src="/src/main.js"></script></body></html>`
    );
    fs.writeFileSync(
      path.join(srcDir, 'main.js'),
      `const img = "/used-graphic.png";`
    );

    await build({
      root: projectDir,
      publicDir: customStaticDir,
      plugins: [mediaSweep({ logLevel: 'silent' })],
      build: {
        outDir: customOutDir,
      },
      logLevel: 'silent',
    });

    expect(fs.existsSync(path.join(customOutDir, 'used-graphic.png'))).toBe(true);
    expect(fs.existsSync(path.join(customOutDir, 'old-banner.png'))).toBe(false);
  });

  it('respects dryRun: true in vite plugin options', async () => {
    const publicDir = path.join(projectDir, 'public');
    const srcDir = path.join(projectDir, 'src');
    const outDir = path.join(projectDir, 'dist');

    fs.mkdirSync(publicDir, { recursive: true });
    fs.mkdirSync(srcDir, { recursive: true });

    fs.writeFileSync(path.join(publicDir, 'unreferenced.png'), 'test-data');

    fs.writeFileSync(
      path.join(projectDir, 'index.html'),
      `<!DOCTYPE html><html><body><script type="module" src="/src/main.js"></script></body></html>`
    );
    fs.writeFileSync(path.join(srcDir, 'main.js'), `console.log("Empty app");`);

    await build({
      root: projectDir,
      plugins: [mediaSweep({ dryRun: true, logLevel: 'silent' })],
      build: {
        outDir,
      },
      logLevel: 'silent',
    });

    // In dryRun mode, unreferenced file remains in dist
    expect(fs.existsSync(path.join(outDir, 'unreferenced.png'))).toBe(true);
  });

  it('handles copyPublicDir: false gracefully without throwing', async () => {
    const publicDir = path.join(projectDir, 'public');
    const srcDir = path.join(projectDir, 'src');
    const outDir = path.join(projectDir, 'dist');

    fs.mkdirSync(publicDir, { recursive: true });
    fs.mkdirSync(srcDir, { recursive: true });

    fs.writeFileSync(path.join(publicDir, 'unused.png'), 'test-data');
    fs.writeFileSync(
      path.join(projectDir, 'index.html'),
      `<!DOCTYPE html><html><body><script type="module" src="/src/main.js"></script></body></html>`
    );
    fs.writeFileSync(path.join(srcDir, 'main.js'), `console.log("No copy public dir");`);

    // Should complete cleanly without crashing
    await expect(
      build({
        root: projectDir,
        plugins: [mediaSweep({ logLevel: 'silent' })],
        build: {
          outDir,
          copyPublicDir: false,
        },
        logLevel: 'silent',
      })
    ).resolves.toBeDefined();
  });
});

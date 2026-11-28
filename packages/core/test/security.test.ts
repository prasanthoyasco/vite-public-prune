import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import {
  validateContainedPath,
  verifyFileBeforeDeletion,
  isSensitiveFile,
  pruneAssets,
  type AssetInfo,
} from '../src/index.js';

describe('Security Boundaries & Threat Model Defense', () => {
  const securityTestDir = path.join(__dirname, '__temp_security_test__');
  const targetDir = path.join(securityTestDir, 'target');

  beforeEach(() => {
    fs.mkdirSync(targetDir, { recursive: true });
  });

  afterEach(() => {
    if (fs.existsSync(securityTestDir)) {
      fs.rmSync(securityTestDir, { recursive: true, force: true });
    }
  });

  describe('Path Traversal & Injection Attacks', () => {
    it('blocks classic ../ traversal sequences', () => {
      const res = validateContainedPath(targetDir, '../../outside.txt');
      expect(res.valid).toBe(false);
      expect(res.error).toMatch(/Path traversal detected/);
    });

    it('blocks nested and obfuscated traversal attempts', () => {
      const res1 = validateContainedPath(targetDir, 'sub/../../outside.txt');
      expect(res1.valid).toBe(false);

      const res2 = validateContainedPath(targetDir, './../outside.txt');
      expect(res2.valid).toBe(false);
    });

    it('blocks Windows UNC paths (\\\\server\\share)', () => {
      const res1 = validateContainedPath(targetDir, '\\\\malicious-server\\share\\file.txt');
      expect(res1.valid).toBe(false);
      expect(res1.error).toMatch(/UNC paths are strictly prohibited/);

      const res2 = validateContainedPath(targetDir, '//malicious-server/share/file.txt');
      expect(res2.valid).toBe(false);
      expect(res2.error).toMatch(/UNC paths are strictly prohibited/);
    });

    it('blocks Windows drive letter paths', () => {
      const res = validateContainedPath(targetDir, 'C:\\Windows\\System32\\calc.exe');
      expect(res.valid).toBe(false);
      expect(res.error).toMatch(/Drive letter paths are prohibited/);
    });

    it('blocks null byte injection attacks', () => {
      const res = validateContainedPath(targetDir, 'image.png\0.evil');
      expect(res.valid).toBe(false);
      expect(res.error).toMatch(/prohibited null byte/);
    });

    it('blocks empty or invalid path input', () => {
      const res1 = validateContainedPath(targetDir, '');
      expect(res1.valid).toBe(false);

      const res2 = validateContainedPath(targetDir, null as unknown as string);
      expect(res2.valid).toBe(false);
    });
  });

  describe('Sensitive Files Shield', () => {
    it('detects and blocks all sensitive file patterns', () => {
      const sensitiveFiles = [
        '.env',
        '.env.local',
        '.env.production',
        'id_rsa',
        'id_ed25519',
        'id_rsa.pub',
        'server.key',
        'cert.pem',
        'credentials.json',
        '.git/config',
        '.gitignore',
        'package.json',
        'package-lock.json',
        'pnpm-lock.yaml',
        'tsconfig.json',
        'vite.config.ts',
        'node_modules/evil.js',
      ];

      for (const file of sensitiveFiles) {
        expect(isSensitiveFile(file)).toBe(true);

        const validation = validateContainedPath(targetDir, file);
        expect(validation.valid).toBe(false);
        expect(validation.error).toMatch(/sensitive file/);
      }
    });

    it('allows legitimate media assets inside target directory', () => {
      const validAssets = [
        'images/banner.png',
        'media/promo.mp4',
        'fonts/custom.woff2',
        'icons/arrow.svg',
        'assets/theme-dark.css',
      ];

      for (const asset of validAssets) {
        expect(isSensitiveFile(asset)).toBe(false);
        const validation = validateContainedPath(targetDir, asset);
        expect(validation.valid).toBe(true);
      }
    });
  });

  describe('Symlink Attacks', () => {
    it('detects and blocks symlinks pointing outside the target directory', () => {
      const outsideSecret = path.join(securityTestDir, 'outside-secret.txt');
      fs.writeFileSync(outsideSecret, 'super-confidential-keys');

      const symlinkPath = path.join(targetDir, 'escape-symlink.txt');
      try {
        fs.symlinkSync(outsideSecret, symlinkPath, 'file');
      } catch (err) {
        // On non-Windows platforms (Linux/macOS CI), symlinks must never fail to create
        if (process.platform !== 'win32') {
          throw new Error(`Failed to create symlink on ${process.platform}: ${(err as Error).message}`);
        }
        return;
      }

      const validation = validateContainedPath(targetDir, 'escape-symlink.txt');
      expect(validation.valid).toBe(false);
      expect(validation.error).toMatch(/escape detected/i);

      // Verify pruneAssets also refuses to delete it
      const fakeAsset: AssetInfo = {
        path: symlinkPath,
        relativePath: 'escape-symlink.txt',
        urlPath: '/escape-symlink.txt',
        fileName: 'escape-symlink.txt',
        size: 25,
        extension: '.txt',
      };

      const pruneResult = pruneAssets({
        targetDir,
        assets: [fakeAsset],
        dryRun: false,
      });

      return pruneResult.then((res) => {
        expect(res.pruned.length).toBe(0);
        expect(res.failed.length).toBe(1);
        expect(fs.existsSync(outsideSecret)).toBe(true);
      });
    });
  });

  describe('TOCTOU & Race Condition Protection', () => {
    it('refuses deletion if target was replaced with a directory', () => {
      const dirPath = path.join(targetDir, 'race-dir');
      fs.mkdirSync(dirPath, { recursive: true });

      const check = verifyFileBeforeDeletion(dirPath, targetDir);
      expect(check.safe).toBe(false);
      expect(check.error).toMatch(/Target is a directory/);
    });

    it('refuses deletion if file does not exist', () => {
      const missing = path.join(targetDir, 'missing.png');
      const check = verifyFileBeforeDeletion(missing, targetDir);
      expect(check.safe).toBe(false);
      expect(check.error).toMatch(/File does not exist/);
    });

    it('refuses deletion if target resolves to sensitive file', () => {
      const envPath = path.join(targetDir, '.env');
      fs.writeFileSync(envPath, 'SECRET=123');

      const check = verifyFileBeforeDeletion(envPath, targetDir);
      expect(check.safe).toBe(false);
      expect(check.error).toMatch(/sensitive file/);
    });
  });

  describe('End-to-End Pruner Defense', () => {
    it('blocks pruneAssets when given an asset targeting sensitive file', async () => {
      const sensitivePath = path.join(targetDir, '.env');
      fs.writeFileSync(sensitivePath, 'API_KEY=top_secret');

      const sensitiveAsset: AssetInfo = {
        path: sensitivePath,
        relativePath: '.env',
        urlPath: '/.env',
        fileName: '.env',
        size: 18,
        extension: '',
      };

      const result = await pruneAssets({
        targetDir,
        assets: [sensitiveAsset],
        dryRun: false,
      });

      expect(result.pruned.length).toBe(0);
      expect(result.failed.length).toBe(1);
      expect(result.failed[0].error).toMatch(/sensitive file/);
      expect(fs.existsSync(sensitivePath)).toBe(true);
      expect(fs.readFileSync(sensitivePath, 'utf-8')).toBe('API_KEY=top_secret');
    });

    it('blocks pruneAssets with UNC path traversal', async () => {
      const uncAsset: AssetInfo = {
        path: '\\\\remote-server\\share\\data.png',
        relativePath: '\\\\remote-server\\share\\data.png',
        urlPath: '/data.png',
        fileName: 'data.png',
        size: 100,
        extension: '.png',
      };

      const result = await pruneAssets({
        targetDir,
        assets: [uncAsset],
        dryRun: false,
      });

      expect(result.pruned.length).toBe(0);
      expect(result.failed.length).toBe(1);
      expect(result.failed[0].error).toMatch(/UNC paths are strictly prohibited/);
    });

    it('blocks deletion of multi-linked files (hard-link attack defense)', async () => {
      const originalPath = path.join(targetDir, 'source-file.png');
      const hardlinkPath = path.join(targetDir, 'hardlink-file.png');
      fs.writeFileSync(originalPath, 'hardlink-test-data');

      try {
        fs.linkSync(originalPath, hardlinkPath);
      } catch (err) {
        // Hardlinks are mandatory on Linux and Windows platforms
        if (process.platform === 'linux' || process.platform === 'win32') {
          throw new Error(`Mandatory hard-link creation failed on ${process.platform}: ${(err as Error).message}`);
        }
        return;
      }

      const hardlinkAsset: AssetInfo = {
        path: hardlinkPath,
        relativePath: 'hardlink-file.png',
        urlPath: '/hardlink-file.png',
        fileName: 'hardlink-file.png',
        size: 18,
        extension: '.png',
      };

      const result = await pruneAssets({
        targetDir,
        assets: [hardlinkAsset],
        dryRun: false,
      });

      expect(result.pruned.length).toBe(0);
      expect(result.failed.length).toBe(1);
      expect(result.failed[0].error).toMatch(/Hard link detected/);

      // Both original and hard-linked file must remain completely intact
      expect(fs.existsSync(originalPath)).toBe(true);
      expect(fs.existsSync(hardlinkPath)).toBe(true);
    });

    it('never copies invalid or unverified files into backup directory', async () => {
      const backupDir = path.join(securityTestDir, 'backup');
      const sensitivePath = path.join(targetDir, '.env');
      fs.writeFileSync(sensitivePath, 'DATABASE_PASSWORD=secret');

      const sensitiveAsset: AssetInfo = {
        path: sensitivePath,
        relativePath: '.env',
        urlPath: '/.env',
        fileName: '.env',
        size: 24,
        extension: '',
      };

      const result = await pruneAssets({
        targetDir,
        assets: [sensitiveAsset],
        backupDir,
        dryRun: false,
      });

      expect(result.failed.length).toBe(1);
      // Backup folder must not contain the sensitive file
      expect(fs.existsSync(path.join(backupDir, '.env'))).toBe(false);
    });

    it('performs atomic prune with descriptor-based backup copying', async () => {
      const backupDir = path.join(securityTestDir, 'backup');
      const validPath = path.join(targetDir, 'removable-hero.png');
      const fileContent = 'safe-media-content-1234567890';
      fs.writeFileSync(validPath, fileContent);

      const validAsset: AssetInfo = {
        path: validPath,
        relativePath: 'removable-hero.png',
        urlPath: '/removable-hero.png',
        fileName: 'removable-hero.png',
        size: Buffer.byteLength(fileContent),
        extension: '.png',
      };

      const result = await pruneAssets({
        targetDir,
        assets: [validAsset],
        backupDir,
        dryRun: false,
      });

      expect(result.failed.length).toBe(0);
      expect(result.pruned.length).toBe(1);

      // Target file should be unlinked
      expect(fs.existsSync(validPath)).toBe(false);

      // Backup file must exist and contain exact byte-for-byte content
      const backedUpFile = path.join(backupDir, 'removable-hero.png');
      expect(fs.existsSync(backedUpFile)).toBe(true);
      expect(fs.readFileSync(backedUpFile, 'utf-8')).toBe(fileContent);
    });

    it('blocks deep intermediate directory junction/symlink escapes', () => {
      const outsideDir = path.join(securityTestDir, 'outside-folder');
      fs.mkdirSync(outsideDir, { recursive: true });
      fs.writeFileSync(path.join(outsideDir, 'secret-doc.pdf'), 'confidential');

      const junctionDir = path.join(targetDir, 'linked-folder');
      try {
        fs.symlinkSync(outsideDir, junctionDir, 'junction');
      } catch (err) {
        // On Windows, directory junctions are mandatory
        if (process.platform === 'win32') {
          throw new Error(`Mandatory Windows junction creation failed: ${(err as Error).message}`);
        }
        return;
      }

      // Candidate tries to access file via the intermediate junction: targetDir/linked-folder/secret-doc.pdf
      const validation = validateContainedPath(targetDir, 'linked-folder/secret-doc.pdf');
      expect(validation.valid).toBe(false);
      expect(validation.error).toMatch(/escape detected/i);
    });

    it('streams large files in bounded chunks with size verification during backup', async () => {
      const backupDir = path.join(securityTestDir, 'backup');
      const largeFilePath = path.join(targetDir, 'large-video.mp4');
      const oneMbBuffer = Buffer.alloc(1024 * 1024, 'A');
      fs.writeFileSync(largeFilePath, oneMbBuffer);

      const largeAsset: AssetInfo = {
        path: largeFilePath,
        relativePath: 'large-video.mp4',
        urlPath: '/large-video.mp4',
        fileName: 'large-video.mp4',
        size: oneMbBuffer.length,
        extension: '.mp4',
      };

      const result = await pruneAssets({
        targetDir,
        assets: [largeAsset],
        backupDir,
        dryRun: false,
      });

      expect(result.failed.length).toBe(0);
      expect(result.pruned.length).toBe(1);
      expect(fs.existsSync(largeFilePath)).toBe(false);

      const backedUpFile = path.join(backupDir, 'large-video.mp4');
      expect(fs.existsSync(backedUpFile)).toBe(true);
      expect(fs.statSync(backedUpFile).size).toBe(oneMbBuffer.length);
    });

    it('validates the configured base directory itself against files and sensitive paths', () => {
      // Base directory is a regular file instead of a directory
      const filePathAsBase = path.join(securityTestDir, 'not-a-dir.txt');
      fs.writeFileSync(filePathAsBase, 'content');

      const res1 = validateContainedPath(filePathAsBase, 'image.png');
      expect(res1.valid).toBe(false);
      expect(res1.error).toMatch(/is not a directory/);

      // Base directory is a sensitive path
      const res2 = validateContainedPath(path.join(securityTestDir, '.env'), 'image.png');
      expect(res2.valid).toBe(false);
      expect(res2.error).toMatch(/sensitive/i);
    });
  });
});

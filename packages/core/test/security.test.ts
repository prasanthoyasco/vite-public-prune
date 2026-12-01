import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import {
  validateContainedPath,
  verifyFileBeforeDeletion,
  validateBackupDestination,
  safePruneFile,
  copyFromDescriptorSafely,
  isSensitiveFile,
  pruneAssets,
  globToRegExp,
  matchesGlob,
  walkFiles,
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

    it('ensures hard-link promotion succeeds and verifies link count', () => {
      const backupDir = path.join(securityTestDir, 'backup-link-test');
      fs.mkdirSync(backupDir, { recursive: true });
      const destPath = path.join(backupDir, 'promoted.txt');

      const srcPath = path.join(targetDir, 'source-promote.txt');
      const testData = 'promotion-payload-content';
      fs.writeFileSync(srcPath, testData);
      const srcFd = fs.openSync(srcPath, fs.constants.O_RDONLY);

      try {
        const res = copyFromDescriptorSafely(srcFd, destPath, Buffer.byteLength(testData), backupDir);
        expect(res.success).toBe(true);
        expect(fs.existsSync(destPath)).toBe(true);
        expect(fs.readFileSync(destPath, 'utf-8')).toBe(testData);

        // After temporary file is unlinked, destination file should have link count 1
        const stat = fs.statSync(destPath);
        if (typeof stat.nlink === 'number') {
          expect(stat.nlink).toBe(1);
        }

        // Verify no leftover temporary files in destination directory
        const files = fs.readdirSync(backupDir);
        expect(files.filter((f) => f.includes('.tmp.')).length).toBe(0);
      } finally {
        fs.closeSync(srcFd);
      }
    });

    it('ensures existing destination is never overwritten during exclusive promotion', () => {
      const backupDir = path.join(securityTestDir, 'backup-never-overwrite');
      fs.mkdirSync(backupDir, { recursive: true });
      const destPath = path.join(backupDir, 'collision.txt');
      fs.writeFileSync(destPath, 'immutable-original-backup-data');

      const srcPath = path.join(targetDir, 'source-collision.txt');
      const testData = 'hostile-overwrite-attempt';
      fs.writeFileSync(srcPath, testData);
      const srcFd = fs.openSync(srcPath, fs.constants.O_RDONLY);

      try {
        const res = copyFromDescriptorSafely(srcFd, destPath, Buffer.byteLength(testData), backupDir);
        expect(res.success).toBe(false);
        expect(res.error).toMatch(/already exists \(exclusive creation violated\)/);

        // Existing file content must be completely untouched
        expect(fs.readFileSync(destPath, 'utf-8')).toBe('immutable-original-backup-data');
      } finally {
        fs.closeSync(srcFd);
      }
    });

    it('fails closed when filesystem does not support hard links without using unsafe rename fallback', () => {
      const backupDir = path.join(securityTestDir, 'backup-fail-closed');
      fs.mkdirSync(backupDir, { recursive: true });
      const destPath = path.join(backupDir, 'fail-closed-target.txt');

      const srcPath = path.join(targetDir, 'source-fail-closed.txt');
      fs.writeFileSync(srcPath, 'important-data');
      const srcFd = fs.openSync(srcPath, fs.constants.O_RDONLY);

      // Mock fs.linkSync to simulate unsupported hard links (e.g. FAT32 or network share error)
      const linkSpy = vi.spyOn(fs, 'linkSync').mockImplementation(() => {
        const err: any = new Error('Function not implemented');
        err.code = 'ENOTSUP';
        throw err;
      });

      try {
        const res = copyFromDescriptorSafely(srcFd, destPath, 14, backupDir);
        expect(res.success).toBe(false);
        expect(res.error).toMatch(/filesystem does not support hard links/i);

        // Destination file must NOT have been created via any fallback
        expect(fs.existsSync(destPath)).toBe(false);
      } finally {
        linkSpy.mockRestore();
        fs.closeSync(srcFd);
      }
    });

    it('ensures original asset remains intact when backup promotion fails', () => {
      const backupDir = path.join(securityTestDir, 'backup-preserve-asset');
      fs.mkdirSync(backupDir, { recursive: true });
      const destPath = path.join(backupDir, 'asset-backup.png');

      const assetPath = path.join(targetDir, 'critical-asset.png');
      const assetContent = 'crucial-production-asset-data';
      fs.writeFileSync(assetPath, assetContent);

      // Simulate a failure during linkSync (e.g. EPERM / disk error)
      const linkSpy = vi.spyOn(fs, 'linkSync').mockImplementation(() => {
        const err: any = new Error('Permission denied');
        err.code = 'EPERM';
        throw err;
      });

      try {
        const pruneResult = safePruneFile({
          targetPath: assetPath,
          baseDir: targetDir,
          backupPath: destPath,
          backupBaseDir: backupDir,
        });

        expect(pruneResult.success).toBe(false);
        expect(pruneResult.error).toMatch(/Backup failed, preserving original file/);

        // The original asset must NOT be deleted
        expect(fs.existsSync(assetPath)).toBe(true);
        expect(fs.readFileSync(assetPath, 'utf-8')).toBe(assetContent);
      } finally {
        linkSpy.mockRestore();
      }
    });

    it('safely cleans up temporary backup files when promotion fails', () => {
      const backupDir = path.join(securityTestDir, 'backup-cleanup-temp');
      fs.mkdirSync(backupDir, { recursive: true });
      const destPath = path.join(backupDir, 'dest-temp-test.txt');

      const srcPath = path.join(targetDir, 'source-temp.txt');
      fs.writeFileSync(srcPath, 'temporary-test-data');
      const srcFd = fs.openSync(srcPath, fs.constants.O_RDONLY);

      const linkSpy = vi.spyOn(fs, 'linkSync').mockImplementation(() => {
        const err: any = new Error('Simulated promotion failure');
        err.code = 'EIO';
        throw err;
      });

      try {
        const res = copyFromDescriptorSafely(srcFd, destPath, 19, backupDir);
        expect(res.success).toBe(false);

        // Verify all temporary .tmp files are removed
        const remainingFiles = fs.readdirSync(backupDir);
        expect(remainingFiles.filter((f) => f.includes('.tmp.')).length).toBe(0);
      } finally {
        linkSpy.mockRestore();
        fs.closeSync(srcFd);
      }
    });

    it('rejects a non-existent backup root when an ancestor is a symlink or junction', () => {
      const outsideDir = path.join(securityTestDir, 'outside-ancestor-target');
      fs.mkdirSync(outsideDir, { recursive: true });

      const symlinkAncestor = path.join(securityTestDir, 'symlink-ancestor');
      const symlinkType = process.platform === 'win32' ? 'junction' : 'dir';
      try {
        fs.symlinkSync(outsideDir, symlinkAncestor, symlinkType);
      } catch (err) {
        if (process.platform === 'linux') {
          throw new Error(`Mandatory symlink creation failed: ${(err as Error).message}`);
        }
        return;
      }

      // nonExistentBackupRoot does NOT exist, but its ancestor is a symlink
      const nonExistentBackupRoot = path.join(symlinkAncestor, 'non-existent-backup');
      const destPath = path.join(nonExistentBackupRoot, 'file.txt');

      const validation = validateBackupDestination(nonExistentBackupRoot, destPath);
      expect(validation.valid).toBe(false);
      expect(validation.error).toMatch(/Symlink\/Junction/i);
    });

    it('rejects an existing backup root with a junction escape', () => {
      const backupBaseDir = path.join(securityTestDir, 'backup-junction-root');
      fs.mkdirSync(backupBaseDir, { recursive: true });

      const outsideDir = path.join(securityTestDir, 'outside-junction-target');
      fs.mkdirSync(outsideDir, { recursive: true });

      const junctionFolder = path.join(backupBaseDir, 'linked-escape');
      const symlinkType = process.platform === 'win32' ? 'junction' : 'dir';
      try {
        fs.symlinkSync(outsideDir, junctionFolder, symlinkType);
      } catch (err) {
        if (process.platform === 'linux') {
          throw new Error(`Mandatory junction creation failed: ${(err as Error).message}`);
        }
        return;
      }

      const destPath = path.join(junctionFolder, 'escaped.txt');
      const validation = validateBackupDestination(backupBaseDir, destPath);
      expect(validation.valid).toBe(false);
      expect(validation.error).toMatch(/escape detected/i);
    });

    it('rejects backup path when an ancestor symlink redirects to a sibling directory', () => {
      const siblingDir = path.join(securityTestDir, 'sibling-backup-target');
      fs.mkdirSync(siblingDir, { recursive: true });

      const ancestorLink = path.join(securityTestDir, 'ancestor-symlink');
      const symlinkType = process.platform === 'win32' ? 'junction' : 'dir';
      try {
        fs.symlinkSync(siblingDir, ancestorLink, symlinkType);
      } catch (err) {
        if (process.platform === 'linux') {
          throw new Error(`Mandatory symlink creation failed: ${(err as Error).message}`);
        }
        return;
      }

      // Configure backupBaseDir pointing through the ancestor symlink to a backup root
      const backupBaseDir = path.join(ancestorLink, 'my-backup-root');
      const destPath = path.join(backupBaseDir, 'asset.png');

      const validation = validateBackupDestination(backupBaseDir, destPath);
      expect(validation.valid).toBe(false);
      expect(validation.error).toMatch(/escape detected|redirects to sibling/i);
    });

    it('rejects backup base directory when it is a symlink pointing to a sibling directory', () => {
      const siblingDir = path.join(securityTestDir, 'sibling-destination');
      fs.mkdirSync(siblingDir, { recursive: true });

      const backupLink = path.join(securityTestDir, 'backup-link-root');
      const symlinkType = process.platform === 'win32' ? 'junction' : 'dir';
      try {
        fs.symlinkSync(siblingDir, backupLink, symlinkType);
      } catch (err) {
        if (process.platform === 'linux') {
          throw new Error(`Mandatory symlink creation failed: ${(err as Error).message}`);
        }
        return;
      }

      const destPath = path.join(backupLink, 'asset.png');
      const validation = validateBackupDestination(backupLink, destPath);
      expect(validation.valid).toBe(false);
      expect(validation.error).toMatch(/symlink redirecting|escape detected/i);
    });

    it('detects file identity mismatch between verification and descriptor open (race condition defense)', () => {
      const fileA = path.join(targetDir, 'file-a.txt');
      const fileB = path.join(targetDir, 'file-b.txt');
      fs.writeFileSync(fileA, 'content A');
      fs.writeFileSync(fileB, 'content B');

      // Pre-check fileA
      const checkA = verifyFileBeforeDeletion(fileA, targetDir);
      expect(checkA.safe).toBe(true);
      expect(checkA.stat).toBeDefined();

      // Simulate a concurrent swap of fileA with fileB between verify and open
      const fdForB = fs.openSync(fileB, fs.constants.O_RDONLY);
      const originalOpenSync = fs.openSync;
      const openSpy = vi.spyOn(fs, 'openSync').mockImplementation(((p: fs.PathLike, flags: fs.OpenMode, mode?: fs.Mode) => {
        if (p === fileA) {
          return fdForB;
        }
        return originalOpenSync(p, flags, mode);
      }) as any);

      try {
        const pruneResult = safePruneFile({
          targetPath: fileA,
          baseDir: targetDir,
        });

        expect(pruneResult.success).toBe(false);
        expect(pruneResult.error).toMatch(/File identity changed between path verification and descriptor open/);

        // Neither file should have been deleted
        expect(fs.existsSync(fileA)).toBe(true);
        expect(fs.existsSync(fileB)).toBe(true);
      } finally {
        openSpy.mockRestore();
        try {
          fs.closeSync(fdForB);
        } catch {}
      }
    });
  });

  describe('Glob Matching & CWE-185 / CVE-2026-138148 Newline Bypass Defense', () => {
    it('matches standard preserve and asset glob patterns accurately', () => {
      expect(matchesGlob('robots.txt', 'robots.txt')).toBe(true);
      expect(matchesGlob('sitemap-0.xml', 'sitemap*.xml')).toBe(true);
      expect(matchesGlob('favicon-32x32.png', 'favicon*.png')).toBe(true);
      expect(matchesGlob('.well-known/security.txt', '.well-known/**')).toBe(true);
      expect(matchesGlob('.well-known/a/b/c', '.well-known/**')).toBe(true);
      expect(matchesGlob('downloads/2026/guide.pdf', 'downloads/**')).toBe(true);
      expect(matchesGlob('guide.pdf', '**/*.pdf')).toBe(true);
      expect(matchesGlob('a/b/guide.pdf', '**/*.pdf')).toBe(true);
      expect(matchesGlob('a/b.png', 'a/**/b.png')).toBe(true);
      expect(matchesGlob('a/x/y/b.png', 'a/**/b.png')).toBe(true);
      expect(matchesGlob('assets/app.js', '**/*.{js,css,html}')).toBe(true);
      expect(matchesGlob('assets/app.png', '**/*.{js,css,html}')).toBe(false);
    });

    it('compiles globstar (**) with dotAll flag so newline characters cannot evade patterns (CVE-2026-138148)', () => {
      const patterns = ['**/node_modules/**', '.well-known/**', 'downloads/**', '**/*.secret'];
      for (const pattern of patterns) {
        expect(globToRegExp(pattern).dotAll).toBe(true);
      }

      // Embedded line terminators (\n, \r, \u2028, \u2029) must NOT evade ** patterns
      expect(matchesGlob('dir\nname/node_modules/pkg/index.js', '**/node_modules/**')).toBe(true);
      expect(matchesGlob('node_modules/evil\nfile.js', '**/node_modules/**')).toBe(true);
      expect(matchesGlob('.well-known/line1\nline2', '.well-known/**')).toBe(true);
      expect(matchesGlob('.well-known/line1\r\nline2', '.well-known/**')).toBe(true);
      expect(matchesGlob('downloads/sub\u2028dir/file\u2029.pdf', 'downloads/**')).toBe(true);
      expect(matchesGlob('nested\ndir/hidden.secret', '**/*.secret')).toBe(true);
    });

    it('walkFiles skips ignored directories and respects dot and extension filters', () => {
      fs.mkdirSync(path.join(targetDir, 'node_modules', 'dep'), { recursive: true });
      fs.mkdirSync(path.join(targetDir, '.well-known'), { recursive: true });
      fs.mkdirSync(path.join(targetDir, 'nested'), { recursive: true });

      fs.writeFileSync(path.join(targetDir, 'node_modules', 'dep', 'index.js'), '');
      fs.writeFileSync(path.join(targetDir, '.well-known', 'acme.txt'), '');
      fs.writeFileSync(path.join(targetDir, 'nested', 'app.ts'), '');
      fs.writeFileSync(path.join(targetDir, 'nested', 'logo.PNG'), '');

      const sourceFiles = walkFiles(targetDir, {
        dot: false,
        extensions: ['.ts', '.js'],
        ignoreDirs: ['node_modules'],
      });
      expect(sourceFiles).toEqual(['nested/app.ts']);

      const dotAssets = walkFiles(targetDir, {
        dot: true,
        ignoreDirs: ['node_modules'],
      });
      expect(dotAssets).toContain('.well-known/acme.txt');
      expect(dotAssets).toContain('nested/logo.PNG');
      expect(dotAssets).not.toContain('node_modules/dep/index.js');
    });
  });
});

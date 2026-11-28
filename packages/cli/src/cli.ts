import path from 'node:path';
import { cac } from 'cac';
import pc from 'picocolors';
import prompts from 'prompts';
import {
  formatBytes,
  formatScanSummary,
  pruneAssets,
  scanAssets,
} from '@mediasweep/core';

const cli = cac('mediasweep');

cli
  .command('[publicDir]', 'Scan and prune unreferenced assets in public directory (default: "public")')
  .option('--src <dirs>', 'Source directories to scan for references, comma-separated (default: "src")', {
    default: 'src',
  })
  .option('--dry-run', 'Analyze and report unreferenced media without deleting anything')
  .option('-y, --yes', 'Automatically delete unreferenced files without interactive prompt')
  .option('--backup <dir>', 'Move pruned files to a backup directory instead of deleting permanently')
  .option('--preserve <patterns>', 'Additional comma-separated patterns or filenames to preserve')
  .option('--json', 'Output results as JSON')
  .action(async (publicDirInput, options) => {
    const cwd = process.cwd();
    const publicDir = publicDirInput || 'public';
    const srcDirs = options.src.split(',').map((s: string) => s.trim());
    const preservePatterns = options.preserve
      ? options.preserve.split(',').map((p: string) => p.trim())
      : undefined;

    const absPublicDir = path.isAbsolute(publicDir) ? publicDir : path.join(cwd, publicDir);

    if (!options.json) {
      console.log(`\n${pc.bold(pc.cyan('⚡ MediaSweep Asset Analyzer'))}`);
      console.log(`  Scanning ${pc.bold(publicDir)} against source references in [${srcDirs.join(', ')}]...`);
    }

    const scanResult = await scanAssets({
      publicDir: absPublicDir,
      srcDirs,
      cwd,
      preserve: preservePatterns,
    });

    if (options.json) {
      console.log(JSON.stringify(scanResult, null, 2));
      return;
    }

    console.log(formatScanSummary(scanResult));

    if (scanResult.unreadableFiles.length > 0) {
      console.error(
        pc.bold(
          pc.red(
            `\n⛔ Aborting destructive pruning: Reference scanning was incomplete because ${scanResult.unreadableFiles.length} source file(s) could not be read:`
          )
        )
      );
      for (const f of scanResult.unreadableFiles) {
        console.error(pc.red(`  • ${f}`));
      }
      console.error(
        pc.yellow(
          `\nFail-safe policy: MediaSweep will not prune any assets when source code inspection is incomplete. Fix file read permissions and retry.\n`
        )
      );
      process.exitCode = 1;
      return;
    }

    if (scanResult.unreferencedAssets.length === 0) {
      return;
    }

    // List unreferenced files
    console.log(pc.bold(pc.yellow('Unreferenced files found:')));
    for (const asset of scanResult.unreferencedAssets) {
      console.log(`  ${pc.red('•')} ${asset.relativePath} ${pc.gray(`(${formatBytes(asset.size)})`)}`);
    }
    console.log('');

    if (options.dryRun) {
      console.log(pc.cyan('ℹ Dry run active: no files were deleted.'));
      return;
    }

    let shouldDelete = options.yes;

    if (!shouldDelete) {
      const response = await prompts({
        type: 'confirm',
        name: 'confirm',
        message: `Prune ${scanResult.unreferencedAssets.length} unreferenced assets (${formatBytes(scanResult.unreferencedBytes)})?`,
        initial: false,
      });

      shouldDelete = response.confirm;
    }

    if (!shouldDelete) {
      console.log(pc.gray('Operation cancelled. No files were modified.'));
      return;
    }

    const backupDir = options.backup
      ? path.isAbsolute(options.backup)
        ? options.backup
        : path.join(cwd, options.backup)
      : undefined;

    const pruneResult = await pruneAssets({
      targetDir: absPublicDir,
      assets: scanResult.unreferencedAssets,
      backupDir,
      dryRun: false,
    });

    if (pruneResult.pruned.length > 0) {
      console.log(
        pc.green(
          `\n✔ Successfully pruned ${pruneResult.pruned.length} assets (${formatBytes(pruneResult.prunedBytes)} freed)!`
        )
      );
    }

    if (backupDir && pruneResult.pruned.length > 0) {
      console.log(pc.blue(`ℹ Backed up pruned files to: ${backupDir}`));
    }

    // Surface failed deletions if any
    if (pruneResult.failed.length > 0) {
      console.log(pc.bold(pc.red(`\n✖ Encountered ${pruneResult.failed.length} failure(s) during pruning:`)));
      for (const item of pruneResult.failed) {
        console.log(`  ${pc.red('•')} ${item.path}: ${pc.yellow(item.error)}`);
      }
      process.exitCode = 1;
    }
  });

cli.help();
cli.version('0.1.0');

cli.parse();

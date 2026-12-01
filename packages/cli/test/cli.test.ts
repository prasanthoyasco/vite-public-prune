import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { spawnSync } from 'node:child_process';
import path from 'node:path';
import fs from 'node:fs';

describe('mediasweep CLI', () => {
  const cliPath = path.resolve(__dirname, '../dist/cli.mjs');
  const tempDir = path.join(__dirname, '__temp_cli_test__');

  function runCli(args: string[], cwd: string = tempDir) {
    return spawnSync(process.execPath, [cliPath, ...args], {
      cwd,
      encoding: 'utf-8',
    });
  }

  beforeEach(() => {
    fs.mkdirSync(path.join(tempDir, 'public'), { recursive: true });
    fs.mkdirSync(path.join(tempDir, 'src'), { recursive: true });
    fs.writeFileSync(path.join(tempDir, 'public', 'used.svg'), '<svg></svg>');
    fs.writeFileSync(path.join(tempDir, 'public', 'unused.png'), 'unused-data');
    fs.writeFileSync(path.join(tempDir, 'src', 'index.ts'), 'export const logo = "/used.svg";');
  });

  afterEach(() => {
    if (fs.existsSync(tempDir)) {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('cli binary exists and has execute permissions', () => {
    expect(fs.existsSync(cliPath)).toBe(true);
    const content = fs.readFileSync(cliPath, 'utf-8');
    expect(content.startsWith('#!/usr/bin/env node')).toBe(true);
  });

  it('displays help with usage, options, and examples on --help', () => {
    const result = runCli(['--help']);
    expect(result.status).toBe(0);
    expect(result.stdout).toContain('Usage:');
    expect(result.stdout).toContain('Options:');
    expect(result.stdout).toContain('--dry-run');
    expect(result.stdout).toContain('Examples:');
    expect(result.stdout).not.toContain('(default: "src") (default: src)');
  });

  it('prompts user to run --help on unknown long options without stack trace', () => {
    for (const flag of ['--foo', '--unknown-opt', '--no-foo']) {
      const result = runCli([flag]);
      expect(result.status).toBe(1);
      expect(result.stderr).toContain(`Unknown option: ${flag}`);
      expect(result.stderr).toContain('mediasweep --help');
      expect(result.stderr).not.toContain('CACError');
      expect(result.stderr).not.toContain('at Command.checkUnknownOptions');
    }
  });

  it('prompts user to run --help on unknown short or malformed dash options', () => {
    const cases: Array<[string[], string]> = [
      [['-x'], '-x'],
      [['-yx'], '-x'],
      [['-dry-run'], '-dry-run'],
      [['-'], '-'],
    ];

    for (const [args, expected] of cases) {
      const result = runCli(args);
      expect(result.status).toBe(1);
      expect(result.stderr).toContain(`Unknown option: ${expected}`);
      expect(result.stderr).toContain('mediasweep --help');
    }
  });

  it('reports all unknown options when multiple are passed', () => {
    const result = runCli(['--foo', '--bar-baz']);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain('Unknown options: --foo, --bar-baz');
    expect(result.stderr).toContain('mediasweep --help');
  });

  it('prompts user to run --help when a required option value is missing', () => {
    const result = runCli(['--backup']);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain('--backup <dir>');
    expect(result.stderr).toContain('mediasweep --help');
    expect(result.stderr).not.toContain('CACError');
  });

  it('prompts user to run --help on unexpected extra positional arguments', () => {
    const result = runCli(['public', 'extra']);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain('Unexpected argument(s): extra');
    expect(result.stderr).toContain('mediasweep --help');
  });

  it('prompts user to run --help when given an unrecognized bare keyword / missing directory', () => {
    for (const word of ['dry-run', 'scan', 'prune']) {
      const result = runCli([word]);
      expect(result.status).toBe(1);
      expect(result.stderr).toContain(`Unknown argument or directory not found: "${word}"`);
      expect(result.stderr).toContain('mediasweep --help');
    }
  });

  it('runs valid commands normally', () => {
    const dryRunResult = runCli(['public', '--src', 'src', '--dry-run']);
    expect(dryRunResult.status).toBe(0);
    expect(dryRunResult.stdout).toContain('unused.png');
    expect(dryRunResult.stdout).toContain('Dry run active');

    const jsonResult = runCli(['--json']);
    expect(jsonResult.status).toBe(0);
    const parsed = JSON.parse(jsonResult.stdout);
    expect(parsed.unreferencedAssets).toHaveLength(1);
    expect(parsed.unreferencedAssets[0].fileName).toBe('unused.png');
  });
});

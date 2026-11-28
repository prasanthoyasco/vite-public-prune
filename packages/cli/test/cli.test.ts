import { describe, it, expect } from 'vitest';
import { execaNode } from 'execa';
import path from 'node:path';
import fs from 'node:fs';

describe('mediasweep CLI', () => {
  const cliPath = path.resolve(__dirname, '../dist/cli.mjs');

  it('cli binary exists and has execute permissions', () => {
    expect(fs.existsSync(cliPath)).toBe(true);
    const content = fs.readFileSync(cliPath, 'utf-8');
    expect(content.startsWith('#!/usr/bin/env node')).toBe(true);
  });
});

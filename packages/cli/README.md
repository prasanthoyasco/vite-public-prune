# mediasweep

Interactive CLI for scanning and pruning unreferenced static media assets in frontend projects.

## Installation

Run directly with `npx` or `pnpm dlx`:

```bash
npx mediasweep --dry-run
```

Or install globally / locally:

```bash
pnpm add -D mediasweep
```

## Commands & Usage

```bash
# Analyze public/ against src/ without modifying files
mediasweep --dry-run

# Interactive scan and confirmation
mediasweep

# Prune with automated backup directory
mediasweep --backup .mediasweep-backup

# Output scan results in JSON format
mediasweep --json
```

## CLI Flags

- `--dry-run`: Analyze and report without deleting files.
- `--backup <dir>`: Backup files before deletion.
- `-y, --yes`: Skip confirmation prompt.
- `--src <dirs>`: Comma-separated list of source folders (default: `src`).
- `--preserve <patterns>`: Comma-separated patterns to keep.
- `--json`: Format output as JSON.

## License

MIT

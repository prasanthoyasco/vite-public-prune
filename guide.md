# MediaSweep Publishing Guide

This guide walks you step-by-step through publishing the **MediaSweep** monorepo packages to npm and creating a GitHub release.

## Packages to Publish

This monorepo publishes **3 public npm packages** (`playground/*` is marked `"private": true` and will be skipped):

| Order | Package | Directory | Depends On |
| :--- | :--- | :--- | :--- |
| 1 | `@mediasweep/core` | `packages/core` | `fast-glob`, `picocolors` |
| 2 | `vite-plugin-mediasweep` | `packages/vite-plugin` | `@mediasweep/core` (`workspace:*`) |
| 3 | `mediasweep` (CLI) | `packages/cli` | `@mediasweep/core` (`workspace:*`) |

> **Important:** Always use **`pnpm publish`**, never `npm publish`.
> `packages/cli` and `packages/vite-plugin` depend on `"@mediasweep/core": "workspace:*"`. `pnpm publish` automatically rewrites `workspace:*` to the exact published version (e.g., `0.1.0`). Running `npm publish` directly will ship a broken literal `workspace:*` dependency.

---

## 0. Pre-Publish Checklist

Before your first release, verify these items:

1. **Package metadata & `LICENSE`** *(already completed)*
   - `packages/core/package.json` duplicate keys have been removed.
   - Root MIT `LICENSE` file has been added (automatically bundled by `pnpm publish` into all 3 packages).
   - `@mediasweep/core` already matches your `@mediasweep` npm organization (`https://www.npmjs.com/org/mediasweep`) across `packages/cli/package.json`, `packages/vite-plugin/package.json`, and all source imports.
2. **Keep CLI version in sync**
   - `cli.version('0.1.0')` in `packages/cli/src/cli.ts` matches `"version"` in `packages/cli/package.json`.
3. **Commit all changes to Git**
   - `pnpm publish` enforces a clean git working tree on the publish branch by default. Make sure everything is committed and pushed to `main`.

---

## 1. Run Full Verification Locally

From the monorepo root (`d:\opensource\MediaSweep`), run:

```powershell
pnpm install --frozen-lockfile
pnpm build
pnpm lint
pnpm test
pnpm audit --prod
```

Confirm:
- All 3 packages build cleanly into their respective `dist/` folders.
- `pnpm lint` (`tsc --noEmit`) passes with 0 errors.
- `pnpm test` passes all tests.
- `pnpm audit --prod` reports no unresolved production vulnerabilities.

---

## 2. Log In to npm

Log in to your npm account (enable 2FA on npmjs.com if you haven't already):

```powershell
npm login
npm whoami
```

Verify `npm whoami` prints your npm username, and confirm your account has publish permissions for the `@mediasweep` organization (if publishing `@mediasweep/core`).

---

## 3. Dry-Run & Inspect the Tarballs

Before publishing for real, simulate a publish and inspect what will be uploaded:

```powershell
pnpm -r --filter "./packages/*" publish --dry-run --no-git-checks
```

To inspect the exact files and rewritten `package.json` inside each tarball:

```powershell
pnpm --dir packages/core pack --pack-destination ../../tmp-pack
pnpm --dir packages/vite-plugin pack --pack-destination ../../tmp-pack
pnpm --dir packages/cli pack --pack-destination ../../tmp-pack
```

Verify inside the generated `.tgz` archives (especially `mediasweep` and `vite-plugin-mediasweep`):

```powershell
tar -xOf tmp-pack/mediasweep-0.1.0.tgz package/package.json
tar -xOf tmp-pack/vite-plugin-mediasweep-0.1.0.tgz package/package.json
```

Check that:
- `dist/` files, `README.md`, `LICENSE`, and `package.json` are included.
- `package.json` has `"@mediasweep/core": "0.1.0"` (NOT `"workspace:*"`).
- `packages/cli/dist/cli.mjs` starts with `#!/usr/bin/env node`.

Delete the temporary tarballs afterwards:

```powershell
Remove-Item -Recurse -Force ./tmp-pack
```

---

## 4. Publish to npm

Ensure your git working tree is clean (`git status`), then publish.

### Option A: Publish All Packages Automatically (Recommended)

`pnpm -r publish` automatically resolves the workspace graph and publishes `@mediasweep/core` **first**, followed by `vite-plugin-mediasweep` and `mediasweep`:

```powershell
pnpm -r --filter "./packages/*" publish --access public
```

If your npm account has 2FA enabled for publishing, pass your one-time code with `--otp=123456` (or enter it when prompted).

### Option B: Publish One by One

If you prefer publishing step-by-step:

```powershell
# 1. Core engine first
pnpm --filter @mediasweep/core publish --access public

# 2. Vite plugin
pnpm --filter vite-plugin-mediasweep publish --access public

# 3. CLI tool
pnpm --filter mediasweep publish --access public
```

---

## 5. Verify Published Packages

Wait ~30 seconds for the npm registry to index the new packages, then test them from outside the repo (e.g., in a temporary directory):

```powershell
# Verify metadata on npm
npm view @mediasweep/core version
npm view vite-plugin-mediasweep version dependencies
npm view mediasweep version dependencies

# Test the published CLI directly via npx
npx mediasweep@latest --version
npx mediasweep@latest --help
npx mediasweep@latest --unknown-flag
```

Also verify the npm pages render your READMEs cleanly:
- `https://www.npmjs.com/package/@mediasweep/core`
- `https://www.npmjs.com/package/vite-plugin-mediasweep`
- `https://www.npmjs.com/package/mediasweep`

---

## 6. Tag and Create a GitHub Release

After publishing succeeds, tag the commit and push to GitHub:

```powershell
git tag v0.1.0
git push origin main --tags
```

Then create a release on GitHub (`https://github.com/prasanthoyasco/vite-public-prune/releases/new`) for tag `v0.1.0` summarizing the packages and features.

---

## 7. Publishing Future Updates

When releasing a new version (e.g., `0.1.1` patch, `0.2.0` minor, `1.0.0` major):

1. Bump `"version"` in all 4 places (keep them aligned):
   - `package.json` (root)
   - `packages/core/package.json`
   - `packages/vite-plugin/package.json`
   - `packages/cli/package.json`
   - `packages/cli/src/cli.ts` (`cli.version('...')`)
2. Run full checks:
   ```powershell
   pnpm build
   pnpm lint
   pnpm test
   ```
3. Commit the version bump:
   ```powershell
   git add .
   git commit -m "chore: release v0.1.1"
   ```
4. Publish via `pnpm`:
   ```powershell
   pnpm -r --filter "./packages/*" publish --access public
   ```
5. Tag and push:
   ```powershell
   git tag v0.1.1
   git push origin main --tags
   ```

> **Tip for later:** Once you publish frequently, consider adding `@changesets/cli` + a GitHub Actions release workflow with npm provenance (`--provenance`) so version bumps, changelogs, and npm publishes happen automatically on merge to `main`.

---

## Troubleshooting

| Error | Cause & Fix |
| :--- | :--- |
| `404 Not Found - PUT https://registry.npmjs.org/@mediasweep%2fcore` | The `@mediasweep` npm org doesn't exist yet or your user isn't a member. Create it at `npmjs.com/org/create` or change the package scope. |
| `402 Payment Required` | Scoped packages default to private on npm. Always pass `--access public` (already set in `publishConfig`, too). |
| `403 You cannot publish over the previously published versions` | That version already exists on npm. Bump `"version"` in `package.json` and retry. |
| `EOTP` / `403 Two-factor authentication required` | Pass `--otp=<6-digit-code>` from your authenticator app to `pnpm publish`. |
| `Unclean working tree` | Commit or stash pending git changes before running `pnpm publish` (or pass `--no-git-checks` only if intentional). |
| `Unsupported URL Type "workspace:"` on install | Package was published with `npm publish` instead of `pnpm publish`. Bump the patch version and republish with `pnpm publish`. |

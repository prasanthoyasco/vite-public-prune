# Security Policy & Architecture

## Security Philosophy: Fail-Safe By Default

MediaSweep operates under a fundamental security principle:
> **MediaSweep must never become an attack surface, damage a production build, or delete a file unless it can safely and incontrovertibly establish that the file is eligible for removal.**
> **When uncertain, MediaSweep must ALWAYS preserve the file.**

---

## 1. Security Boundaries & Threat Model

MediaSweep identifies and enforces three distinct security boundaries:

```
┌────────────────────────────────────────────────────────────────────────┐
│                        DEVELOPER ENVIRONMENT                           │
│  - Zero network telemetry / external data exfiltration                │
│  - Zero dynamic command execution (no child_process.exec / eval)       │
│  - Strict isolation from ~/.ssh, ~/.aws, environment credentials       │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │
┌───────────────────────────────────▼────────────────────────────────────┐
│                         PROJECT REPOSITORY                             │
│  - Sensitive files blocklist (.env*, .git*, *.pem, *.key, package.json)│
│  - Symlink attack protection (symlinks outside root are blocked)       │
│  - Source code is strictly READ-ONLY during scanning                   │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │
┌───────────────────────────────────▼────────────────────────────────────┐
│                          TARGET BUILD / OUTPUT                         │
│  - Path containment (blocks traversal: ../, Windows UNC, Drive roots)  │
│  - Multi-layered re-verification (descriptor identity cross-check)     │
│  - Fail-closed exclusive backup retention with collision-free naming   │
└────────────────────────────────────────────────────────────────────────┘
```

### Assets and Boundaries Protected
1. **The Developer's Project**: Source files, environment variables, credentials, dependency manifests (`package.json`), and git history (`.git`).
2. **The Build Output**: Only verified, non-sensitive, unreferenced public assets may ever be pruned from `dist/` or `public/`.
3. **The Developer & CI Machine**: No arbitrary filesystem access, no path traversal, no command execution, and no outbound network communication.

---

## 2. Core Security Invariants & Limitations

| Security Area | Enforced Protection |
| :--- | :--- |
| **Filesystem Isolation** | Every operation is confined to explicitly configured root directories (`targetDir`, `publicDir`, `srcDirs`). Intermediate segments, ancestor directories, and base directories are validated against traversal. |
| **Path Traversal Defense** | Blocks `../`, relative escapes, absolute paths targeting other locations, Windows drive roots (`C:\`, `D:\`), and UNC paths (`\\server\share`). |
| **Symlink & Junction Protection** | Uses native canonical realpath checks across all intermediate segments and ancestor directories to block symlinks and Windows NTFS directory junctions pointing outside configured boundaries. |
| **Hard-Link Attack Defense** | Refuses deletion of multi-linked files (`nlink > 1`) to prevent shared-inode tampering. |
| **Backup Integrity** | Copies bytes directly from the open file descriptor in bounded 64KB chunks with exact size verification, exclusive destination creation (`O_EXCL`), and fail-closed hard-link promotion (`fs.linkSync`). Never overwrites existing destinations and fails closed without unsafe rename fallbacks. Original files are never deleted if backup fails. |
| **Sensitive File Shield** | Built-in immutable blocklist rejects any operation targeting `.env*`, `.git/**`, `node_modules/**`, private keys, certificates, or project configs. |
| **Command Execution** | Absolutely zero usage of `child_process.exec`, `execSync`, `spawn`, `eval`, or dynamic code evaluation. |
| **Network Isolation** | Zero telemetry, zero analytics, zero external API requests. Runs 100% offline. |
| **Conservative Classification** | Any scan error, unreadable file, or dynamic reference pattern causes assets to be preserved. |

### Limitations on Concurrent Filesystem Races & Identity Verification
- **What `lstat`/`fstat` identity comparison protects against**:
  MediaSweep acquires file stats via `fs.lstatSync(targetPath)` during pre-deletion verification and cross-checks them (`ino` and `dev`) against `fs.fstatSync(fd)` after opening the file descriptor. This guarantees that the descriptor opened for backup streaming and verification corresponds to the exact filesystem entity validated at the pathname, detecting path replacement, symlink substitution, or file swapping between path resolution and descriptor open.
- **Remaining limitations of path-based deletion**:
  Node.js does not expose kernel-level atomic unlink-by-file-descriptor (`unlinkat` / `openat`). Because `fs.unlinkSync(targetPath)` operates on a path string after the inspected descriptor is closed, an unavoidable window exists between descriptor close and file unlinking. In a hostile multi-tenant environment where concurrent untrusted processes have write access to the same project directory, complete elimination of this race condition cannot be guaranteed without native platform primitives. MediaSweep operates under a **trusted development and CI build environment** threat model, employing defense-in-depth checks (descriptor inspection, inode identity matching, parent directory consistency) to detect anomalies and fail closed. MediaSweep does not claim protection against attackers with root/administrative privileges or arbitrary concurrent write access to the project directory.

---

## 3. Sensitive Files Shield (Blocklist)

The following patterns can never be inspected for deletion under any circumstances:

- **Environment & Secrets**: `.env`, `.env.*`, `*.pem`, `*.key`, `*.cert`, `*.pfx`, `id_rsa*`, `credentials.json`
- **Version Control**: `.git/**`, `.gitignore`, `.gitattributes`, `.svn/**`, `.hg/**`
- **Package & Config**: `package.json`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `tsconfig*.json`, `vite.config.*`
- **System Folders**: `node_modules/**`, `.ssh/**`, `.aws/**`, `.gnupg/**`

---

## 4. Vulnerability Disclosure

If you discover a security vulnerability in MediaSweep:
1. **Do not open a public GitHub issue.**
2. Report vulnerabilities privately via GitHub Security Advisories or by emailing security contact at `security@mediasweep.dev`.
3. We will respond within 48 hours with an initial evaluation and a remediation timeline.

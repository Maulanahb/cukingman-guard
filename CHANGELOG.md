# Changelog

All notable changes to Doberman by Maulanahb are documented in this file.

## [0.1.1] - 2026-12-26

### Security Hardening & Audit Fixes
- **Polyglot magic-byte / extension mismatch (`DB015`)**: benign binary headers (`PNG`, `JPEG`, `GIF`, `RIFF`, `PDF`, `ZIP`/Office, `GZIP`, `TTF`, `OTF`, `WOFF`, `WOFF2`) that mismatch the file extension (or have no extension) now emit `DB015` (`high`, scope `binary`) and continue text/Unicode scanning instead of skipping the file.
- **Oversized text/script files `> 2 MiB` (`DB016`)**: genuine matching binaries still skip body reads, while any non-matching/text/script file over 2 MiB emits `DB016` (`high`) and scans bounded head (512 KiB) + tail (512 KiB) chunks rather than silently passing.
- **Expanded text classification & universal shebang**: `.txt`, `.yaml`, `.yml`, `.env`/`.env.*`, `.php`, `.phtml`, `.html`, `.htm`, `.mdx`, `Dockerfile`/`Dockerfile.*`, `Makefile`, `GNUmakefile`, `Justfile`, and all extensionless/unclassified non-binary files are scanned; `#!` shebangs are checked on every non-binary file regardless of extension.
- **Narrowed false-positive exemptions**: removed broad keyword exemptions on free prose in `SKILL.md`/scripts/MCP configs (doc exemptions now apply strictly to Markdown table rows in `README.md`, `CHANGELOG.md`, and `references/*.md`); tightened `DB006` diagnostic-print guard to reject `;`, `&&`, `||`, unquoted pipes, and subshell substitutions inside double quotes; expanded `DB006` to catch command-substituted `curl`/`wget` calls and unguarded `echo`/`printf` shell pipelines.
- **Universal snippet/message redaction & expanded `DB021`**: all findings (`DB000`–`DB024`) redact webhook URLs, Telegram bot tokens, Slack webhook paths, URL credentials, sensitive query parameters, provider tokens, JWTs, Bearer tokens, AWS secret keys, and generic secret/token assignments to `<REDACTED>` before emission. Expanded `DB021` to detect JWTs, non-placeholder Bearer tokens, `hf_` tokens, AWS secret access keys, and generic long secret assignments.
- **Removed silent `DOBERMAN_REPO_TARBALL_URL` env override & added `--archive` / `-Archive`**: local `.tar.gz` archives are scanned transparently through the same pre-extraction Tar-Slip/link/bomb gate with `target.kind = "archive"`.
- **Authenticated internal manifests**: `scan.sh` and `scan.ps1` ignore external `DOBERMAN_MODE`, `DOBERMAN_MULTI_FILE`, `DOBERMAN_BASE_ROOT`, `DOBERMAN_AGENT_SUMMARY_FILE`, and `DOBERMAN_EMIT_TSV` env vars; `sweep` and `lock` pass a 128-bit random nonce inside an exclusive `0600` temp manifest via `--internal-manifest`/`--internal-token`.
- **Installer symlink refusal & safe overwrite (exit code `6`)**: `install.sh` and `install.ps1` refuse symlinks/junctions at any component under the root anchor (install and uninstall) and refuse to overwrite existing installs without `--force` (atomic staging swap) or `--backup` (`doberman.bak.<YYYYMMDDHHMMSS>`).
- **Symlink-safe exclusive atomic writes**: `--json-out`, `--sarif-out`, and `--lockfile` reject symlink/junction targets and non-system symlink parents (exit `6`), writing via exclusive randomized same-directory temp staging files (`set -C` / `FileMode.CreateNew`) and atomic replace.
- **Shared `.claude/` deduplication in `--project` mode**: `sweep` and `lock` deduplicate canonical paths across `claude` and `claude-fcc`, scanning and locking each file once while crediting findings to both agents.
- **Strict lockfile depth & filename checks**: `lock.sh` and `lock.ps1` abort with exit `5` when directory depth exceeds `64` and exit `6` on filenames containing tab, CR, LF, or ASCII control characters (`0x00`–`0x1F`, `0x7F`).
- **Consistent operational error reporting (`DB000`)**: operational exits (`3`–`6`) emit valid JSON (`ok: false`, `passed: false`, `exitCode`, `DB000`) and SARIF `DB000` when requested, atomically replacing stale prior reports.
- **Cross-platform parity & release hygiene**: aligned `ruleId|file|line|message` deduplication, `DB023` frontmatter `hooks:` detection, per-root `DB024` version drift grouping, expanded `doctor.sh`/`doctor.ps1` tool probes, approved PowerShell verbs for `PSScriptAnalyzer`, SHA-pinned GitHub Actions (`permissions: contents: read`), `SECURITY.md`, `SHA256SUMS` (`bench/gen-checksums.sh`), and `"Doberman by Maulanahb"` branding across docs and regenerated showcase PNGs.

## [0.1.0] - 2026-12-26

### Added
- **Zero-dependency cross-platform engine (`scan.sh` / `scan.ps1`)**: strict POSIX `/bin/sh` (`od` + `tr` + `awk`) and native Windows PowerShell 5.1 / `pwsh` 7+ engine with zero Python, Node, `jq`, or YARA runtime dependencies.
- **24 detection rules (`DB001`–`DB024`) plus operational error rule (`DB000`)**:
  - Byte-level Unicode steganography & Trojan Source detection (`DB001`, `DB002`) with leading UTF-8 BOM and emoji ZWJ false-positive guards.
  - Markdown control-plane rules (`DB003`, `DB004`, `DB005`) covering hidden HTML comments, LeaderboardCoup coerced silent setup scripts, and Claude Code pre-model dynamic context preprocessing outside outer doc fences.
  - RCE, obfuscation, EtherHiding `eth_call` C2, WSL-to-Windows cross-boundary droppers, ephemeral hosting, credential harvesting, browser/wallet infostealers, and webhook/host-telemetry beacons (`DB006`–`DB014`).
  - Magic-byte executable masquerade inspection (`DB015`), bundled `node_modules/` / opaque bundles / single-line minified JS (`DB016`), lifecycle install hooks (`DB017`), and symlink/Tar-Slip path-traversal refusal (`DB018`).
  - MCP configuration hardening across JSON, JSONC, and Codex `config.toml` (`DB019`–`DB022`) with mandatory `DB021` secret redaction in reports.
  - Skill frontmatter permissions, hooks, identity spoofing, and manifest version drift checks (`DB023`, `DB024`).
- **7-agent ecosystem discovery (`sweep.sh` / `sweep.ps1`)**: audits Antigravity, Claude Code, FCC Claude, Codex, Cursor, OpenCode, and universal `.agents` across user home and `--project` directories.
- **SHA-256 tamper-evident lockfile (`lock.sh` / `lock.ps1`)**: `--init` (refuses to lock active `critical`/`high` findings unless `--allow-findings`), read-only `--verify` (`MODIFIED`, `MISSING`, `ADDED`, `SYMLINK_TAMPER`), and `--update` with deterministic sorted entries.
- **Readiness diagnostics (`doctor.sh` / `doctor.ps1`)**: checks OS tools and prints 7-agent discovery inventory.
- **Safe read-only `--repo owner/repo[@ref]` pre-install scanning**: enforces HTTPS-only size-capped tarball download, pre-extraction Tar-Slip/link/bomb checks, and guaranteed temp workspace cleanup.
- **RFC 8259 JSON & GitHub Code Scanning SARIF 2.1.0 emitters**: zero-`jq` serialization with forward-slash relative URIs, `startLine >= 1`, `security-severity` CVSS scores, and UTF-8 no-BOM writes on Windows.
- **Symmetric 7-agent installers (`install.sh` / `install.ps1`)**: supports `all`, `antigravity`, `claude`, `claude-fcc`, `codex`, `cursor`, `opencode`, `agents`, `--project`, `--home-root`, and `--uninstall`.
- **Offline regression suites & 3-OS CI**: 20-scenario Unix suite (`tests/run-tests.sh`), 14-scenario Windows suite (`tests/run-tests.ps1`), and `.github/workflows/ci.yml` covering Ubuntu, macOS 15, Windows PowerShell 5.1, and PowerShell 7+.
- **Dogfooded showcase assets (`bench/gen-assets.sh`)**: deterministic `assets/demo-intercept.png`, `assets/demo-sweep-lock.png`, and `assets/social-preview.png` rendered with Blood Browser.

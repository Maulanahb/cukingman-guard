# Changelog

All notable changes to Doberman are documented in this file.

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

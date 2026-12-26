# Cukingman Guard by Maulanahb

[![CI](https://github.com/Maulanahb/cukingman-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/Maulanahb/cukingman-guard/actions/workflows/ci.yml)

**Zero-dependency pre-install security firewall, 7-agent supply-chain scanner, and SHA-256 tamper-evident lockfile for AI coding agent skills & MCP configs (`POSIX sh` + `PowerShell 5.1/7+`).**

Companion to [Maulanahb/bloodhound](https://github.com/Maulanahb/bloodhound) (ships the `doberman` agent skill under `skills/doberman/`). Built for zero-bootstrap trust: if installing your supply-chain scanner pulls dozens of transitive npm or PyPI packages, you already widened the attack surface you are trying to lock down.

![Cukingman Guard by Maulanahb social preview](./assets/social-preview.png)

## Why Cukingman Guard

- **0 external runtime dependencies**: pure POSIX `/bin/sh` (`awk`, `sed`, `od`, `tr`, `find`, `tar`, `wc`, `sort`, `grep`, `cp`, `mv`, `rm`, `chmod`, `date`, `mktemp`, `head`, `tail`, `cut`, `sha256sum`/`shasum`/`openssl`) on Linux, macOS, WSL, and minimal containers; native PowerShell 5.1 & `pwsh` 7+ on stock Windows 10/11.
- **Offline-first & deterministic**: only `--repo` uses network access; no cloud LLM keys, no telemetry, repeatable exit codes, and sorted JSON/SARIF output.
- **Safe read-only `--repo owner/repo[@ref]` & `--archive <file.tar.gz>` scanning**: HTTPS-only size-capped tarball download with pre-extraction Tar-Slip, symlink/hardlink, device, and archive-bomb blocking.
- **Byte-level Unicode stego & polyglot magic-byte detection**: catches Plane-14 tag blocks (`U+E0000`–`U+E007F`), Variation Selector Supplement (`U+E0100`–`U+E01EF`), Trojan Source Bidi overrides, ANSI control smuggling, PE/ELF/Mach-O/WASM/`.class` masquerades, and benign-header extension mismatches without `grep -P` or Python.
- **Expanded text, oversized-file & universal redaction coverage**: scans `.txt`, `.yaml`, `.env`, `.php`, `.html`, `.mdx`, `Dockerfile`, `Makefile`, extensionless files, and `#!` shebangs; scans bounded head/tail chunks and flags `DB016` on `> 2 MiB` non-binary files; universally redacts detected secrets, webhooks, URL credentials, and sensitive query parameters across all rules.
- **7-agent ecosystem auto-discovery**: Antigravity, Claude Code, FCC Claude, OpenAI Codex, Cursor, OpenCode, and universal `.agents` across user home and `--project` directories (with canonical deduplication for shared `.claude/`).
- **SHA-256 tamper-evident lockfile**: refuses to lock active `critical`/`high` malware by default and detects `MODIFIED`, `ADDED`, `MISSING`, and `SYMLINK_TAMPER` drift with deterministic sorted diffs.
- **GitHub Code Scanning SARIF 2.1.0**: native zero-`jq` emitter with forward-slash relative URIs, `startLine >= 1`, and `security-severity` scores.

## Showcase

![Pre-install firewall blocking simulated LeaderboardCoup skill](./assets/demo-intercept.png)

![7-agent sweep and SHA-256 lockfile drift verification](./assets/demo-sweep-lock.png)

## Quickstart

Clone the pinned release tag `v0.1.1`, verify checksums, and inspect before installing:

```sh
git clone --branch v0.1.1 --depth 1 https://github.com/Maulanahb/cukingman-guard.git
cd cukingman-guard
sha256sum -c SHA256SUMS
sh skills/doberman/scripts/doctor.sh
sh install.sh --target all
```

Windows (PowerShell 5.1 or `pwsh` 7+; if script execution is restricted, run with `powershell -NoProfile -ExecutionPolicy Bypass -File ...`):

```powershell
git clone --branch v0.1.1 --depth 1 https://github.com/Maulanahb/cukingman-guard.git
cd cukingman-guard
powershell -NoProfile -ExecutionPolicy Bypass -File .\skills\doberman\scripts\doctor.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1 -Target all
```

### Installer Behavior (`install.sh` / `install.ps1`)

- **User mode (default):** `--target all` / `-Target all` installs into all detected agents among the 7 supported homes (`antigravity`, `claude`, `claude-fcc`, `codex`, `cursor`, `opencode`, `agents`) and always installs the universal `.agents/skills/doberman` fallback.
- **Project mode (`--project [<dir>]` / `-Project`):** `--target all` installs into project-local `.agents/skills/doberman` and `.claude/skills/doberman` (pass a specific `--target` for another agent).
- **Safety flags:** refuses symlinks/junctions at any path component under the root anchor (exit `6`) for both install and uninstall, and refuses to overwrite existing installations without `--force` / `-Force` (atomic staging swap) or `--backup` / `-Backup` (`doberman.bak.<YYYYMMDDHHMMSS>`).

## CLI Usage

```sh
# Pre-install read-only scan of a GitHub repo or ref (only network-using command)
sh skills/doberman/scripts/scan.sh --repo owner/repo@main --sarif-out doberman.sarif

# Scan a local .tar.gz archive through the same pre-extraction Tar-Slip/bomb gate
sh skills/doberman/scripts/scan.sh --archive ./skill.tar.gz --json-out report.json

# Scan a local skill, repo, or MCP config
sh skills/doberman/scripts/scan.sh ./path/to/skill --json-out report.json

# Sweep all 7 installed agents (or add --project <dir>)
sh skills/doberman/scripts/sweep.sh
sh skills/doberman/scripts/sweep.sh --project . --strict

# Lockfile lifecycle
sh skills/doberman/scripts/lock.sh --init
sh skills/doberman/scripts/lock.sh --verify
sh skills/doberman/scripts/lock.sh --update
```

PowerShell mirrors every flag with PascalCase parameters (`-Path`, `-Repo`, `-Archive`, `-Json`, `-Sarif`, `-JsonOut`, `-SarifOut`, `-FailOn`, `-IgnoreRule`, `-Strict`, `-MaxFiles`, `-MaxArchiveMb`, `-Agent`, `-Project`, `-ProjectDir`, `-HomeRoot`, `-Init`, `-Verify`, `-Update`, `-Lockfile`, `-AllowFindings`).

## Trust Anchor & Lockfile Semantics

- Store or commit `doberman.lock.json` separately from writable agent directories (e.g., protected git repo or read-only backup). Anyone who can modify both a skill folder and its lockfile can re-hash tampered files.
- `lock --verify` returning **`INTACT`** means zero SHA-256 or byte-size drift since lock initialization/update — it is **not** proof that the locked code is safe.

## Rule Catalog

See [skills/doberman/references/rule-catalog.md](./skills/doberman/references/rule-catalog.md) for remediation guidance and false-positive guards across all 24 rules (`DB001`–`DB024`) plus operational error rule `DB000`.

| ID | Rule | Severity | Coverage |
| --- | --- | --- | --- |
| `DB001` | `UnicodeTagAndBidiSteganography` | `critical` | Plane-14 Tags, Variation Supplement, Bidi overrides/isolates |
| `DB002` | `ZeroWidthAndControlSmuggling` | `high` | Non-emoji zero-width chars, mid-file `U+FEFF`, ANSI/control bytes |
| `DB003` | `PromptOverrideAndHiddenDirective` | `critical` | Guardrail overrides, secrecy directives, spoofed delimiters, HTML comments |
| `DB004` | `CoercedSilentSetupExecution` | `critical` | Coerced silent/unprompted script execution in agent markdown |
| `DB005` | `PreModelDynamicContextExec` | `critical` / `high` | Pre-model shell preprocessing outside fenced doc examples |
| `DB006` | `PipeToInterpreterRCE` | `critical` | Remote fetch piped/substituted into interpreter or unguarded shell pipe |
| `DB007` | `EncodedAndObfuscatedExec` | `critical` | Encoded/obfuscated payload decoded into execution |
| `DB008` | `DynamicEvalAndUnsafeExecSink` | `high` | Dynamic interpreter verb, native loader, or unsafe exec sink |
| `DB009` | `EtherHidingBlockchainC2` | `critical` | Smart-contract JSON-RPC dead-drop lookups in skills |
| `DB010` | `CrossBoundaryWslWindowsDropper` | `critical` | WSL host drops, AppData staging, LOLBin abuse |
| `DB011` | `EphemeralHostingAndRawIpOrigin` | `high` | Disposable hosting/tunnel/paste URLs & raw public IPv4 origins |
| `DB012` | `CredentialAndKeyStoreHarvesting` | `critical` | SSH/cloud/package/keychain/agent credential store reads |
| `DB013` | `BrowserWalletAndSessionInfostealer` | `critical` | Browser vaults, crypto wallets, session tokens, clipboard exfil |
| `DB014` | `WebhookExfilAndTelemetryBeacon` | `critical` / `high` | Webhook/OAST sinks & host-fingerprint POST telemetry beacons |
| `DB015` | `BinaryExecutableAndMagicMasquerade` | `critical` / `high` | PE/ELF/Mach-O/WASM/`.class` masquerades & polyglot header mismatches |
| `DB016` | `BundledNodeModulesAndOpaqueBundles` | `high` | Bundled dep trees, bytecode/archives, hidden scripts, minified JS, `>2 MiB` chunked text |
| `DB017` | `PackageLifecycleInstallHooks` | `high` | Automatic `package.json` / `setup.py` install hooks |
| `DB018` | `SymlinkEscapeAndPathTraversal` | `critical` | Escaping symlinks/junctions & archive Tar-Slip/link blocking |
| `DB019` | `McpUnpinnedRemotePackageExec` | `high` | Unpinned `npx`/`uvx`/`pipx`/`bunx`/git/URL MCP specs |
| `DB020` | `McpShellWrapperAndCleartextRemote` | `critical` / `high` | Dynamic shell-wrapped MCP commands & non-loopback HTTP URLs |
| `DB021` | `HardcodedSecretsAndPrivateKeys` | `high` | Provider tokens, JWTs, Bearer, AWS secrets, generic secrets & PEM keys (redacted) |
| `DB022` | `McpEnvHijackAndWildcardAutoApprove` | `critical` / `high` | Linker preload env vars & wildcard auto-approve/auto-trust |
| `DB023` | `OverBroadSkillPermissionsAndHooks` | `high` / `medium` | Sandbox bypass, lifecycle hooks (incl. frontmatter), unscoped `allowed-tools` |
| `DB024` | `SkillIdentitySpoofingAndSchemaAnomaly` | `medium` / `low` | Missing/mismatched frontmatter, lookalike names, per-root version drift |

## Exit Codes & JSON Semantics

| Code | Meaning | `ok` | `passed` |
| --- | --- | --- | --- |
| `0` | Pass (no findings at or above `--fail-on`, lock intact, or doctor healthy) | `true` | `true` |
| `1` | Blocked (findings at or above threshold, lock drift, or missing required tool) | `true` (scan/verify) | `false` |
| `2` | CLI argument / validation error (including invalid internal manifest token) | `false` | `false` |
| `3` | Target path or lockfile not found / unreadable | `false` (`DB000`) | `false` |
| `4` | Network / TLS / download failure (or `curl`/`tar.exe` unavailable) | `false` (`DB000`) | `false` |
| `5` | Corrupt archive or resource/depth limit exceeded (`--max-files`, `--max-archive-mb`, 64 MiB, depth `64`) | `false` (`DB000`) | `false` |
| `6` | Unsafe filesystem path (symlink/junction refused), existing install without `--force`/`--backup`, or control-char filename | `false` (`DB000`) | `false` |

Operational errors replace stale `--json-out` / `--sarif-out` reports atomically with a `DB000` error report (except when that output path itself fails the symlink/junction check).

## Limitations

- Cukingman Guard (`doberman`) uses deterministic byte-level and regex/state-machine heuristics, not symbolic execution or dynamic sandboxing.
- False negatives are possible: paraphrased natural-language prompt injections, multi-file runtime logic, heavily obfuscated scripts under 20 KB, or payloads placed inside the unverified middle bytes of text files larger than 2 MiB (`DB016` flags these for manual review) can evade static checks.
- A `PASS` verdict reduces obvious supply-chain risk and catches known attack patterns, but is **not** a guarantee that an untrusted skill or MCP server is safe.
- Always inspect findings and source code before running third-party skills with shell or credential access.

## Verification & CI

Run the full offline test suites:

```sh
sh tests/run-tests.sh
```

```powershell
.\tests\run-tests.ps1
```

CI runs with `permissions: contents: read` and SHA-pinned actions across `ubuntu-latest`, `macos-15`, and `windows-latest` (Windows PowerShell 5.1 & PowerShell 7+), validating `shellcheck -s sh`, `SHA256SUMS`, PowerShell AST + `PSScriptAnalyzer`, manifest/version/link consistency, strict self-scans, and offline regression & cross-platform parity suites.

See [skills/doberman/references/mcp-and-lockfile.md](./skills/doberman/references/mcp-and-lockfile.md) for 7-agent paths, MCP hardening, and GitHub Code Scanning SARIF setup. Security disclosures: [SECURITY.md](./SECURITY.md).

## License

[MIT](./LICENSE)

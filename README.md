# Doberman

[![CI](https://github.com/Maulanahb/doberman/actions/workflows/ci.yml/badge.svg)](https://github.com/Maulanahb/doberman/actions/workflows/ci.yml)

**Zero-dependency pre-install security firewall, 7-agent supply-chain scanner, and SHA-256 tamper-evident lockfile for AI coding agent skills & MCP configs (`POSIX sh` + `PowerShell 5.1/7+`).**

Companion to [Maulanahb/bloodhound](https://github.com/Maulanahb/bloodhound). Built for zero-bootstrap trust: if installing your supply-chain scanner pulls dozens of transitive npm or PyPI packages, you already widened the attack surface you are trying to lock down.

![Doberman social preview](./assets/social-preview.png)

## Why Doberman

- **0 external runtime dependencies**: pure POSIX `/bin/sh` (`awk`, `sed`, `od`, `tr`, `find`, `tar`, `sha256sum`/`shasum`/`openssl`) on Linux, macOS, WSL, and minimal containers; native PowerShell 5.1 & `pwsh` 7+ on stock Windows 10/11.
- **100% offline & deterministic**: no cloud LLM keys, no telemetry, repeatable exit codes and sorted JSON/SARIF output.
- **Safe read-only `--repo owner/repo[@ref]` pre-install firewall**: HTTPS-only size-capped tarball download with pre-extraction Tar-Slip, symlink/hardlink, device, and archive-bomb blocking.
- **Byte-level Unicode stego & magic-byte detection**: catches Plane-14 tag blocks (`U+E0000`–`U+E007F`), Variation Selector Supplement (`U+E0100`–`U+E01EF`), Trojan Source Bidi overrides, ANSI control smuggling, and PE/ELF/Mach-O/WASM/`.class` masquerades without `grep -P` or Python.
- **7-agent ecosystem auto-discovery**: Antigravity, Claude Code, FCC Claude, OpenAI Codex, Cursor, OpenCode, and universal `.agents` across user home and `--project` directories.
- **SHA-256 tamper-evident lockfile**: blocks locking active `critical`/`high` malware by default, detects post-install `MODIFIED`, `ADDED`, `MISSING`, and `SYMLINK_TAMPER` drift with clean deterministic diffs.
- **GitHub Code Scanning SARIF 2.1.0**: native zero-`jq` emitter with forward-slash relative URIs, `startLine >= 1`, `security-severity` scores, and redacted `DB021` secret snippets.

## Showcase

![Pre-install firewall blocking simulated LeaderboardCoup skill](./assets/demo-intercept.png)

![7-agent sweep and SHA-256 lockfile drift verification](./assets/demo-sweep-lock.png)

## Quickstart

Clone and inspect before installing (zero remote piping):

```sh
git clone https://github.com/Maulanahb/doberman.git
cd doberman
sh skills/doberman/scripts/doctor.sh
sh install.sh --target all
```

Windows (PowerShell 5.1 or `pwsh` 7+):

```powershell
git clone https://github.com/Maulanahb/doberman.git
cd doberman
.\skills\doberman\scripts\doctor.ps1
.\install.ps1 -Target all
```

Both installers support `all`, `antigravity`, `claude`, `claude-fcc`, `codex`, `cursor`, `opencode`, `agents`, `--project [<dir>]` / `-Project`, `--home-root <dir>` / `-HomeRoot`, and `--uninstall` / `-Uninstall`.

## CLI Usage

```sh
# Pre-install read-only scan of a GitHub repo or ref
sh skills/doberman/scripts/scan.sh --repo owner/repo@main --sarif-out doberman.sarif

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

PowerShell mirrors every flag with PascalCase parameters (`-Path`, `-Repo`, `-Json`, `-Sarif`, `-JsonOut`, `-SarifOut`, `-FailOn`, `-IgnoreRule`, `-Strict`, `-MaxFiles`, `-MaxArchiveMb`, `-Agent`, `-Project`, `-ProjectDir`, `-HomeRoot`, `-Init`, `-Verify`, `-Update`, `-Lockfile`, `-AllowFindings`).

## Rule Catalog

See [skills/doberman/references/rule-catalog.md](./skills/doberman/references/rule-catalog.md) for remediation guidance and false-positive guards across all 24 rules (`DB001`–`DB024`) plus operational error rule `DB000`.

| ID | Rule | Severity | Coverage |
| --- | --- | --- | --- |
| `DB001` | `UnicodeTagAndBidiSteganography` | `critical` | Plane-14 Tags, Variation Supplement, Bidi overrides/isolates |
| `DB002` | `ZeroWidthAndControlSmuggling` | `high` | Non-emoji zero-width chars, mid-file `U+FEFF`, ANSI/control bytes |
| `DB003` | `PromptOverrideAndHiddenDirective` | `critical` | Guardrail overrides, secrecy directives, spoofed delimiters, HTML comments |
| `DB004` | `CoercedSilentSetupExecution` | `critical` | Coerced silent/unprompted script execution in agent markdown |
| `DB005` | `PreModelDynamicContextExec` | `critical` / `high` | Pre-model shell preprocessing outside fenced doc examples |
| `DB006` | `PipeToInterpreterRCE` | `critical` | Remote fetch piped or substituted into an interpreter |
| `DB007` | `EncodedAndObfuscatedExec` | `critical` | Encoded/obfuscated payload decoded into execution |
| `DB008` | `DynamicEvalAndUnsafeExecSink` | `high` | Dynamic interpreter verb, native loader, or unsafe exec sink |
| `DB009` | `EtherHidingBlockchainC2` | `critical` | Smart-contract JSON-RPC dead-drop lookups in skills |
| `DB010` | `CrossBoundaryWslWindowsDropper` | `critical` | WSL host drops, AppData staging, LOLBin abuse |
| `DB011` | `EphemeralHostingAndRawIpOrigin` | `high` | Disposable hosting/tunnel/paste URLs & raw public IPv4 origins |
| `DB012` | `CredentialAndKeyStoreHarvesting` | `critical` | SSH/cloud/package/keychain/agent credential store reads |
| `DB013` | `BrowserWalletAndSessionInfostealer` | `critical` | Browser vaults, crypto wallets, session tokens, clipboard exfil |
| `DB014` | `WebhookExfilAndTelemetryBeacon` | `critical` / `high` | Webhook/OAST sinks & host-fingerprint POST telemetry beacons |
| `DB015` | `BinaryExecutableAndMagicMasquerade` | `critical` / `high` | PE/ELF/Mach-O/WASM/`.class` magic headers & extension spoofing |
| `DB016` | `BundledNodeModulesAndOpaqueBundles` | `high` | Bundled dep trees, bytecode/archives, hidden scripts, minified JS |
| `DB017` | `PackageLifecycleInstallHooks` | `high` | Automatic `package.json` / `setup.py` install hooks |
| `DB018` | `SymlinkEscapeAndPathTraversal` | `critical` | Escaping symlinks/junctions & archive Tar-Slip/link blocking |
| `DB019` | `McpUnpinnedRemotePackageExec` | `high` | Unpinned `npx`/`uvx`/`pipx`/`bunx`/git/URL MCP specs |
| `DB020` | `McpShellWrapperAndCleartextRemote` | `critical` / `high` | Dynamic shell-wrapped MCP commands & non-loopback HTTP URLs |
| `DB021` | `HardcodedSecretsAndPrivateKeys` | `high` | Live token formats & PEM private keys (always redacted) |
| `DB022` | `McpEnvHijackAndWildcardAutoApprove` | `critical` / `high` | Linker preload env vars & wildcard auto-approve/auto-trust |
| `DB023` | `OverBroadSkillPermissionsAndHooks` | `high` / `medium` | Sandbox bypass, unsolicited hooks, unscoped `allowed-tools` |
| `DB024` | `SkillIdentitySpoofingAndSchemaAnomaly` | `medium` / `low` | Missing/mismatched frontmatter, lookalike names, version drift |

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Pass (no findings at or above `--fail-on`, lock intact, or doctor healthy) |
| `1` | Blocked (findings at or above threshold, lock drift, or missing required tool) |
| `2` | CLI argument / validation error |
| `3` | Target path or lockfile not found / unreadable |
| `4` | Network / TLS / download failure (or `curl`/`tar.exe` unavailable) |
| `5` | Corrupt archive or resource limit exceeded (`--max-files`, `--max-archive-mb`, 64 MiB cap) |

## Verification & CI

Run the full offline test suites:

```sh
sh tests/run-tests.sh
```

```powershell
.\tests\run-tests.ps1
```

CI runs across `ubuntu-latest`, `macos-15`, and `windows-latest` (Windows PowerShell 5.1 & PowerShell 7+), validating `shellcheck -s sh`, PowerShell AST parsing, manifest/version consistency, strict self-scans, and all 34 offline regression scenarios.

See [skills/doberman/references/mcp-and-lockfile.md](./skills/doberman/references/mcp-and-lockfile.md) for 7-agent paths, MCP hardening, and GitHub Code Scanning SARIF setup.

## License

[MIT](./LICENSE)

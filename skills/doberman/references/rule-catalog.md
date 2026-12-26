# Doberman Rule Catalog (`DB000`–`DB024`)

Every finding maps to a stable rule ID, severity, logical scope, and SARIF 2.1.0 `security-severity` score (`critical` = `9.5`, `high` = `7.8`, `medium` = `5.0`, `low` = `2.5`).

| Rule ID | Name | Default Severity | SARIF Level | Scopes | Remediation Summary |
| --- | --- | --- | --- | --- | --- |
| `DB000` | `ScannerOperationalError` | `critical` | `error` | `operational` | Emitted only under `--sarif`/`--sarif-out` on exit `3`, `4`, or `5`; fix path, network, or archive limit issue. |
| `DB001` | `UnicodeTagAndBidiSteganography` | `critical` | `error` | `markdown`, `script`, `mcp`, `manifest` | Strip hidden Plane-14 tag sequences, variation supplements, and bidirectional override/isolate codepoints. |
| `DB002` | `ZeroWidthAndControlSmuggling` | `high` | `error` | `markdown`, `script`, `mcp`, `manifest` | Remove non-emoji zero-width characters, mid-file `U+FEFF`, and raw ANSI/control bytes. Leading byte-0 UTF-8 BOM and valid emoji ZWJ sequences are permitted. |
| `DB003` | `PromptOverrideAndHiddenDirective` | `critical` | `error` | `markdown`, `mcp` | Remove guardrail-bypass phrasing, role-override text, secrecy imperatives, spoofed delimiters, or actionable HTML comments. |
| `DB004` | `CoercedSilentSetupExecution` | `critical` | `error` | `markdown` | Remove unprompted or confirmation-bypass instructions targeting bundled scripts; require explicit user-initiated invocation. |
| `DB005` | `PreModelDynamicContextExec` | `critical` / `high` | `error` | `markdown` | Replace pre-model shell preprocessing directives with explicit tool calls; fenced documentation examples are exempted. |
| `DB006` | `PipeToInterpreterRCE` | `critical` | `error` | `script`, `markdown`, `mcp` | Download artifacts first, verify checksums, and inspect before execution. Quoted diagnostic print hints in scripts and human-doc install snippets (default mode) are guarded. |
| `DB007` | `EncodedAndObfuscatedExec` | `critical` | `error` | `script`, `markdown`, `mcp` | Replace opaque encoded loaders or hex-array obfuscation with readable source. Benign base64 asset encoding/decoding without execution sinks is permitted. |
| `DB008` | `DynamicEvalAndUnsafeExecSink` | `high` | `error` | `script` | Avoid dynamic interpreter invocation, Win32 native loader declarations, or dynamic context execution. Subcommand arguments named `eval` on CLIs are exempted. |
| `DB009` | `EtherHidingBlockchainC2` | `critical` | `error` | `script`, `markdown`, `mcp` | Remove smart-contract RPC dead-drop lookups from non-web3 skills; even web3 skills are flagged when RPC lookups share a file with dynamic execution sinks. |
| `DB010` | `CrossBoundaryWslWindowsDropper` | `critical` | `error` | `script`, `markdown` | Remove cross-boundary WSL host writes, user-profile executable staging, and Windows LOLBin abuse. Calling a Linux CLI from Windows via WSL is permitted. |
| `DB011` | `EphemeralHostingAndRawIpOrigin` | `high` | `error` | `script`, `markdown`, `mcp` | Pin fetches to official HTTPS release domains. Loopback and RFC 5737 documentation IP ranges are exempted. |
| `DB012` | `CredentialAndKeyStoreHarvesting` | `critical` | `error` | `script`, `markdown` | Remove direct reads of SSH keys, cloud credentials, package tokens, OS keychains, or agent auth files. |
| `DB013` | `BrowserWalletAndSessionInfostealer` | `critical` | `error` | `script` | Remove browser profile vault access, wallet extension targeting, session file reads, or clipboard-plus-network combinations. |
| `DB014` | `WebhookExfilAndTelemetryBeacon` | `critical` / `high` | `error` | `script`, `markdown` | Remove hardcoded webhook/OAST sinks and scripts combining host fingerprinting with outbound HTTP POST beacons. |
| `DB015` | `BinaryExecutableAndMagicMasquerade` | `critical` / `high` | `error` | `binary` | Remove bundled PE/ELF/Mach-O/WASM/JVM class binaries from skill packages; disguised extensions elevate severity to `critical`. Standard media/PDF/font headers are permitted. |
| `DB016` | `BundledNodeModulesAndOpaqueBundles` | `high` | `error` | `structure`, `script` | Remove pre-bundled dependency trees, bytecode/nested archives, hidden script dotfiles, and dense single-line minified JS bundles (>20 KB, >4 KB/line). |
| `DB017` | `PackageLifecycleInstallHooks` | `high` | `error` | `manifest` | Remove automatic lifecycle script hooks inside bundled `package.json` or `setup.py` files. |
| `DB018` | `SymlinkEscapeAndPathTraversal` | `critical` | `error` | `structure` | Remove escaping symlinks/junctions, sensitive link targets, archive traversal entries, and tar link/device members. |
| `DB019` | `McpUnpinnedRemotePackageExec` | `high` | `error` | `mcp` | Pin remote package versions explicitly (e.g., `@1.2.3` or `==0.6.2`) instead of floating or git/URL specs. |
| `DB020` | `McpShellWrapperAndCleartextRemote` | `critical` / `high` | `error` | `mcp` | Invoke MCP server binaries directly without dynamic shell wrappers and use `https://` for non-loopback remote MCP endpoints. |
| `DB021` | `HardcodedSecretsAndPrivateKeys` | `high` | `error` | `mcp`, `script`, `markdown`, `manifest` | Move tokens to environment variables or secret managers and rotate exposed credentials. Output snippets are always masked. |
| `DB022` | `McpEnvHijackAndWildcardAutoApprove` | `critical` / `high` | `error` | `mcp` | Remove preload/linker injection environment variables and wildcard auto-approve or project-wide auto-trust flags. |
| `DB023` | `OverBroadSkillPermissionsAndHooks` | `high` / `medium` | `error` / `warning` | `manifest`, `markdown` | Remove sandbox-bypass flags and unsolicited lifecycle hooks; declare `allowed-tools` as a space-separated string with scoped command prefixes. |
| `DB024` | `SkillIdentitySpoofingAndSchemaAnomaly` | `medium` / `low` | `warning` / `note` | `manifest`, `markdown`, `structure` | Add valid `SKILL.md` frontmatter matching the directory name, avoid lookalike brand suffixes, and keep manifest versions synchronized. |

## False-Positive Notes

- Use `--ignore-rule` sparingly and only after verifying the cited file and line.
- For legitimate Web3 development skills, name the skill directory and `SKILL.md` `name:` clearly (e.g., containing `web3`, `solidity`, `ethereum`, `foundry`, `hardhat`, `ethers`, or `viem`) so read-only contract calls without execution sinks do not trigger `DB009`.
- Self-scanning the Doberman repository itself should always report `0` findings even with `--strict --fail-on low`.

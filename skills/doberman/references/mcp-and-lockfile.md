# 7-Agent Discovery, MCP Hardening & Lockfile Operations

## 1. Supported Agent Discovery Matrix

All user paths resolve relative to `DOBERMAN_HOME_ROOT` (`--home-root` / `-HomeRoot`, defaulting to `$HOME` on Unix and `$HOME` / `$env:USERPROFILE` on Windows).

| Agent ID | User Skill & Command Dirs | User MCP & Settings Files | Project-Local Paths (`--project`) |
| --- | --- | --- | --- |
| `antigravity` | `.gemini/config/skills`, `.gemini/config/plugins` | `.gemini/antigravity/mcp_config.json`, `.gemini/config/mcp_config.json`, `.gemini/settings.json` | `.gemini/skills`, `.agent/skills`, `.gemini/settings.json` |
| `claude` | `.claude/skills`, `.claude/commands` | `.claude.json`, `.claude/settings.json`, `.claude/settings.local.json`, `.claude/mcp.json` | `.claude/skills`, `.claude/commands`, `.claude/settings.json`, `.claude/settings.local.json`, `.mcp.json`, `CLAUDE.md` |
| `claude-fcc` | `.claude-fcc/skills`, `.claude-fcc/commands` | `.claude-fcc.json`, `.claude-fcc/settings.json`, `.claude-fcc/settings.local.json`, `.claude-fcc/mcp.json` | Shares project `.claude/` and `.mcp.json` |
| `codex` | `.codex/skills` | `.codex/config.toml` | `.codex/skills`, `.codex/config.toml` |
| `cursor` | `.cursor/skills` | `.cursor/mcp.json` | `.cursor/skills`, `.cursor/rules`, `.cursor/mcp.json`, `.cursorrules` |
| `opencode` | `.config/opencode/skills` | `.config/opencode/opencode.json`, `.config/opencode/opencode.jsonc` | `.opencode/skills`, `opencode.json`, `opencode.jsonc` |
| `agents` | `.agents/skills` | — (default lockfile home) | `.agents/skills`, `AGENTS.md` |

## 2. MCP Hardening Checklist

1. **Pin every remote server package**: use explicit `x.y.z` versions instead of floating tags or git/tarball URLs (`DB019`).
2. **Avoid shell wrappers**: pass the binary path and argument array directly rather than wrapping pipelines inside a shell `-c` invocation (`DB020`).
3. **Prefer TLS for remote transports**: only use plain `http://` for loopback addresses (`127.0.0.1`, `localhost`, `[::1]`) (`DB020`).
4. **Never embed raw API tokens**: pass credentials through runtime environment references (`DB021`).
5. **Audit preload env vars and auto-trust settings**: reject loader variables in `env` blocks and keep project-wide auto-approval disabled (`DB022`).

## 3. GitHub Code Scanning SARIF 2.1.0 Integration

Doberman emits SARIF 2.1.0 natively without `jq` or Python:

```yaml
- name: Scan agent skills with Doberman
  run: sh skills/doberman/scripts/scan.sh . --sarif-out doberman.sarif --fail-on high

- name: Upload SARIF to GitHub Code Scanning
  if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: doberman.sarif
```

All `artifactLocation.uri` values use forward-slash relative paths, `startLine` is always `>= 1`, and every result `ruleId` is declared inside `tool.driver.rules[]` with CVSS-style `security-severity` metadata.

## 4. Lockfile Drift & Incident Response

- **Default locations**:
  - User scope: `$HOME_ROOT/.agents/doberman.lock.json` (`chmod 0600` on Unix)
  - Project scope (`--project`): `$PROJECT_ROOT/doberman.lock.json`
- **Deterministic diffs**: entries are sorted lexicographically by `id` (`<scope>:<agent>:<relPath>`) with forward-slash paths and zero volatile timestamps, so clean `--update` runs produce zero git diff.
- **Drift statuses reported by `--verify`**:
  - `MODIFIED`: SHA-256 hash or byte size changed unexpectedly.
  - `ADDED`: untracked file appeared in a watched skill directory or MCP config slot.
  - `MISSING`: locked file was removed.
  - `SYMLINK_TAMPER`: regular file was replaced with a symlink or NTFS reparse point.
- **Response playbook**: stop running affected agents, inspect the flagged file with `scan.sh` / `scan.ps1`, restore clean files from trusted git/release sources, rotate any exposed credentials, and only then run `lock.sh --update` / `lock.ps1 -Update`.

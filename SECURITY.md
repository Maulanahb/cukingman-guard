# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` | Yes |

## Reporting a Vulnerability

Do **not** open a public GitHub issue for security vulnerabilities, bypasses, or scanner escapes.

Please report vulnerabilities privately via GitHub Security Advisories on this repository:

https://github.com/Maulanahb/cukingman-guard/security/advisories/new

Include in your report:

1. Affected script(s) and platform (`scan.sh`/`sweep.sh`/`lock.sh`/`install.sh` or `.ps1` equivalents, OS, shell or PowerShell version).
2. Minimal synthetic reproduction fixture (do **not** send live credentials or real malware).
3. Expected behavior vs actual behavior (rule ID, exit code, or bypass impact).

## Scope

In scope:
- Rule bypasses or polyglot/encoding scan evasions in `DB000`–`DB024`
- Archive extraction escapes (Tar-Slip, symlink/hardlink/device handling, bomb caps)
- Symlink/junction traversal or unsafe file write/overwrite bugs in `install`, `scan`, `sweep`, or `lock`
- Secret redaction leaks in text, JSON, or SARIF output
- Command injection or parser confusion from hostile filenames or configs

Out of scope:
- Heuristic limitations explicitly documented in `README.md` (e.g., paraphrased natural-language attacks or obfuscated logic without recognizable indicators)
- Findings emitted against third-party skills scanned by Doberman

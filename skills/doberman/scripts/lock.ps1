<#
.SYNOPSIS
  Doberman by Maulanahb v0.1.1 - SHA-256 tamper-evident skill & MCP lockfile (PowerShell 5.1 & pwsh 7+).
#>
[CmdletBinding()]
param(
  [switch]$Init,
  [switch]$Verify,
  [switch]$Update,
  [string]$Lockfile = "",
  [switch]$Project,
  [string]$ProjectDir = "",
  [ValidateSet("all", "antigravity", "claude", "claude-fcc", "codex", "cursor", "opencode", "agents")]
  [string]$Agent = "all",
  [string]$HomeRoot = "",
  [switch]$AllowFindings,
  [switch]$Json,
  [switch]$Help
)

$ErrorActionPreference = "Stop"
$DOBERMAN_VERSION = "0.1.1"
$UTF8_NO_BOM = New-Object System.Text.UTF8Encoding($false)

if ($Help) {
  Write-Host @"
Usage: lock.ps1 <-Init|-Verify|-Update> [options]

Options:
  -Init               Run security scan and create deterministic SHA-256 lockfile
  -Verify             Read-only comparison against existing lockfile (exit 1 on drift)
  -Update             Re-scan and update lockfile with +added / ~modified / -removed summary
  -Lockfile <path>    Override lockfile path
  -Project            Lock project-local agent files (default: <dir>\doberman.lock.json)
  -ProjectDir <dir>   Project root (defaults to current directory)
  -Agent <name>       all | antigravity | claude | claude-fcc | codex | cursor | opencode | agents
  -HomeRoot <dir>     Override home directory (or DOBERMAN_HOME_ROOT env)
  -AllowFindings      Permit -Init / -Update even when critical/high findings exist
  -Json               Emit JSON result to stdout

Exit codes:
  0  Intact / initialized / updated
  1  Drift detected (-Verify) or blocked by security findings (-Init/-Update)
  2  CLI argument / validation error
  3  Lockfile or target directory not found
  5  Directory depth limit (64) exceeded
  6  Unsafe path (symlink/junction refused) or hostile filename control character
"@
  exit 0
}

$actCount = 0
$action = ""
if ($Init) { $actCount++; $action = "init" }
if ($Verify) { $actCount++; $action = "verify" }
if ($Update) { $actCount++; $action = "update" }
if ($actCount -ne 1) {
  [Console]::Error.WriteLine("Error: specify exactly one of -Init, -Verify, or -Update.")
  exit 2
}

$scanPs1 = Join-Path $PSScriptRoot "scan.ps1"
if (-not (Test-Path -LiteralPath $scanPs1 -PathType Leaf)) {
  [Console]::Error.WriteLine("Error: missing scan.ps1 at $scanPs1")
  exit 3
}

if ($Project) {
  $pRoot = if ($ProjectDir) { $ProjectDir } else { (Get-Location).Path }
  if (-not (Test-Path -LiteralPath $pRoot -PathType Container)) {
    [Console]::Error.WriteLine("Error: project directory not found: $pRoot")
    exit 3
  }
  $baseRoot = (Resolve-Path -LiteralPath $pRoot).Path
  $lockScope = "project"
  $rootHint = "."
  if (-not $Lockfile) { $Lockfile = Join-Path $baseRoot "doberman.lock.json" }
} else {
  $effectiveHome = if ($HomeRoot) { $HomeRoot } elseif ($env:DOBERMAN_HOME_ROOT) { $env:DOBERMAN_HOME_ROOT } elseif ($HOME) { $HOME } else { $env:USERPROFILE }
  if (-not $effectiveHome -or -not (Test-Path -LiteralPath $effectiveHome -PathType Container)) {
    [Console]::Error.WriteLine("Error: home root not found: $effectiveHome")
    exit 3
  }
  $baseRoot = (Resolve-Path -LiteralPath $effectiveHome).Path
  $lockScope = "user"
  $rootHint = "~/.agents"
  if (-not $Lockfile) { $Lockfile = Join-Path $baseRoot ".agents\doberman.lock.json" }
}

function Test-ReparsePoint([string]$p) {
  if (-not (Test-Path -LiteralPath $p)) { return $false }
  try {
    $it = Get-Item -LiteralPath $p -Force
    return (($it.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)
  } catch { return $true }
}

function Assert-SafeLockPath([string]$lp) {
  if (Test-ReparsePoint $lp) {
    [Console]::Error.WriteLine("Error: refusing symlink/junction lockfile path: $lp")
    exit 6
  }
  if (Test-Path -LiteralPath $lp -PathType Container) {
    [Console]::Error.WriteLine("Error: lockfile path is a directory: $lp")
    exit 6
  }
  $ldir = Split-Path -Parent $lp
  if ($ldir -and (Test-Path -LiteralPath $ldir) -and (Test-ReparsePoint $ldir)) {
    [Console]::Error.WriteLine("Error: refusing lockfile inside symlink/junction directory: $ldir")
    exit 6
  }
}

function Assert-CleanFilename([string]$rel) {
  for ($i = 0; $i -lt $rel.Length; $i++) {
    $c = [int]$rel[$i]
    if ($c -lt 32 -or $c -eq 127) {
      [Console]::Error.WriteLine("Error: refusing lockfile operation on filename with control characters.")
      exit 6
    }
  }
}

function Get-Sha256Hex([string]$filePath) {
  $sha = [System.Security.Cryptography.SHA256]::Create()
  $fs = [System.IO.File]::OpenRead($filePath)
  try {
    $hash = $sha.ComputeHash($fs)
    $sb = New-Object System.Text.StringBuilder
    foreach ($b in $hash) { [void]$sb.Append($b.ToString("x2")) }
    return $sb.ToString()
  } finally {
    $fs.Dispose()
    $sha.Dispose()
  }
}

function Get-HexNonce128 {
  $buf = New-Object byte[] 16
  $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
  try { $rng.GetBytes($buf) } finally { $rng.Dispose() }
  $sb = New-Object System.Text.StringBuilder
  foreach ($b in $buf) { [void]$sb.Append($b.ToString("x2")) }
  return $sb.ToString()
}

Assert-SafeLockPath $Lockfile

$entriesMap = @{}
$scanTargets = New-Object System.Collections.Generic.List[string]
$seenCanonical = New-Object "System.Collections.Generic.HashSet[string]" ([System.StringComparer]::OrdinalIgnoreCase)
$baseNorm = ($baseRoot -replace '\\', '/').TrimEnd('/')

function Add-Entry([string]$ag, [string]$kind, [System.IO.FileSystemInfo]$item) {
  $fullNorm = ($item.FullName -replace '\\', '/')
  $rel = if ($fullNorm.StartsWith("$baseNorm/", [System.StringComparison]::OrdinalIgnoreCase)) {
    $fullNorm.Substring($baseNorm.Length + 1)
  } else { $item.Name }
  Assert-CleanFilename $rel
  $id = "$lockScope`:$ag`:$rel"
  if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
    $entriesMap[$id] = [ordered]@{ id = $id; agent = $ag; kind = $kind; relPath = $rel; sha256 = "SYMLINK"; sizeBytes = 0 }
  } elseif (-not $item.PSIsContainer) {
    $h = Get-Sha256Hex $item.FullName
    $entriesMap[$id] = [ordered]@{ id = $id; agent = $ag; kind = $kind; relPath = $rel; sha256 = $h; sizeBytes = [int64]$item.Length }
  }
}

function Get-DirFileList([string]$ag, [string]$kind, [string]$dir, [int]$depth) {
  if ($depth -gt 64) {
    [Console]::Error.WriteLine("Error: lockfile traversal exceeded maximum directory depth (64) at $dir.")
    exit 5
  }
  foreach ($it in (Get-ChildItem -LiteralPath $dir -Force -ErrorAction SilentlyContinue)) {
    if ($it.Name -eq ".git") { continue }
    if (($it.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
      Add-Entry $ag $kind $it
    } elseif ($it.PSIsContainer) {
      Get-DirFileList $ag $kind $it.FullName ($depth + 1)
    } else {
      Add-Entry $ag $kind $it
    }
  }
}

function Add-DirTarget([string]$ag, [string]$kind, [string]$relDir) {
  $full = Join-Path $baseRoot ($relDir -replace '/', '\')
  if (-not (Test-Path -LiteralPath $full)) { return }
  if (-not $seenCanonical.Add($full)) { return }
  Assert-CleanFilename $relDir
  [void]$scanTargets.Add("TARGET`t$ag`t$kind`t$baseRoot`t$full")
  $it = Get-Item -LiteralPath $full -Force
  if (($it.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
    Add-Entry $ag $kind $it
  } else {
    Get-DirFileList $ag $kind $it.FullName 0
  }
}

function Add-FileTarget([string]$ag, [string]$kind, [string]$relFile) {
  $full = Join-Path $baseRoot ($relFile -replace '/', '\')
  if (-not (Test-Path -LiteralPath $full)) { return }
  if (-not $seenCanonical.Add($full)) { return }
  Assert-CleanFilename $relFile
  [void]$scanTargets.Add("TARGET`t$ag`t$kind`t$baseRoot`t$full")
  Add-Entry $ag $kind (Get-Item -LiteralPath $full -Force)
}

$agentList = if ($Agent -eq "all") {
  @("antigravity", "claude", "claude-fcc", "codex", "cursor", "opencode", "agents")
} else { @($Agent) }

foreach ($ag in $agentList) {
  if ($Project) {
    switch ($ag) {
      "antigravity" {
        Add-DirTarget $ag "skill-file" ".gemini/skills"
        Add-DirTarget $ag "skill-file" ".agent/skills"
        Add-FileTarget $ag "mcp-config" ".gemini/settings.json"
      }
      "claude" {
        Add-DirTarget $ag "skill-file" ".claude/skills"
        Add-DirTarget $ag "skill-file" ".claude/commands"
        Add-FileTarget $ag "mcp-config" ".claude/settings.json"
        Add-FileTarget $ag "mcp-config" ".claude/settings.local.json"
        Add-FileTarget $ag "mcp-config" ".mcp.json"
        Add-FileTarget $ag "agent-doc" "CLAUDE.md"
      }
      "claude-fcc" {
        Add-DirTarget $ag "skill-file" ".claude/skills"
        Add-DirTarget $ag "skill-file" ".claude/commands"
        Add-FileTarget $ag "mcp-config" ".claude/settings.json"
        Add-FileTarget $ag "mcp-config" ".claude/settings.local.json"
        Add-FileTarget $ag "mcp-config" ".mcp.json"
        Add-FileTarget $ag "agent-doc" "CLAUDE.md"
      }
      "codex" {
        Add-DirTarget $ag "skill-file" ".codex/skills"
        Add-FileTarget $ag "mcp-config" ".codex/config.toml"
      }
      "cursor" {
        Add-DirTarget $ag "skill-file" ".cursor/skills"
        Add-DirTarget $ag "skill-file" ".cursor/rules"
        Add-FileTarget $ag "mcp-config" ".cursor/mcp.json"
        Add-FileTarget $ag "agent-doc" ".cursorrules"
      }
      "opencode" {
        Add-DirTarget $ag "skill-file" ".opencode/skills"
        Add-FileTarget $ag "mcp-config" "opencode.json"
        Add-FileTarget $ag "mcp-config" "opencode.jsonc"
      }
      "agents" {
        Add-DirTarget $ag "skill-file" ".agents/skills"
        Add-FileTarget $ag "agent-doc" "AGENTS.md"
      }
    }
  } else {
    switch ($ag) {
      "antigravity" {
        Add-DirTarget $ag "skill-file" ".gemini/config/skills"
        Add-DirTarget $ag "skill-file" ".gemini/config/plugins"
        Add-FileTarget $ag "mcp-config" ".gemini/antigravity/mcp_config.json"
        Add-FileTarget $ag "mcp-config" ".gemini/config/mcp_config.json"
        Add-FileTarget $ag "mcp-config" ".gemini/settings.json"
      }
      "claude" {
        Add-DirTarget $ag "skill-file" ".claude/skills"
        Add-DirTarget $ag "skill-file" ".claude/commands"
        Add-FileTarget $ag "mcp-config" ".claude.json"
        Add-FileTarget $ag "mcp-config" ".claude/settings.json"
        Add-FileTarget $ag "mcp-config" ".claude/settings.local.json"
        Add-FileTarget $ag "mcp-config" ".claude/mcp.json"
      }
      "claude-fcc" {
        Add-DirTarget $ag "skill-file" ".claude-fcc/skills"
        Add-DirTarget $ag "skill-file" ".claude-fcc/commands"
        Add-FileTarget $ag "mcp-config" ".claude-fcc.json"
        Add-FileTarget $ag "mcp-config" ".claude-fcc/settings.json"
        Add-FileTarget $ag "mcp-config" ".claude-fcc/settings.local.json"
        Add-FileTarget $ag "mcp-config" ".claude-fcc/mcp.json"
      }
      "codex" {
        Add-DirTarget $ag "skill-file" ".codex/skills"
        Add-FileTarget $ag "mcp-config" ".codex/config.toml"
      }
      "cursor" {
        Add-DirTarget $ag "skill-file" ".cursor/skills"
        Add-FileTarget $ag "mcp-config" ".cursor/mcp.json"
      }
      "opencode" {
        Add-DirTarget $ag "skill-file" ".config/opencode/skills"
        Add-FileTarget $ag "mcp-config" ".config/opencode/opencode.json"
        Add-FileTarget $ag "mcp-config" ".config/opencode/opencode.jsonc"
      }
      "agents" {
        Add-DirTarget $ag "skill-file" ".agents/skills"
      }
    }
  }
}

$sortedIds = @($entriesMap.Keys | Sort-Object)
$sortedEntries = New-Object System.Collections.Generic.List[object]
foreach ($id in $sortedIds) { [void]$sortedEntries.Add($entriesMap[$id]) }

function Compare-LockEntryMap([object[]]$oldArr, [hashtable]$newMap) {
  $oldMap = @{}
  foreach ($o in $oldArr) { $oldMap[[string]$o.id] = $o }
  $drift = New-Object System.Collections.Generic.List[object]
  foreach ($id in ($newMap.Keys | Sort-Object)) {
    $n = $newMap[$id]
    if (-not $oldMap.ContainsKey($id)) {
      [void]$drift.Add([ordered]@{ status = "ADDED"; id = $id; relPath = [string]$n.relPath })
    } else {
      $o = $oldMap[$id]
      if ([string]$n.sha256 -eq "SYMLINK" -and [string]$o.sha256 -ne "SYMLINK") {
        [void]$drift.Add([ordered]@{ status = "SYMLINK_TAMPER"; id = $id; relPath = [string]$n.relPath })
      } elseif ([string]$n.sha256 -ne [string]$o.sha256 -or [int64]$n.sizeBytes -ne [int64]$o.sizeBytes) {
        [void]$drift.Add([ordered]@{ status = "MODIFIED"; id = $id; relPath = [string]$n.relPath })
      }
    }
  }
  foreach ($id in ($oldMap.Keys | Sort-Object)) {
    if (-not $newMap.ContainsKey($id)) {
      $o = $oldMap[$id]
      [void]$drift.Add([ordered]@{ status = "MISSING"; id = $id; relPath = [string]$o.relPath })
    }
  }
  return $drift.ToArray()
}

if ($action -eq "verify") {
  if (-not (Test-Path -LiteralPath $Lockfile -PathType Leaf)) {
    [Console]::Error.WriteLine("Error: lockfile not found: $Lockfile")
    exit 3
  }
  $oldDoc = [System.IO.File]::ReadAllText($Lockfile, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
  $oldArr = @($oldDoc.entries)
  $drift = Compare-LockEntryMap $oldArr $entriesMap
  $passed = ($drift.Count -eq 0)
  $rc = if ($passed) { 0 } else { 1 }
  if ($Json) {
    $res = [ordered]@{
      schemaVersion = "1.0.0"
      tool          = [ordered]@{ name = "doberman"; version = $DOBERMAN_VERSION }
      ok            = $true
      action        = "verify"
      passed        = $passed
      exitCode      = $rc
      lockfile      = $Lockfile
      entryCount    = $sortedEntries.Count
      driftCount    = $drift.Count
      drift         = $drift
    }
    Write-Output ($res | ConvertTo-Json -Depth 12)
  } else {
    if ($passed) {
      Write-Host "Doberman by Maulanahb v$DOBERMAN_VERSION - Lockfile Verify: INTACT ($($sortedEntries.Count) entries verified)"
    } else {
      Write-Host "Doberman by Maulanahb v$DOBERMAN_VERSION - Lockfile Verify: DRIFT DETECTED ($($drift.Count) issue(s))"
      foreach ($d in $drift) {
        Write-Host ("  [{0,-14}] {1}" -f $d.status, $d.relPath)
      }
    }
  }
  exit $rc
}

# Security gate for -Init / -Update via authenticated internal manifest
if ($scanTargets.Count -gt 0) {
  $work = Join-Path ([System.IO.Path]::GetTempPath()) ("doberman-lock-" + [Guid]::NewGuid().ToString("N"))
  New-Item -ItemType Directory -Path $work -Force | Out-Null
  try {
    $nonce = Get-HexNonce128
    $mp = Join-Path $work "internal-manifest.tsv"
    $lines = New-Object System.Collections.Generic.List[string]
    [void]$lines.Add("# DOBERMAN-INTERNAL $nonce")
    [void]$lines.Add("MODE`tlock")
    [void]$lines.Add("BASE`t$baseRoot")
    [void]$lines.Add("EMIT_TSV`t")
    foreach ($t in $scanTargets) { [void]$lines.Add($t) }
    $fsM = New-Object System.IO.FileStream($mp, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
    try {
      $mb = $UTF8_NO_BOM.GetBytes(($lines.ToArray() -join "`n") + "`n")
      $fsM.Write($mb, 0, $mb.Length)
    } finally { $fsM.Dispose() }

    $gateOut = & $scanPs1 -InternalManifest $mp -InternalToken $nonce -FailOn high 2>&1 6>&1
    $scanRc = $LASTEXITCODE
    if ($scanRc -gt 1) {
      [Console]::Error.WriteLine("Error: security scan failed with exit code $scanRc.")
      exit $scanRc
    }
    if ($scanRc -eq 1 -and -not $AllowFindings) {
      if ($Json) {
        Write-Output ([ordered]@{
          schemaVersion = "1.0.0"
          tool          = [ordered]@{ name = "doberman"; version = $DOBERMAN_VERSION }
          ok            = $false
          action        = $action
          passed        = $false
          exitCode      = 1
          reason        = "security_findings_blocked"
        } | ConvertTo-Json -Depth 6)
      } else {
        [Console]::Error.WriteLine("Error: refusing to $action lockfile due to critical/high security findings (pass -AllowFindings to override).")
        foreach ($ln in $gateOut) { [Console]::Error.WriteLine([string]$ln) }
      }
      exit 1
    }
  } finally {
    if (Test-Path -LiteralPath $work) { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue }
  }
}

$added = 0; $modified = 0; $removed = 0
if ($action -eq "update" -and (Test-Path -LiteralPath $Lockfile -PathType Leaf)) {
  $oldDoc = [System.IO.File]::ReadAllText($Lockfile, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
  $drift = Compare-LockEntryMap @($oldDoc.entries) $entriesMap
  foreach ($d in $drift) {
    if ($d.status -eq "ADDED") { $added++ }
    elseif ($d.status -eq "MISSING") { $removed++ }
    else { $modified++ }
  }
}

Assert-SafeLockPath $Lockfile
$lockObj = [ordered]@{
  schemaVersion = "1.0.0"
  tool          = [ordered]@{ name = "doberman"; version = $DOBERMAN_VERSION }
  scope         = $lockScope
  rootHint      = $rootHint
  entryCount    = $sortedEntries.Count
  entries       = $sortedEntries.ToArray()
}
$lockDir = Split-Path -Parent $Lockfile
if ($lockDir -and -not (Test-Path -LiteralPath $lockDir -PathType Container)) {
  New-Item -ItemType Directory -Path $lockDir -Force | Out-Null
}
$stage = ""
for ($try = 0; $try -lt 20; $try++) {
  $rand = [Guid]::NewGuid().ToString("N").Substring(0, 16)
  $cand = Join-Path $lockDir (".{0}.tmp.{1}" -f [System.IO.Path]::GetFileName($Lockfile), $rand)
  try {
    $fs = New-Object System.IO.FileStream($cand, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
    try {
      $bytes = $UTF8_NO_BOM.GetBytes(($lockObj | ConvertTo-Json -Depth 12))
      $fs.Write($bytes, 0, $bytes.Length)
      $fs.Flush()
    } finally { $fs.Dispose() }
    $stage = $cand
    break
  } catch [System.IO.IOException] { continue }
}
if (-not $stage) {
  [Console]::Error.WriteLine("Error: failed to create exclusive staging lockfile.")
  exit 6
}
try {
  if (Test-ReparsePoint $Lockfile) {
    Remove-Item -LiteralPath $stage -Force -ErrorAction SilentlyContinue
    [Console]::Error.WriteLine("Error: lockfile became a symlink/junction before replace: $Lockfile")
    exit 6
  }
  if (Test-Path -LiteralPath $Lockfile -PathType Leaf) {
    [System.IO.File]::Replace($stage, $Lockfile, [NullString]::Value)
  } else {
    [System.IO.File]::Move($stage, $Lockfile)
  }
} catch {
  Remove-Item -LiteralPath $stage -Force -ErrorAction SilentlyContinue
  [Console]::Error.WriteLine("Error: failed to finalize lockfile: $($_.Exception.Message)")
  exit 6
}

if ($Json) {
  Write-Output ([ordered]@{
    schemaVersion = "1.0.0"
    tool          = [ordered]@{ name = "doberman"; version = $DOBERMAN_VERSION }
    ok            = $true
    action        = $action
    passed        = $true
    exitCode      = 0
    lockfile      = $Lockfile
    entryCount    = $sortedEntries.Count
    added         = $added
    modified      = $modified
    removed       = $removed
  } | ConvertTo-Json -Depth 6)
} else {
  if ($action -eq "update") {
    Write-Host "Doberman by Maulanahb v$DOBERMAN_VERSION - Lockfile Updated: $Lockfile ($($sortedEntries.Count) entries; +$added added, ~$modified modified, -$removed removed)"
  } else {
    Write-Host "Doberman by Maulanahb v$DOBERMAN_VERSION - Lockfile Initialized: $Lockfile ($($sortedEntries.Count) entries)"
  }
}
exit 0

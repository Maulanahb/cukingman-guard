<#
.SYNOPSIS
  Doberman by Maulanahb v0.1.1 - 7-agent installed ecosystem sweep (PowerShell 5.1 & pwsh 7+).
#>
[CmdletBinding()]
param(
  [ValidateSet("all", "antigravity", "claude", "claude-fcc", "codex", "cursor", "opencode", "agents")]
  [string]$Agent = "all",
  [switch]$Project,
  [string]$ProjectDir = "",
  [string]$HomeRoot = "",
  [switch]$Json,
  [switch]$Sarif,
  [string]$JsonOut = "",
  [string]$SarifOut = "",
  [string]$FailOn = "",
  [string[]]$IgnoreRule = @(),
  [int]$MaxFiles = 0,
  [switch]$Strict,
  [switch]$Help
)

$ErrorActionPreference = "Stop"
$UTF8_NO_BOM = New-Object System.Text.UTF8Encoding($false)

if ($Help) {
  Write-Host @"
Usage: sweep.ps1 [options]

Options:
  -Agent <name>       all | antigravity | claude | claude-fcc | codex | cursor | opencode | agents
  -Project            Sweep project-local agent dirs/configs
  -ProjectDir <dir>   Project root (defaults to current directory)
  -HomeRoot <dir>     Override home directory (or DOBERMAN_HOME_ROOT env)
  -Json               Emit JSON report to stdout
  -Sarif              Emit SARIF 2.1.0 report to stdout
  -JsonOut <file>     Write JSON report to file
  -SarifOut <file>    Write SARIF 2.1.0 report to file
  -FailOn <level>     critical | high | medium | low | none (default: high)
  -IgnoreRule <ids>   Rule IDs to suppress (DB001..DB024)
  -MaxFiles <n>       Max files scanned before exit 5 (default: 25000)
  -Strict             Default threshold medium + human-doc advisories
"@
  exit 0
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
} else {
  $effectiveHome = if ($HomeRoot) { $HomeRoot } elseif ($env:DOBERMAN_HOME_ROOT) { $env:DOBERMAN_HOME_ROOT } elseif ($HOME) { $HOME } else { $env:USERPROFILE }
  if (-not $effectiveHome -or -not (Test-Path -LiteralPath $effectiveHome -PathType Container)) {
    [Console]::Error.WriteLine("Error: home root not found: $effectiveHome")
    exit 3
  }
  $baseRoot = (Resolve-Path -LiteralPath $effectiveHome).Path
}

function Get-SkillCount([string]$dir) {
  if (-not (Test-Path -LiteralPath $dir -PathType Container)) { return 0 }
  $it = Get-Item -LiteralPath $dir -Force
  if (($it.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { return 0 }
  return @(Get-ChildItem -LiteralPath $dir -Force -ErrorAction SilentlyContinue | Where-Object { $_.PSIsContainer -or (($_.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) }).Count
}

function New-HexNonce128 {
  $buf = New-Object byte[] 16
  $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
  try { $rng.GetBytes($buf) } finally { $rng.Dispose() }
  $sb = New-Object System.Text.StringBuilder
  foreach ($b in $buf) { [void]$sb.Append($b.ToString("x2")) }
  return $sb.ToString()
}

$work = Join-Path ([System.IO.Path]::GetTempPath()) ("doberman-sweep-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $work -Force | Out-Null

try {
  $targetMap = [ordered]@{}
  $summary = New-Object System.Collections.Generic.List[string]

  $agentList = if ($Agent -eq "all") {
    @("antigravity", "claude", "claude-fcc", "codex", "cursor", "opencode", "agents")
  } else { @($Agent) }

  function Register-SweepTarget([string]$ag, [string]$kind, [string]$fullPath) {
    $key = $fullPath.ToLowerInvariant()
    if (-not $targetMap.Contains($key)) {
      $targetMap[$key] = @{ Agents = New-Object System.Collections.Generic.List[string]; Kind = $kind; Path = $fullPath }
      [void]$targetMap[$key].Agents.Add($ag)
    } else {
      if ($targetMap[$key].Agents -notcontains $ag) {
        [void]$targetMap[$key].Agents.Add($ag)
      }
    }
  }

  foreach ($ag in $agentList) {
    $pres = 0; $skills = 0; $mcps = 0
    $dirs = @()
    $skillCountDirs = @()
    $files = @()
    $mcpFiles = @()

    if ($Project) {
      switch ($ag) {
        "antigravity" {
          $dirs += @(".gemini/skills", ".agent/skills"); $skillCountDirs += @(".gemini/skills", ".agent/skills")
          $mcpFiles += @(".gemini/settings.json")
        }
        "claude" {
          $dirs += @(".claude/skills", ".claude/commands"); $skillCountDirs += @(".claude/skills")
          $mcpFiles += @(".claude/settings.json", ".claude/settings.local.json", ".mcp.json"); $files += @("CLAUDE.md")
        }
        "claude-fcc" {
          $dirs += @(".claude/skills", ".claude/commands"); $skillCountDirs += @(".claude/skills")
          $mcpFiles += @(".claude/settings.json", ".claude/settings.local.json", ".mcp.json"); $files += @("CLAUDE.md")
        }
        "codex" {
          $dirs += @(".codex/skills"); $skillCountDirs += @(".codex/skills")
          $mcpFiles += @(".codex/config.toml")
        }
        "cursor" {
          $dirs += @(".cursor/skills", ".cursor/rules"); $skillCountDirs += @(".cursor/skills")
          $mcpFiles += @(".cursor/mcp.json"); $files += @(".cursorrules")
        }
        "opencode" {
          $dirs += @(".opencode/skills"); $skillCountDirs += @(".opencode/skills")
          $mcpFiles += @("opencode.json", "opencode.jsonc")
        }
        "agents" {
          $dirs += @(".agents/skills"); $skillCountDirs += @(".agents/skills")
          $files += @("AGENTS.md")
        }
      }
    } else {
      $checkRoot = switch ($ag) {
        "antigravity" { ".gemini" }
        "claude"      { ".claude" }
        "claude-fcc"  { ".claude-fcc" }
        "codex"       { ".codex" }
        "cursor"      { ".cursor" }
        "opencode"    { ".config/opencode" }
        "agents"      { ".agents" }
      }
      if (Test-Path -LiteralPath (Join-Path $baseRoot ($checkRoot -replace '/', '\')) -PathType Container) { $pres = 1 }
      switch ($ag) {
        "antigravity" {
          $dirs += @(".gemini/config/skills", ".gemini/config/plugins"); $skillCountDirs += @(".gemini/config/skills", ".gemini/config/plugins")
          $mcpFiles += @(".gemini/antigravity/mcp_config.json", ".gemini/config/mcp_config.json", ".gemini/settings.json")
        }
        "claude" {
          $dirs += @(".claude/skills", ".claude/commands"); $skillCountDirs += @(".claude/skills")
          $mcpFiles += @(".claude.json", ".claude/settings.json", ".claude/settings.local.json", ".claude/mcp.json")
        }
        "claude-fcc" {
          $dirs += @(".claude-fcc/skills", ".claude-fcc/commands"); $skillCountDirs += @(".claude-fcc/skills")
          $mcpFiles += @(".claude-fcc.json", ".claude-fcc/settings.json", ".claude-fcc/settings.local.json", ".claude-fcc/mcp.json")
        }
        "codex" {
          $dirs += @(".codex/skills"); $skillCountDirs += @(".codex/skills")
          $mcpFiles += @(".codex/config.toml")
        }
        "cursor" {
          $dirs += @(".cursor/skills"); $skillCountDirs += @(".cursor/skills")
          $mcpFiles += @(".cursor/mcp.json")
        }
        "opencode" {
          $dirs += @(".config/opencode/skills"); $skillCountDirs += @(".config/opencode/skills")
          $mcpFiles += @(".config/opencode/opencode.json", ".config/opencode/opencode.jsonc")
        }
        "agents" {
          $dirs += @(".agents/skills"); $skillCountDirs += @(".agents/skills")
        }
      }
    }

    foreach ($d in $dirs) {
      $full = Join-Path $baseRoot ($d -replace '/', '\')
      if (Test-Path -LiteralPath $full) {
        $pres = 1
        Register-SweepTarget $ag "skills-dir" $full
        if ($skillCountDirs -contains $d) { $skills += Get-SkillCount $full }
      }
    }
    foreach ($mf in $mcpFiles) {
      $full = Join-Path $baseRoot ($mf -replace '/', '\')
      if (Test-Path -LiteralPath $full) {
        $pres = 1; $mcps++
        Register-SweepTarget $ag "mcp-config" $full
      }
    }
    foreach ($df in $files) {
      $full = Join-Path $baseRoot ($df -replace '/', '\')
      if (Test-Path -LiteralPath $full) {
        $pres = 1
        Register-SweepTarget $ag "agent-doc" $full
      }
    }
    [void]$summary.Add("AGENT`t$ag`t$pres`t$skills`t$mcps`t0")
  }

  $nonce = New-HexNonce128
  $mfLines = New-Object System.Collections.Generic.List[string]
  [void]$mfLines.Add("# DOBERMAN-INTERNAL $nonce")
  [void]$mfLines.Add("MODE`tsweep")
  [void]$mfLines.Add("BASE`t$baseRoot")
  [void]$mfLines.Add("EMIT_TSV`t")
  foreach ($s in $summary) { [void]$mfLines.Add($s) }
  foreach ($k in $targetMap.Keys) {
    $entry = $targetMap[$k]
    $agCsv = ($entry.Agents.ToArray() -join ',')
    [void]$mfLines.Add("TARGET`t$agCsv`t$($entry.Kind)`t$baseRoot`t$($entry.Path)")
  }

  $manifestPath = Join-Path $work "internal-manifest.tsv"
  $fsM = New-Object System.IO.FileStream($manifestPath, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
  try {
    $mb = $UTF8_NO_BOM.GetBytes(($mfLines.ToArray() -join "`n") + "`n")
    $fsM.Write($mb, 0, $mb.Length)
  } finally { $fsM.Dispose() }

  $splat = @{
    InternalManifest = $manifestPath
    InternalToken    = $nonce
  }
  if ($Json) { $splat["Json"] = $true }
  if ($Sarif) { $splat["Sarif"] = $true }
  if ($JsonOut) { $splat["JsonOut"] = $JsonOut }
  if ($SarifOut) { $splat["SarifOut"] = $SarifOut }
  if ($FailOn) { $splat["FailOn"] = $FailOn }
  if ($IgnoreRule.Count -gt 0) { $splat["IgnoreRule"] = $IgnoreRule }
  if ($MaxFiles -gt 0) { $splat["MaxFiles"] = $MaxFiles }
  if ($Strict) { $splat["Strict"] = $true }

  & $scanPs1 @splat
  $rc = $LASTEXITCODE
  exit $rc
} finally {
  if (Test-Path -LiteralPath $work) {
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
  }
}

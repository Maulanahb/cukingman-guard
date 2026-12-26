<#
.SYNOPSIS
  Doberman v0.1.0 - 7-agent installed ecosystem sweep (PowerShell 5.1 & pwsh 7+).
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
  [switch]$Strict,
  [int]$MaxFiles = 0,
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
  -Strict             Default threshold medium + human-doc advisories
  -MaxFiles <n>       Max files scanned before exit 5 (default: 25000)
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

function Count-Skills([string]$dir) {
  if (-not (Test-Path -LiteralPath $dir -PathType Container)) { return 0 }
  $it = Get-Item -LiteralPath $dir -Force
  if (($it.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { return 0 }
  return @(Get-ChildItem -LiteralPath $dir -Force -ErrorAction SilentlyContinue | Where-Object { $_.PSIsContainer -or (($_.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) }).Count
}

$work = Join-Path ([System.IO.Path]::GetTempPath()) ("doberman-sweep-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $work -Force | Out-Null

$prevMode = $env:DOBERMAN_MODE
$prevBase = $env:DOBERMAN_BASE_ROOT
$prevMulti = $env:DOBERMAN_MULTI_FILE
$prevSum = $env:DOBERMAN_AGENT_SUMMARY_FILE

try {
  $targets = New-Object System.Collections.Generic.List[string]
  $summary = New-Object System.Collections.Generic.List[string]

  $agentList = if ($Agent -eq "all") {
    @("antigravity", "claude", "claude-fcc", "codex", "cursor", "opencode", "agents")
  } else { @($Agent) }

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
        [void]$targets.Add("$ag`tskills-dir`t$baseRoot`t$full")
        if ($skillCountDirs -contains $d) { $skills += Count-Skills $full }
      }
    }
    foreach ($mf in $mcpFiles) {
      $full = Join-Path $baseRoot ($mf -replace '/', '\')
      if (Test-Path -LiteralPath $full) {
        $pres = 1; $mcps++
        [void]$targets.Add("$ag`tmcp-config`t$baseRoot`t$full")
      }
    }
    foreach ($df in $files) {
      $full = Join-Path $baseRoot ($df -replace '/', '\')
      if (Test-Path -LiteralPath $full) {
        $pres = 1
        [void]$targets.Add("$ag`tagent-doc`t$baseRoot`t$full")
      }
    }
    [void]$summary.Add("$ag`t$pres`t$skills`t$mcps`t0")
  }

  $multiPath = Join-Path $work "targets.tsv"
  $sumPath = Join-Path $work "agents.tsv"
  [System.IO.File]::WriteAllText($multiPath, (($targets.ToArray() -join "`n") + $(if ($targets.Count -gt 0) { "`n" } else { "" })), $UTF8_NO_BOM)
  [System.IO.File]::WriteAllText($sumPath, (($summary.ToArray() -join "`n") + "`n"), $UTF8_NO_BOM)

  $env:DOBERMAN_MODE = "sweep"
  $env:DOBERMAN_BASE_ROOT = $baseRoot
  $env:DOBERMAN_MULTI_FILE = $multiPath
  $env:DOBERMAN_AGENT_SUMMARY_FILE = $sumPath

  $splat = @{}
  if ($Json) { $splat["Json"] = $true }
  if ($Sarif) { $splat["Sarif"] = $true }
  if ($JsonOut) { $splat["JsonOut"] = $JsonOut }
  if ($SarifOut) { $splat["SarifOut"] = $SarifOut }
  if ($FailOn) { $splat["FailOn"] = $FailOn }
  if ($IgnoreRule.Count -gt 0) { $splat["IgnoreRule"] = $IgnoreRule }
  if ($Strict) { $splat["Strict"] = $true }
  if ($MaxFiles -gt 0) { $splat["MaxFiles"] = $MaxFiles }

  & $scanPs1 @splat
  $rc = $LASTEXITCODE
  exit $rc
} finally {
  $env:DOBERMAN_MODE = $prevMode
  $env:DOBERMAN_BASE_ROOT = $prevBase
  $env:DOBERMAN_MULTI_FILE = $prevMulti
  $env:DOBERMAN_AGENT_SUMMARY_FILE = $prevSum
  if (Test-Path -LiteralPath $work) {
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
  }
}

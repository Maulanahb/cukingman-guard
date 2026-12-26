<#
.SYNOPSIS
  Universal zero-dependency installer for Doberman (Windows PowerShell 5.1 & pwsh 7+).
.EXAMPLE
  .\install.ps1
  .\install.ps1 -Target claude-fcc
  .\install.ps1 -Project
  .\install.ps1 -HomeRoot C:\tmp\fake-home -Target all
  .\install.ps1 -Uninstall
#>
[CmdletBinding()]
param(
  [ValidateSet("all", "antigravity", "claude", "claude-fcc", "codex", "cursor", "opencode", "agents")]
  [string]$Target = "all",
  [switch]$Project,
  [string]$ProjectDir = "",
  [string]$HomeRoot = "",
  [switch]$Uninstall
)

$ErrorActionPreference = "Stop"
$src = Join-Path $PSScriptRoot "skills\doberman"
if (-not $Uninstall -and -not (Test-Path -LiteralPath (Join-Path $src "SKILL.md"))) {
  [Console]::Error.WriteLine("Error: missing source skill at $src")
  exit 1
}

if ($Project) {
  $pRoot = if ($ProjectDir) { $ProjectDir } else { (Get-Location).Path }
  if (-not (Test-Path -LiteralPath $pRoot -PathType Container)) {
    [Console]::Error.WriteLine("Error: project directory not found: $pRoot")
    exit 3
  }
  $pRoot = (Resolve-Path -LiteralPath $pRoot).Path
  $map = [ordered]@{
    "project-antigravity" = Join-Path $pRoot ".gemini\skills\doberman"
    "project-claude"      = Join-Path $pRoot ".claude\skills\doberman"
    "project-codex"       = Join-Path $pRoot ".codex\skills\doberman"
    "project-cursor"      = Join-Path $pRoot ".cursor\skills\doberman"
    "project-opencode"    = Join-Path $pRoot ".opencode\skills\doberman"
    "project-agents"      = Join-Path $pRoot ".agents\skills\doberman"
  }
  if ($Target -eq "all") {
    $targets = @("project-agents", "project-claude")
  } elseif ($Target -eq "claude-fcc") {
    $targets = @("project-claude")
  } else {
    $targets = @("project-$Target")
  }
} else {
  $effectiveHome = if ($HomeRoot) {
    $HomeRoot
  } elseif ($env:DOBERMAN_HOME_ROOT) {
    $env:DOBERMAN_HOME_ROOT
  } elseif ($HOME) {
    $HOME
  } else {
    $env:USERPROFILE
  }
  if (-not $effectiveHome) {
    [Console]::Error.WriteLine("Error: unable to determine home directory; pass -HomeRoot <dir>.")
    exit 2
  }
  $map = [ordered]@{
    antigravity  = Join-Path $effectiveHome ".gemini\config\skills\doberman"
    claude       = Join-Path $effectiveHome ".claude\skills\doberman"
    "claude-fcc" = Join-Path $effectiveHome ".claude-fcc\skills\doberman"
    codex        = Join-Path $effectiveHome ".codex\skills\doberman"
    cursor       = Join-Path $effectiveHome ".cursor\skills\doberman"
    opencode     = Join-Path $effectiveHome ".config\opencode\skills\doberman"
    agents       = Join-Path $effectiveHome ".agents\skills\doberman"
  }
  $rootChecks = @{
    antigravity  = Join-Path $effectiveHome ".gemini\config"
    claude       = Join-Path $effectiveHome ".claude"
    "claude-fcc" = Join-Path $effectiveHome ".claude-fcc"
    codex        = Join-Path $effectiveHome ".codex"
    cursor       = Join-Path $effectiveHome ".cursor"
    opencode     = Join-Path $effectiveHome ".config\opencode"
    agents       = Join-Path $effectiveHome ".agents"
  }
  if ($Target -eq "all") {
    $targets = @($map.Keys | Where-Object {
      ($_ -eq "agents") -or (Test-Path -LiteralPath $rootChecks[$_] -PathType Container)
    })
  } else {
    $targets = @($Target)
  }
}

foreach ($t in $targets) {
  $dest = $map[$t]
  if ($Uninstall) {
    if (Test-Path -LiteralPath $dest) {
      Remove-Item -LiteralPath $dest -Recurse -Force
      Write-Host "Removed [$t]: $dest"
    }
  } else {
    $parent = Split-Path -Parent $dest
    New-Item -ItemType Directory -Path $parent -Force | Out-Null
    if (Test-Path -LiteralPath $dest) {
      Remove-Item -LiteralPath $dest -Recurse -Force
    }
    Copy-Item -LiteralPath $src -Destination $dest -Recurse -Force
    Write-Host "Installed [$t]: $dest"
  }
}
exit 0

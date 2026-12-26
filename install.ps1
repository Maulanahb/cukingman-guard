<#
.SYNOPSIS
  Universal zero-dependency installer for Doberman by Maulanahb v0.1.1 (Windows PowerShell 5.1 & pwsh 7+).
.EXAMPLE
  .\install.ps1
  .\install.ps1 -Target claude-fcc
  .\install.ps1 -Project
  .\install.ps1 -Force
  .\install.ps1 -Backup
  .\install.ps1 -Uninstall
#>
[CmdletBinding()]
param(
  [ValidateSet("all", "antigravity", "claude", "claude-fcc", "codex", "cursor", "opencode", "agents")]
  [string]$Target = "all",
  [switch]$Project,
  [string]$ProjectDir = "",
  [string]$HomeRoot = "",
  [switch]$Force,
  [switch]$Backup,
  [switch]$Uninstall
)

$ErrorActionPreference = "Stop"

if ($Force -and $Backup) {
  [Console]::Error.WriteLine("Error: -Force and -Backup are mutually exclusive.")
  exit 2
}

$src = Join-Path $PSScriptRoot "skills\doberman"
if (-not $Uninstall -and -not (Test-Path -LiteralPath (Join-Path $src "SKILL.md"))) {
  [Console]::Error.WriteLine("Error: missing source skill at $src")
  exit 1
}

function Test-ReparsePoint([string]$p) {
  if (-not (Test-Path -LiteralPath $p)) { return $false }
  try {
    $it = Get-Item -LiteralPath $p -Force
    return (($it.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)
  } catch { return $true }
}

if ($Project) {
  $pRoot = if ($ProjectDir) { $ProjectDir } else { (Get-Location).Path }
  if (-not (Test-Path -LiteralPath $pRoot -PathType Container)) {
    [Console]::Error.WriteLine("Error: project directory not found: $pRoot")
    exit 3
  }
  $baseAnchor = (Resolve-Path -LiteralPath $pRoot).Path
  $relMap = [ordered]@{
    "project-antigravity" = ".gemini/skills/doberman"
    "project-claude"      = ".claude/skills/doberman"
    "project-codex"       = ".codex/skills/doberman"
    "project-cursor"      = ".cursor/skills/doberman"
    "project-opencode"    = ".opencode/skills/doberman"
    "project-agents"      = ".agents/skills/doberman"
  }
  if ($Target -eq "all") {
    $targets = @("project-agents", "project-claude")
  } elseif ($Target -eq "claude-fcc") {
    $targets = @("project-claude")
  } else {
    $targets = @("project-$Target")
  }
  $rootChecks = @{}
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
  $baseAnchor = $effectiveHome
  $relMap = [ordered]@{
    antigravity  = ".gemini/config/skills/doberman"
    claude       = ".claude/skills/doberman"
    "claude-fcc" = ".claude-fcc/skills/doberman"
    codex        = ".codex/skills/doberman"
    cursor       = ".cursor/skills/doberman"
    opencode     = ".config/opencode/skills/doberman"
    agents       = ".agents/skills/doberman"
  }
  $rootChecks = @{
    antigravity  = ".gemini/config"
    claude       = ".claude"
    "claude-fcc" = ".claude-fcc"
    codex        = ".codex"
    cursor       = ".cursor"
    opencode     = ".config/opencode"
    agents       = ".agents"
  }
  if ($Target -eq "all") {
    $targets = @($relMap.Keys | Where-Object {
      $rc = Join-Path $baseAnchor ($rootChecks[$_] -replace '/', '\')
      ($_ -eq "agents") -or (Test-Path -LiteralPath $rc)
    })
  } else {
    $targets = @($Target)
  }
}

function Assert-NoReparseUnderAnchor([string]$relDest) {
  $acc = $baseAnchor
  foreach ($seg in ($relDest -split '/')) {
    if (-not $seg) { continue }
    $acc = Join-Path $acc $seg
    if ((Test-Path -LiteralPath $acc) -and (Test-ReparsePoint $acc)) {
      [Console]::Error.WriteLine("Error: refusing symlink/junction path component: $acc")
      exit 6
    }
  }
}

foreach ($t in $targets) {
  $relDest = $relMap[$t]
  $dest = Join-Path $baseAnchor ($relDest -replace '/', '\')
  Assert-NoReparseUnderAnchor $relDest

  if ($Uninstall) {
    if (Test-Path -LiteralPath $dest) {
      Remove-Item -LiteralPath $dest -Recurse -Force
      Write-Host "Removed [$t]: $dest"
    }
    continue
  }

  $parent = Split-Path -Parent $dest
  if (Test-Path -LiteralPath $dest) {
    if ($Backup) {
      $ts = (Get-Date).ToString("yyyyMMddHHmmss")
      $bak = Join-Path $parent "doberman.bak.$ts"
      if (Test-Path -LiteralPath $bak) {
        $bak = Join-Path $parent "doberman.bak.$ts.$PID"
      }
      if (Test-ReparsePoint $bak) {
        [Console]::Error.WriteLine("Error: backup destination is a symlink/junction: $bak")
        exit 6
      }
      Move-Item -LiteralPath $dest -Destination $bak
      Write-Host "Backed up [$t]: $bak"
    } elseif (-not $Force) {
      [Console]::Error.WriteLine("Error: destination already exists: $dest (pass -Force to overwrite or -Backup to preserve).")
      exit 6
    }
  }

  New-Item -ItemType Directory -Path $parent -Force | Out-Null
  Assert-NoReparseUnderAnchor $relDest
  $rand = [Guid]::NewGuid().ToString("N").Substring(0, 12)
  $stage = Join-Path $parent ".doberman.tmp.$rand"
  $old = Join-Path $parent ".doberman.old.$rand"
  if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
  try {
    Copy-Item -LiteralPath $src -Destination $stage -Recurse -Force
  } catch {
    if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue }
    [Console]::Error.WriteLine("Error: failed to stage install into ${stage}: $($_.Exception.Message)")
    exit 6
  }

  $movedOld = $false
  try {
    if (Test-Path -LiteralPath $dest) {
      Move-Item -LiteralPath $dest -Destination $old
      $movedOld = $true
    }
    Move-Item -LiteralPath $stage -Destination $dest
    if ($movedOld -and (Test-Path -LiteralPath $old)) {
      Remove-Item -LiteralPath $old -Recurse -Force -ErrorAction SilentlyContinue
    }
  } catch {
    if ($movedOld -and (Test-Path -LiteralPath $old) -and -not (Test-Path -LiteralPath $dest)) {
      Move-Item -LiteralPath $old -Destination $dest -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue }
    [Console]::Error.WriteLine("Error: failed to finalize install at ${dest}: $($_.Exception.Message)")
    exit 6
  }
  Write-Host "Installed [$t]: $dest"
}
exit 0

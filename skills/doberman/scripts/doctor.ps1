<#
.SYNOPSIS
  Doberman by Maulanahb v0.1.1 - Zero-dependency readiness & 7-agent discovery inventory (PowerShell 5.1 & pwsh 7+).
#>
[CmdletBinding()]
param(
  [string]$HomeRoot = "",
  [switch]$Project,
  [string]$ProjectDir = "",
  [switch]$Json,
  [switch]$Help
)

$ErrorActionPreference = "Stop"
$DOBERMAN_VERSION = "0.1.1"

if ($Help) {
  Write-Host @"
Usage: doctor.ps1 [options]

Options:
  -HomeRoot <dir>     Override home directory (or DOBERMAN_HOME_ROOT env)
  -Project            Also check project-local agent dirs & doberman.lock.json
  -ProjectDir <dir>   Project root (defaults to current directory)
  -Json               Emit JSON readiness report to stdout
"@
  exit 0
}

$effectiveHome = if ($HomeRoot) { $HomeRoot } elseif ($env:DOBERMAN_HOME_ROOT) { $env:DOBERMAN_HOME_ROOT } elseif ($HOME) { $HOME } else { $env:USERPROFILE }
$psVer = $PSVersionTable.PSVersion.ToString()
$psEd = if ($PSVersionTable.PSEdition) { [string]$PSVersionTable.PSEdition } else { "Desktop" }
$hasSha = $true
try {
  $s = [System.Security.Cryptography.SHA256]::Create()
  $s.Dispose()
} catch { $hasSha = $false }

$sysTar = Join-Path $env:SystemRoot "System32\tar.exe"
$hasTar = (Test-Path -LiteralPath $sysTar -PathType Leaf)
if (-not $hasTar) { $hasTar = [bool](Get-Command tar.exe -ErrorAction SilentlyContinue) }
$hasTls12 = $true
try {
  [void]([System.Net.SecurityProtocolType]::Tls12)
} catch { $hasTls12 = $false }

$hasIwr = [bool](Get-Command Invoke-WebRequest -ErrorAction SilentlyContinue)
$hasReparseApi = ([System.IO.FileAttributes].GetEnumNames() -contains "ReparsePoint")
$hasAtomicCreate = $false
try {
  $probePath = Join-Path ([System.IO.Path]::GetTempPath()) ("doberman-probe-" + [Guid]::NewGuid().ToString("N"))
  $fsP = New-Object System.IO.FileStream($probePath, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
  $fsP.Dispose()
  Remove-Item -LiteralPath $probePath -Force -ErrorAction SilentlyContinue
  $hasAtomicCreate = $true
} catch { $hasAtomicCreate = $false }

function Get-SubdirCount([string]$rel) {
  if (-not $effectiveHome) { return 0 }
  $d = Join-Path $effectiveHome ($rel -replace '/', '\')
  if (-not (Test-Path -LiteralPath $d -PathType Container)) { return 0 }
  return @(Get-ChildItem -LiteralPath $d -Force -ErrorAction SilentlyContinue | Where-Object { $_.PSIsContainer -or (($_.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) }).Count
}

function Get-FileCount([string[]]$rels) {
  if (-not $effectiveHome) { return 0 }
  $c = 0
  foreach ($r in $rels) {
    $f = Join-Path $effectiveHome ($r -replace '/', '\')
    if (Test-Path -LiteralPath $f) { $c++ }
  }
  return $c
}

$agents = New-Object System.Collections.Generic.List[object]
foreach ($ag in @("antigravity", "claude", "claude-fcc", "codex", "cursor", "opencode", "agents")) {
  $pres = $false; $skills = 0; $mcps = 0
  if ($effectiveHome -and (Test-Path -LiteralPath $effectiveHome -PathType Container)) {
    switch ($ag) {
      "antigravity" {
        $pres = Test-Path -LiteralPath (Join-Path $effectiveHome ".gemini") -PathType Container
        $skills = (Get-SubdirCount ".gemini/config/skills") + (Get-SubdirCount ".gemini/config/plugins")
        $mcps = Get-FileCount @(".gemini/antigravity/mcp_config.json", ".gemini/config/mcp_config.json", ".gemini/settings.json")
      }
      "claude" {
        $pres = Test-Path -LiteralPath (Join-Path $effectiveHome ".claude") -PathType Container
        $skills = Get-SubdirCount ".claude/skills"
        $mcps = Get-FileCount @(".claude.json", ".claude/settings.json", ".claude/settings.local.json", ".claude/mcp.json")
      }
      "claude-fcc" {
        $pres = Test-Path -LiteralPath (Join-Path $effectiveHome ".claude-fcc") -PathType Container
        $skills = Get-SubdirCount ".claude-fcc/skills"
        $mcps = Get-FileCount @(".claude-fcc.json", ".claude-fcc/settings.json", ".claude-fcc/settings.local.json", ".claude-fcc/mcp.json")
      }
      "codex" {
        $pres = Test-Path -LiteralPath (Join-Path $effectiveHome ".codex") -PathType Container
        $skills = Get-SubdirCount ".codex/skills"
        $mcps = Get-FileCount @(".codex/config.toml")
      }
      "cursor" {
        $pres = Test-Path -LiteralPath (Join-Path $effectiveHome ".cursor") -PathType Container
        $skills = Get-SubdirCount ".cursor/skills"
        $mcps = Get-FileCount @(".cursor/mcp.json")
      }
      "opencode" {
        $pres = Test-Path -LiteralPath (Join-Path $effectiveHome ".config\opencode") -PathType Container
        $skills = Get-SubdirCount ".config/opencode/skills"
        $mcps = Get-FileCount @(".config/opencode/opencode.json", ".config/opencode/opencode.jsonc")
      }
      "agents" {
        $pres = Test-Path -LiteralPath (Join-Path $effectiveHome ".agents") -PathType Container
        $skills = Get-SubdirCount ".agents/skills"
        $mcps = 0
      }
    }
    if ($skills -gt 0 -or $mcps -gt 0) { $pres = $true }
  }
  [void]$agents.Add([ordered]@{
    agent          = $ag
    present        = [bool]$pres
    skillCount     = $skills
    mcpConfigCount = $mcps
  })
}

$userLockExists = ($effectiveHome -and (Test-Path -LiteralPath (Join-Path $effectiveHome ".agents\doberman.lock.json") -PathType Leaf))
$projLockExists = $false
$pRoot = ""
if ($Project) {
  $pRoot = if ($ProjectDir) { $ProjectDir } else { (Get-Location).Path }
  $projLockExists = (Test-Path -LiteralPath (Join-Path $pRoot "doberman.lock.json") -PathType Leaf)
}

$ok = ($hasSha -and $hasTar -and $hasReparseApi -and $hasAtomicCreate)

if ($Json) {
  $doc = [ordered]@{
    schemaVersion = "1.0.0"
    tool          = [ordered]@{ name = "doberman"; version = $DOBERMAN_VERSION }
    ok            = $ok
    homeRoot      = $effectiveHome
    tools         = [ordered]@{
      powershell       = $psVer
      edition          = $psEd
      sha256           = $hasSha
      tar              = $hasTar
      tls12            = $hasTls12
      invokeWebRequest = $hasIwr
      reparsePointApi  = $hasReparseApi
      atomicCreate     = $hasAtomicCreate
    }
    lockfiles     = [ordered]@{
      userPresent    = [bool]$userLockExists
      projectChecked = [bool]$Project
      projectPresent = [bool]$projLockExists
    }
    agents        = $agents.ToArray()
  }
  Write-Output ($doc | ConvertTo-Json -Depth 8)
} else {
  Write-Host "Doberman by Maulanahb v$DOBERMAN_VERSION - Readiness & Discovery Inventory"
  Write-Host "Home Root: $effectiveHome"
  Write-Host "Runtime:   PowerShell $psVer ($psEd) | SHA256=$hasSha | tar.exe=$hasTar | TLS1.2=$hasTls12 | IWR=$hasIwr | ReparsePoint=$hasReparseApi | AtomicCreate=$hasAtomicCreate"
  Write-Host "`nAgents:"
  foreach ($a in $agents) {
    if ($a.present) {
      Write-Host ("  [FOUND] {0,-12} {1} skill(s), {2} mcp config(s)" -f $a.agent, $a.skillCount, $a.mcpConfigCount)
    } else {
      Write-Host ("  [  -  ] {0,-12} not present" -f $a.agent)
    }
  }
  Write-Host ("`nUser Lockfile: {0}" -f $(if ($userLockExists) { "present" } else { "absent" }))
  if ($Project) {
    Write-Host ("Project Lockfile: {0} ({1})" -f $(if ($projLockExists) { "present" } else { "absent" }), $pRoot)
  }
  Write-Host ("`nStatus: {0}" -f $(if ($ok) { "READY" } else { "MISSING REQUIRED TOOLS" }))
}

if ($ok) { exit 0 } else { exit 1 }

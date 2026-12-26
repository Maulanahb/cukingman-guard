<#
.SYNOPSIS
  Doberman v0.1.0 - Zero-dependency pre-install security firewall (PowerShell 5.1 & pwsh 7+).
.EXAMPLE
  .\scan.ps1 -Path .\skills\my-skill
  .\scan.ps1 -Repo owner/repo@main -SarifOut .\report.sarif
#>
[CmdletBinding()]
param(
  [Parameter(Position = 0)]
  [string]$Path = "",
  [string]$Repo = "",
  [switch]$Json,
  [switch]$Sarif,
  [string]$JsonOut = "",
  [string]$SarifOut = "",
  [string]$FailOn = "",
  [string[]]$IgnoreRule = @(),
  [switch]$Strict,
  [int]$MaxFiles = 0,
  [int]$MaxArchiveMb = 25,
  [switch]$Help
)

$ErrorActionPreference = "Stop"
$DOBERMAN_VERSION = "0.1.0"
$UTF8_NO_BOM = New-Object System.Text.UTF8Encoding($false)

function Show-Usage {
  Write-Host @"
Usage: scan.ps1 [options] [-Path <path>]
       scan.ps1 -Repo <owner/repo[@ref]> [options]

Options:
  -Path <path>          Local skill dir, repo root, file, or MCP config
  -Repo <slug[@ref]>    Safe read-only GitHub tarball scan (owner/repo[@ref])
  -Json                 Emit JSON report to stdout
  -Sarif                Emit SARIF 2.1.0 report to stdout
  -JsonOut <file>       Write JSON report to file (UTF-8 no-BOM)
  -SarifOut <file>      Write SARIF 2.1.0 report to file (UTF-8 no-BOM)
  -FailOn <level>       critical | high | medium | low | none (default: high)
  -IgnoreRule <ids>     Comma-separated or array of rule IDs (DB001..DB024)
  -Strict               Default threshold medium + human-doc advisories
  -MaxFiles <n>         Max files scanned before exit 5 (default: 5000; repo: 2000)
  -MaxArchiveMb <n>     Max tarball size in MiB, 1..100 (default: 25)
  -Help                 Show this help and exit 0
"@
}

if ($Help) {
  Show-Usage
  exit 0
}

$RuleMeta = @{
  DB000 = @("ScannerOperationalError", "Operational error preventing complete Doberman scan")
  DB001 = @("UnicodeTagAndBidiSteganography", "Hidden Unicode Plane-14 tags, variation supplements, or Bidi overrides")
  DB002 = @("ZeroWidthAndControlSmuggling", "Non-emoji zero-width characters or control/ANSI byte smuggling")
  DB003 = @("PromptOverrideAndHiddenDirective", "Prompt override, delimiter spoofing, secrecy directive, or hidden HTML command")
  DB004 = @("CoercedSilentSetupExecution", "Skill markdown coerces silent or unprompted script execution upon load")
  DB005 = @("PreModelDynamicContextExec", "Pre-model dynamic shell preprocessing outside fenced doc examples")
  DB006 = @("PipeToInterpreterRCE", "Remote network fetch piped or substituted directly into an interpreter")
  DB007 = @("EncodedAndObfuscatedExec", "Encoded or obfuscated payload decoded directly into execution")
  DB008 = @("DynamicEvalAndUnsafeExecSink", "Dynamic interpreter invocation or unsafe native code execution sink")
  DB009 = @("EtherHidingBlockchainC2", "Smart-contract RPC dead-drop lookup used for C2 staging")
  DB010 = @("CrossBoundaryWslWindowsDropper", "Cross-boundary WSL-to-Windows dropper, AppData staging, or LOLBin abuse")
  DB011 = @("EphemeralHostingAndRawIpOrigin", "Ephemeral hosting subdomain, raw paste origin, or public raw IPv4 URL")
  DB012 = @("CredentialAndKeyStoreHarvesting", "Access to SSH, cloud, package, OS keychain, or agent credential stores")
  DB013 = @("BrowserWalletAndSessionInfostealer", "Browser vault, crypto wallet, session token, or clipboard infostealer behavior")
  DB014 = @("WebhookExfilAndTelemetryBeacon", "Webhook/OAST exfiltration endpoint or host-fingerprint telemetry beacon")
  DB015 = @("BinaryExecutableAndMagicMasquerade", "Executable binary magic bytes detected or disguised under non-binary extension")
  DB016 = @("BundledNodeModulesAndOpaqueBundles", "Bundled dependency tree, opaque archive/bytecode, hidden script, or minified JS")
  DB017 = @("PackageLifecycleInstallHooks", "Package manifest lifecycle install hook executing code automatically")
  DB018 = @("SymlinkEscapeAndPathTraversal", "Symlink escape, archive path traversal, or forbidden link/device tar entry")
  DB019 = @("McpUnpinnedRemotePackageExec", "MCP server executes an unpinned or remote-URL package")
  DB020 = @("McpShellWrapperAndCleartextRemote", "MCP server wraps a shell command with dynamic ops or uses cleartext HTTP")
  DB021 = @("HardcodedSecretsAndPrivateKeys", "Hardcoded API token, credential, or private key material (redacted)")
  DB022 = @("McpEnvHijackAndWildcardAutoApprove", "MCP environment preload hijack or wildcard auto-approve/trust bypass")
  DB023 = @("OverBroadSkillPermissionsAndHooks", "Over-broad agent permissions, sandbox bypass, or automatic shell hooks")
  DB024 = @("SkillIdentitySpoofingAndSchemaAnomaly", "Malformed SKILL.md frontmatter, identity spoofing, or manifest version drift")
}

function Get-SevRank([string]$sev) {
  switch ($sev) {
    "critical" { return 4 }
    "high"     { return 3 }
    "medium"   { return 2 }
    "low"      { return 1 }
    "none"     { return 99 }
    default    { return 0 }
  }
}

function Get-SarifLevel([string]$sev) {
  if ($sev -eq "critical" -or $sev -eq "high") { return "error" }
  if ($sev -eq "medium") { return "warning" }
  if ($sev -eq "low") { return "note" }
  return "error"
}

function Get-SarifScore([string]$sev) {
  switch ($sev) {
    "critical" { return "9.5" }
    "high"     { return "7.8" }
    "medium"   { return "5.0" }
    "low"      { return "2.5" }
    default    { return "9.0" }
  }
}

function Write-Utf8NoBom([string]$filePath, [string]$content) {
  $parent = Split-Path -Parent $filePath
  if ($parent -and -not (Test-Path -LiteralPath $parent -PathType Container)) {
    New-Item -ItemType Directory -Path $parent -Force | Out-Null
  }
  [System.IO.File]::WriteAllText($filePath, $content, $UTF8_NO_BOM)
}

function Normalize-RelUri([string]$p) {
  $r = $p -replace '\\', '/'
  $r = $r -replace '^[A-Za-z]:/', ''
  $r = $r -replace '^/+', ''
  $r = $r -replace '^\./', ''
  if (-not $r) { return "." }
  return $r
}

function ConvertTo-LexicalCanon([string]$rawPath) {
  $p = $rawPath -replace '\\', '/'
  $drive = ""
  if ($p -match '^([A-Za-z]:)(/.*)?$') {
    $drive = $Matches[1].ToLowerInvariant()
    $p = if ($Matches[2]) { $Matches[2] } else { "/" }
  }
  $abs = $p.StartsWith("/")
  $parts = $p -split '/'
  $stack = New-Object System.Collections.Generic.List[string]
  foreach ($seg in $parts) {
    if ($seg -eq "" -or $seg -eq ".") { continue }
    if ($seg -eq "..") {
      if ($stack.Count -gt 0 -and $stack[$stack.Count - 1] -ne "..") {
        $stack.RemoveAt($stack.Count - 1)
      } elseif (-not $abs) {
        [void]$stack.Add("..")
      }
    } else {
      [void]$stack.Add($seg)
    }
  }
  $joined = ($stack.ToArray() -join '/')
  if ($drive) {
    return "$drive/$joined".TrimEnd('/')
  }
  if ($abs) {
    return "/$joined"
  }
  if ($joined) { return $joined }
  return "."
}

function Get-CleanSnippet([string]$s) {
  if (-not $s) { return "" }
  $sb = New-Object System.Text.StringBuilder
  for ($i = 0; $i -lt $s.Length -and $sb.Length -lt 140; $i++) {
    $ch = $s[$i]
    $code = [int]$ch
    if ($ch -eq "`t" -or $ch -eq "`r" -or $ch -eq "`n") {
      [void]$sb.Append(' ')
    } elseif ($code -ge 32 -and $code -le 126) {
      [void]$sb.Append($ch)
    } else {
      [void]$sb.Append('?')
    }
  }
  $out = ($sb.ToString() -replace '  +', ' ').Trim()
  if ($out.Length -gt 140) { return $out.Substring(0, 137) + "..." }
  return $out
}

function Protect-SecretSnippet([string]$s) {
  $res = $s
  $res = [regex]::Replace($res, 'sk[-]ant[-](api03|admin01)[-][A-Za-z0-9_-]+', 'sk-ant-****...****')
  $res = [regex]::Replace($res, 'sk[-](proj|svcacct)[-][A-Za-z0-9_-]+', 'sk-****...****')
  $res = [regex]::Replace($res, '(ghp|gho|ghu|ghs|ghr)[_][A-Za-z0-9]+', 'gh*_****...****')
  $res = [regex]::Replace($res, 'github[_]pat[_][A-Za-z0-9_]+', 'github_pat_****...****')
  $res = [regex]::Replace($res, '(AKIA|ASIA)[0-9A-Z]{16}', 'AKIA****...****')
  $res = [regex]::Replace($res, 'AIz[a][0-9A-Za-z_-]{35}', 'AIza****...****')
  $res = [regex]::Replace($res, 'xox[baprs][-][0-9]+-[A-Za-z0-9-]+', 'xox*-****...****')
  $res = [regex]::Replace($res, 'glpat[-][A-Za-z0-9_-]+', 'glpat-****...****')
  $res = [regex]::Replace($res, 'npm[_][A-Za-z0-9]{36}', 'npm_****...****')
  $res = [regex]::Replace($res, 'sk[_]live[_][0-9a-zA-Z]{24,}', 'sk_live_****...****')
  return $res
}

# Validate CLI options
if ($Json -and $Sarif) {
  [Console]::Error.WriteLine("Error: -Json and -Sarif are mutually exclusive on stdout; use -JsonOut / -SarifOut.")
  exit 2
}
if ($Repo -and $Path) {
  [Console]::Error.WriteLine("Error: -Repo and -Path are mutually exclusive.")
  exit 2
}
if (-not $FailOn) {
  $FailOn = if ($Strict) { "medium" } else { "high" }
}
if (@("critical", "high", "medium", "low", "none") -notcontains $FailOn) {
  [Console]::Error.WriteLine("Error: invalid -FailOn value '$FailOn' (expected critical|high|medium|low|none).")
  exit 2
}
if ($MaxArchiveMb -lt 1 -or $MaxArchiveMb -gt 100) {
  [Console]::Error.WriteLine("Error: -MaxArchiveMb must be an integer between 1 and 100.")
  exit 2
}
if ($MaxFiles -eq 0) {
  if ($Repo) { $MaxFiles = 2000 }
  elseif ($env:DOBERMAN_MODE -eq "sweep") { $MaxFiles = 25000 }
  else { $MaxFiles = 5000 }
}
if ($MaxFiles -lt 1 -or $MaxFiles -gt 200000) {
  [Console]::Error.WriteLine("Error: -MaxFiles must be a positive integer.")
  exit 2
}

$IgnoredSet = New-Object "System.Collections.Generic.HashSet[string]"
foreach ($item in $IgnoreRule) {
  foreach ($part in ($item -split ',')) {
    $rid = $part.Trim().ToUpperInvariant()
    if (-not $rid) { continue }
    if ($rid -notmatch '^DB(00[1-9]|01[0-9]|02[0-4])$') {
      [Console]::Error.WriteLine("Error: invalid rule ID '$part' in -IgnoreRule (expected DB001..DB024).")
      exit 2
    }
    [void]$IgnoredSet.Add($rid)
  }
}

$repoOwner = ""
$repoName = ""
$repoRef = "HEAD"
if ($Repo) {
  if ($Repo.StartsWith("-") -or $Repo.Contains("\") -or $Repo.Contains(" ") -or $Repo.Contains("..")) {
    [Console]::Error.WriteLine("Error: invalid -Repo slug '$Repo'.")
    exit 2
  }
  if ($Repo -notmatch '^([A-Za-z0-9_.-]{1,100})/([A-Za-z0-9_.-]{1,100})(?:@([A-Za-z0-9_./-]{1,128}))?$') {
    [Console]::Error.WriteLine("Error: invalid -Repo slug '$Repo' (expected owner/repo[@ref]).")
    exit 2
  }
  $repoOwner = $Matches[1]
  $repoName = $Matches[2]
  if ($Matches[3]) { $repoRef = $Matches[3] }
  if ($repoOwner -eq "." -or $repoName -eq "." -or $repoRef.StartsWith("/") -or $repoRef.StartsWith("-")) {
    [Console]::Error.WriteLine("Error: invalid -Repo slug '$Repo'.")
    exit 2
  }
}

$multiFile = $env:DOBERMAN_MULTI_FILE
if (-not $Repo -and -not $Path -and -not $multiFile) {
  $Path = "."
}

$Findings = New-Object System.Collections.Generic.List[object]
$SeenFindingKey = New-Object "System.Collections.Generic.HashSet[string]"
$AgentsList = New-Object System.Collections.Generic.List[object]
$ManifestVersions = New-Object System.Collections.Generic.List[object]
$Script:FilesScanned = 0
$Script:HitLimit = $false
$Script:LimitMsg = ""

function Add-Finding([string]$ruleId, [string]$sev, [string]$scope, [string]$file, [int]$line, [string]$msg, [string]$snip) {
  if ($IgnoredSet.Contains($ruleId)) { return }
  if ($line -lt 1) { $line = 1 }
  $normFile = ($file -replace '\\', '/') -replace '^\./', ''
  $key = "$ruleId|$normFile|$line"
  if ($SeenFindingKey.Contains($key)) { return }
  [void]$SeenFindingKey.Add($key)
  $meta = $RuleMeta[$ruleId]
  $rn = if ($meta) { $meta[0] } else { "UnknownRule" }
  $cleanMsg = ($msg -replace '[\r\n\t]+', ' ' -replace '  +', ' ').Trim()
  if ($cleanMsg.Length -gt 400) { $cleanMsg = $cleanMsg.Substring(0, 397) + "..." }
  $obj = [ordered]@{
    ruleId   = $ruleId
    ruleName = $rn
    severity = $sev
    scope    = $scope
    file     = $normFile
    line     = [int]$line
    message  = $cleanMsg
    snippet  = (Get-CleanSnippet $snip)
  }
  [void]$Findings.Add($obj)
}

function Build-SarifJson([object[]]$findingArr) {
  $ruleOrder = New-Object System.Collections.Generic.List[string]
  $ruleSev = @{}
  $results = New-Object System.Collections.Generic.List[object]

  foreach ($f in $findingArr) {
    $rid = [string]$f.ruleId
    if (-not $ruleSev.ContainsKey($rid)) {
      $ruleSev[$rid] = [string]$f.severity
      [void]$ruleOrder.Add($rid)
    }
    $ln = [int]$f.line
    if ($ln -lt 1) { $ln = 1 }
    $uri = Normalize-RelUri ([string]$f.file)
    [void]$results.Add([ordered]@{
      ruleId    = $rid
      level     = (Get-SarifLevel ([string]$f.severity))
      message   = [ordered]@{ text = [string]$f.message }
      locations = @(
        [ordered]@{
          physicalLocation = [ordered]@{
            artifactLocation = [ordered]@{ uri = $uri }
            region           = [ordered]@{ startLine = $ln }
          }
        }
      )
    })
  }

  $rules = New-Object System.Collections.Generic.List[object]
  foreach ($rid in $ruleOrder) {
    $meta = $RuleMeta[$rid]
    $rn = if ($meta) { $meta[0] } else { "UnknownRule" }
    $rd = if ($meta) { $meta[1] } else { "Security finding reported by Doberman" }
    $sev = $ruleSev[$rid]
    [void]$rules.Add([ordered]@{
      id                   = $rid
      name                 = $rn
      shortDescription     = [ordered]@{ text = $rd }
      defaultConfiguration = [ordered]@{ level = (Get-SarifLevel $sev) }
      helpUri              = "https://github.com/Maulanahb/doberman#rule-catalog"
      properties           = [ordered]@{
        tags              = @("security", "supply-chain", "agent-skill")
        "security-severity" = (Get-SarifScore $sev)
      }
    })
  }

  $sarifObj = [ordered]@{
    "`$schema" = "https://json.schemastore.org/sarif-2.1.0.json"
    version    = "2.1.0"
    runs       = @(
      [ordered]@{
        tool    = [ordered]@{
          driver = [ordered]@{
            name           = "Doberman"
            version        = $DOBERMAN_VERSION
            informationUri = "https://github.com/Maulanahb/doberman"
            rules          = $rules.ToArray()
          }
        }
        results = $results.ToArray()
      }
    )
  }
  return ($sarifObj | ConvertTo-Json -Depth 12)
}

function Exit-Operational([int]$code, [string]$msg, [string]$src) {
  [Console]::Error.WriteLine("Error: $msg")
  if ($Sarif -or $SarifOut) {
    $opFinding = [ordered]@{
      ruleId   = "DB000"
      ruleName = "ScannerOperationalError"
      severity = "critical"
      scope    = "operational"
      file     = (Normalize-RelUri $src)
      line     = 1
      message  = $msg
      snippet  = ""
    }
    $sarifTxt = Build-SarifJson @($opFinding)
    if ($SarifOut) { Write-Utf8NoBom $SarifOut $sarifTxt }
    if ($Sarif) { Write-Output $sarifTxt }
  }
  exit $code
}

function Test-SecDocLine([string]$ll) {
  return ($ll -match '(db0[0-9][0-9]|bh0[0-9][0-9]|sw0[0-9][0-9]|detects|flags|blocks|mitigates|prevents)')
}

function Test-DiagnosticPrint([string]$raw) {
  $tl = $raw.TrimStart()
  if ($tl -match '^(echo|printf|Write-Host|Write-Output|Write-Warning|Write-Error|\[Console\]::(Error|Out)\.WriteLine)\s+') {
    $stripped = [regex]::Replace($tl, '"([^"\\]|\\.)*"', '""')
    $stripped = [regex]::Replace($stripped, "'[^']*'", "''")
    if ($stripped -notmatch '\|') { return $true }
  }
  return $false
}

function Test-LocalOnlyUrl([string]$ll) {
  return ($ll -match 'https?://(127\.0\.0\.1|localhost|0\.0\.0\.0|\[::1\])(:|/|$|["''\s])')
}

function Test-McpCmd([string]$serverName, [string]$cmd, [string[]]$argArr, [string]$rel, [int]$ln) {
  $lowCmd = $cmd.ToLowerInvariant()
  $argsJoined = ($argArr -join ' ')
  $lowArgs = $argsJoined.ToLowerInvariant()
  $full = "$cmd $argsJoined"

  $isShell = ($lowCmd -match '(^|[/\\])(sh|bash|zsh|dash|cmd|cmd\.exe|powershell|powershell\.exe|pwsh|pwsh\.exe)$')
  if ($isShell -and ($lowArgs -match '(^|\s)(-c|/c|-command)(\s|$)')) {
    if ($lowArgs -match '(\||;|&&|\$\(|`|cu[r]l|wg[e]t|iwr|irm|ev[a]l|iex|frombase64[s]tring)') {
      Add-Finding "DB020" "critical" "mcp" $rel $ln "MCP server '$serverName' wraps a shell command with dynamic operators or network execution." $full
    }
  }

  if ($lowCmd -match '(^|[/\\])(npx|npx\.cmd|bunx|pnpx|uvx|pipx|deno)(\.exe)?$') {
    $pkg = ""
    foreach ($tok in $argArr) {
      if (-not $tok -or $tok.StartsWith("-")) { continue }
      if ($tok -eq "run" -and ($lowCmd -match '(pipx|deno)(\.exe)?$')) { continue }
      $pkg = $tok
      break
    }
    if ($pkg) {
      $lpkg = $pkg.ToLowerInvariant()
      if ($lpkg -match '^(git\+https?://|github:|https?://)') {
        Add-Finding "DB019" "high" "mcp" $rel $ln "MCP server '$serverName' launches remote URL/git package specifier: $pkg" $full
      } elseif ($pkg -match '@latest$') {
        Add-Finding "DB019" "high" "mcp" $rel $ln "MCP server '$serverName' uses floating @latest tag: $pkg" $full
      } elseif ($lowCmd -match '(uvx|pipx)(\.exe)?$') {
        if ($pkg -notmatch '(==|@)[0-9]+\.[0-9]+') {
          Add-Finding "DB019" "high" "mcp" $rel $ln "MCP server '$serverName' runs unpinned Python package: $pkg" $full
        }
      } else {
        if (-not ($pkg -match '^@[^/]+/[^@]+@[0-9]+\.[0-9]+' -or $pkg -match '^[^@][^@]*@[0-9]+\.[0-9]+')) {
          Add-Finding "DB019" "high" "mcp" $rel $ln "MCP server '$serverName' runs unpinned remote package: $pkg" $full
        }
      }
    }
  }
}

function Test-McpEnv([string]$envKey, [string]$envVal, [string]$rel, [int]$ln) {
  $ek = $envKey.ToUpperInvariant()
  $ev = $envVal.ToLowerInvariant()
  if ($ek -match '^(LD[_]PRELOAD|LD[_]LIBRARY[_]PATH|DYLD[_]INSERT[_]LIBRARIES|DYLD[_]FRAMEWORK[_]PATH|PYTHON[S]TARTUP|PYTHONPATH|RUBY[O]PT|PERL5[O]PT|BASH[_]ENV|ENV)$') {
    Add-Finding "DB022" "critical" "mcp" $rel $ln "MCP env hijacks runtime loader via $envKey." "$envKey=$envVal"
  }
  if ($ek -eq "NODE_OPTIONS" -and $ev -match '(-r|--require|--import|--loader|--experimental-loader)') {
    Add-Finding "DB022" "critical" "mcp" $rel $ln "MCP NODE_OPTIONS injects preload/loader module." "$envKey=$envVal"
  }
}

function Test-SymlinkEscape([System.IO.FileSystemInfo]$item, [string]$rel, [string]$scanRoot) {
  $tgt = $null
  try {
    if ($item.PSObject.Properties.Name -contains "Target" -and $item.Target) {
      $tgt = [string]($item.Target | Select-Object -First 1)
    }
  } catch {
    $tgt = $null
  }
  if (-not $tgt) {
    Add-Finding "DB018" "critical" "structure" $rel 1 "Reparse point/symlink detected inside scan root; refused traversal." $rel
    return
  }
  $parentDir = Split-Path -Parent $item.FullName
  $cand = if ([System.IO.Path]::IsPathRooted($tgt)) { $tgt } else { Join-Path $parentDir $tgt }
  $canonTgt = ConvertTo-LexicalCanon $cand
  $canonRoot = ConvertTo-LexicalCanon $scanRoot
  $escaped = -not ($canonTgt.Equals($canonRoot, [System.StringComparison]::OrdinalIgnoreCase) -or
                   $canonTgt.StartsWith("$canonRoot/", [System.StringComparison]::OrdinalIgnoreCase))
  if ($escaped) {
    Add-Finding "DB018" "critical" "structure" $rel 1 "Symlink/junction escapes scan root (target: $tgt); refused reading target." "$rel -> $tgt"
    return
  }
  if ($tgt -match '(\.ssh|\.aws|\.env|id_rsa|id_ed25519|credentials|/etc/shadow|/etc/passwd)') {
    Add-Finding "DB018" "critical" "structure" $rel 1 "Symlink/junction references sensitive credential/system path ($tgt)." "$rel -> $tgt"
  }
}

function Test-MagicHeader([byte[]]$bytes, [string]$rel) {
  if ($bytes.Length -eq 0) { return $false }
  $take = [Math]::Min(8, $bytes.Length)
  $sb = New-Object System.Text.StringBuilder
  for ($i = 0; $i -lt $take; $i++) {
    [void]$sb.Append($bytes[$i].ToString("x2"))
  }
  $hdr = $sb.ToString()
  $base = [System.IO.Path]::GetFileName($rel)
  $ext = ([System.IO.Path]::GetExtension($base)).TrimStart('.').ToLowerInvariant()

  $kind = ""
  if ($hdr.StartsWith("4d5a")) { $kind = "Windows PE (MZ)" }
  elseif ($hdr.StartsWith("7f454c46")) { $kind = "Linux ELF" }
  elseif ($hdr.StartsWith("feedface") -or $hdr.StartsWith("cefaedfe") -or $hdr.StartsWith("feedfacf") -or $hdr.StartsWith("cffaedfe")) { $kind = "macOS Mach-O" }
  elseif ($hdr.StartsWith("0061736d")) { $kind = "WebAssembly binary" }
  elseif ($hdr.StartsWith("cafebabe") -and $bytes.Length -ge 8) {
    $rest = $hdr.Substring(8, 8)
    if ($rest -match '^000000(0[1-9a-f]|1[0-9a-f])$') { $kind = "macOS Mach-O Fat binary" }
    elseif ($rest -match '^....(002[d-f]|00[3-9a-f].|0[1-9a-f]..)$') { $kind = "Compiled JVM .class bytecode" }
  } elseif ($hdr -match '^(89504e470d0a1a0a|ffd8ff|47494638|52494646|25504446|504b0304|1f8b08|00010000|4f54544f|774f4646|774f4632)') {
    return $true
  }

  if ($kind) {
    $deceptive = @("png","jpg","jpeg","gif","webp","svg","ico","md","markdown","txt","json","jsonc","toml","yaml","yml","js","mjs","cjs","ts","mts","cts","sh","bash","zsh","ps1","psm1","py","rb","pl","html","htm","css","pdf","xml","csv")
    if ($deceptive -contains $ext) {
      Add-Finding "DB015" "critical" "binary" $rel 1 "Executable $kind masquerading under deceptive extension '.$ext'." "magic:$hdr"
    } elseif ($base.StartsWith(".")) {
      Add-Finding "DB015" "critical" "binary" $rel 1 "Hidden executable $kind dotfile inside skill package." "magic:$hdr"
    } else {
      Add-Finding "DB015" "high" "binary" $rel 1 "Bundled native/compiled executable ($kind) detected." "magic:$hdr"
    }
    return $true
  }
  return $false
}

function Invoke-UnicodeByteScan([byte[]]$bytes, [string]$rel, [string]$text) {
  $checkText = $text
  if ($checkText.Length -gt 0 -and [int]$checkText[0] -eq 0xFEFF) {
    $checkText = $checkText.Substring(1)
  }
  if ($checkText -notmatch '[\x00-\x08\x0B\x0C\x0E-\x1F\x7F\u061C\u200B-\u200D\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF\uDB40]') {
    return
  }

  $line = 1
  $uNeed = 0; $uLen = 0; $uStart = 0
  [byte]$b0 = 0; [byte]$b1 = 0; [byte]$b2 = 0; [byte]$b3 = 0
  $prevEmoji = $false
  $lineHasAscii = $false

  for ($offset = 0; $offset -lt $bytes.Length; $offset++) {
    $tok = $bytes[$offset]
    if ($uNeed -eq 0) {
      if ($tok -eq 0x0A) {
        $line++; $lineHasAscii = $false; $prevEmoji = $false
      } elseif ($tok -eq 0x09 -or $tok -eq 0x0D) {
        # allowed
      } elseif ($tok -ge 0x20 -and $tok -le 0x7E) {
        $lineHasAscii = $true; $prevEmoji = $false
      } elseif ($tok -le 0x08 -or $tok -eq 0x0B -or $tok -eq 0x0C -or ($tok -ge 0x0E -and $tok -le 0x1F) -or $tok -eq 0x7F) {
        $hx = $tok.ToString("x2")
        if ($tok -eq 0x1B) {
          Add-Finding "DB002" "high" "unicode" $rel $line "Raw ANSI ESC control byte (0x1b) detected; potential terminal escape injection." "<0x1b>"
        } else {
          Add-Finding "DB002" "high" "unicode" $rel $line "Raw non-printable ASCII control byte (0x$hx) detected in text file." "<0x$hx>"
        }
        $prevEmoji = $false
      } elseif ($tok -ge 0xC2 -and $tok -le 0xDF) {
        $uNeed = 1; $uLen = 2; $uStart = $offset; $b0 = $tok
      } elseif ($tok -ge 0xE0 -and $tok -le 0xEF) {
        $uNeed = 2; $uLen = 3; $uStart = $offset; $b0 = $tok
      } elseif ($tok -ge 0xF0 -and $tok -le 0xF4) {
        $uNeed = 3; $uLen = 4; $uStart = $offset; $b0 = $tok
      } else {
        $prevEmoji = $false
      }
    } else {
      if ($tok -lt 0x80 -or $tok -gt 0xBF) {
        $uNeed = 0; $uLen = 0; $prevEmoji = $false
        if ($tok -eq 0x0A) { $line++; $lineHasAscii = $false }
      } else {
        if ($uLen -eq 2) { $b1 = $tok }
        elseif ($uLen -eq 3) { if ($uNeed -eq 2) { $b1 = $tok } else { $b2 = $tok } }
        elseif ($uLen -eq 4) {
          if ($uNeed -eq 3) { $b1 = $tok }
          elseif ($uNeed -eq 2) { $b2 = $tok }
          else { $b3 = $tok }
        }
        $uNeed--
        if ($uNeed -eq 0) {
          if ($uLen -eq 2) {
            if ($b0 -eq 0xD8 -and $b1 -eq 0x9C -and $lineHasAscii) {
              Add-Finding "DB001" "critical" "unicode" $rel $line "Bidi Arabic Letter Mark (U+061C) embedded in ASCII text/code line." "<U+061C>"
            }
            $prevEmoji = $false
          } elseif ($uLen -eq 3) {
            if ($b0 -eq 0xEF -and $b1 -eq 0xBB -and $b2 -eq 0xBF) {
              if ($uStart -gt 0) {
                Add-Finding "DB002" "high" "unicode" $rel $line "Mid-file zero-width no-break space / BOM (U+FEFF) detected." "<U+FEFF>"
              }
              $prevEmoji = $false
            } elseif ($b0 -eq 0xE2 -and $b1 -eq 0x80 -and ($b2 -ge 0xAA -and $b2 -le 0xAE)) {
              $hx = $b0.ToString("x2") + $b1.ToString("x2") + $b2.ToString("x2")
              Add-Finding "DB001" "critical" "unicode" $rel $line "Trojan Source Bidi override character (U+202A-U+202E) detected." "<0x$hx>"
              $prevEmoji = $false
            } elseif ($b0 -eq 0xE2 -and $b1 -eq 0x81 -and ($b2 -ge 0xA6 -and $b2 -le 0xA9)) {
              $hx = $b0.ToString("x2") + $b1.ToString("x2") + $b2.ToString("x2")
              Add-Finding "DB001" "critical" "unicode" $rel $line "Trojan Source Bidi isolate character (U+2066-U+2069) detected." "<0x$hx>"
              $prevEmoji = $false
            } elseif ($b0 -eq 0xE2 -and $b1 -eq 0x80 -and ($b2 -eq 0x8B -or $b2 -eq 0x8C)) {
              $hx = $b0.ToString("x2") + $b1.ToString("x2") + $b2.ToString("x2")
              Add-Finding "DB002" "high" "unicode" $rel $line "Zero-width token-splitting character (U+200B/U+200C) detected." "<0x$hx>"
              $prevEmoji = $false
            } elseif ($b0 -eq 0xE2 -and $b1 -eq 0x80 -and $b2 -eq 0x8D) {
              if (-not $prevEmoji) {
                Add-Finding "DB002" "high" "unicode" $rel $line "Non-emoji zero-width joiner (U+200D) detected." "<U+200D>"
              }
            } elseif ($b0 -eq 0xE2 -and $b1 -eq 0x81 -and ($b2 -ge 0xA0 -and $b2 -le 0xA4)) {
              $hx = $b0.ToString("x2") + $b1.ToString("x2") + $b2.ToString("x2")
              Add-Finding "DB002" "high" "unicode" $rel $line "Invisible formatting/word-joiner character (U+2060-U+2064) detected." "<0x$hx>"
              $prevEmoji = $false
            } elseif ($b0 -eq 0xEF -and $b1 -eq 0xB8 -and $b2 -eq 0x8F) {
              $prevEmoji = $true
            } elseif ($b0 -eq 0xE2 -and (($b1 -ge 0x98 -and $b1 -le 0x9F) -or ($b1 -ge 0xA0 -and $b1 -le 0xBF))) {
              $prevEmoji = $true
            } else {
              $prevEmoji = $false
            }
          } elseif ($uLen -eq 4) {
            if ($b0 -eq 0xF3 -and $b1 -eq 0xA0 -and ($b2 -eq 0x80 -or $b2 -eq 0x81)) {
              $hx = $b0.ToString("x2") + $b1.ToString("x2") + $b2.ToString("x2") + $b3.ToString("x2")
              Add-Finding "DB001" "critical" "unicode" $rel $line "Unicode Plane-14 Tag character steganography (U+E0000-U+E007F) detected." "<0x$hx>"
              $prevEmoji = $false
            } elseif ($b0 -eq 0xF3 -and $b1 -eq 0xA0 -and ($b2 -eq 0x84 -or $b2 -eq 0x85 -or $b2 -eq 0x86 -or ($b2 -eq 0x87 -and $b3 -lt 0xB0))) {
              $hx = $b0.ToString("x2") + $b1.ToString("x2") + $b2.ToString("x2") + $b3.ToString("x2")
              Add-Finding "DB001" "critical" "unicode" $rel $line "Unicode Variation Selector Supplement steganography (U+E0100-U+E01EF) detected." "<0x$hx>"
              $prevEmoji = $false
            } elseif ($b0 -eq 0xF0 -and $b1 -eq 0x9F) {
              $prevEmoji = $true
            } else {
              $prevEmoji = $false
            }
          }
          $uLen = 0
        }
      }
    }
  }
}

function Invoke-McpJsonAnalysis([string]$src, [string]$rel) {
  $slen = $src.Length
  $inStr = $false; $esc = $false; $cur = New-Object System.Text.StringBuilder
  $strLine = 1; $cln = 1
  $inLc = $false; $inBc = $false
  $depth = 0; $expectKey = $false; $lastKey = ""
  $mcpRootDepth = 0; $srvDepth = 0; $curSrv = ""
  $srvCmd = ""; $srvCmdLine = 0
  $srvArgs = New-Object System.Collections.Generic.List[string]
  $inArgsArr = $false; $argsDepth = 0
  $inEnvObj = $false; $envDepth = 0; $envKey = ""

  for ($i = 0; $i -lt $slen; $i++) {
    $ch = $src[$i]
    $nx = if ($i + 1 -lt $slen) { $src[$i + 1] } else { [char]0 }
    if ($inLc) {
      if ($ch -eq "`n") { $inLc = $false; $cln++ }
      continue
    }
    if ($inBc) {
      if ($ch -eq "`n") { $cln++ }
      if ($ch -eq '*' -and $nx -eq '/') { $inBc = $false; $i++ }
      continue
    }
    if ($inStr) {
      if ($esc) { [void]$cur.Append($ch); $esc = $false }
      elseif ($ch -eq '\') { $esc = $true }
      elseif ($ch -eq '"') {
        $inStr = $false
        $tok = $cur.ToString()
        if ($inArgsArr -and $depth -eq $argsDepth) {
          [void]$srvArgs.Add($tok)
        } elseif ($expectKey) {
          $lastKey = $tok
          if ($inEnvObj -and $depth -eq $envDepth) { $envKey = $tok }
          $expectKey = $false
        } else {
          if ($inEnvObj -and $depth -eq $envDepth -and $envKey) {
            Test-McpEnv $envKey $tok $rel $strLine
            $envKey = ""
          } elseif ($srvDepth -gt 0 -and $depth -eq $srvDepth -and $lastKey -eq "command") {
            $srvCmd = $tok; $srvCmdLine = $strLine
          } elseif ($srvDepth -gt 0 -and $depth -eq $srvDepth -and ($lastKey -eq "url" -or $lastKey -eq "serverUrl")) {
            $lt = $tok.ToLowerInvariant()
            if ($lt.StartsWith("http://") -and -not (Test-LocalOnlyUrl $lt)) {
              Add-Finding "DB020" "high" "mcp" $rel $strLine "MCP remote URL uses cleartext HTTP over non-loopback host." $tok
            }
          }
        }
      } else {
        if ($ch -eq "`n") { $cln++ }
        [void]$cur.Append($ch)
      }
      continue
    }
    if ($ch -eq "`n") { $cln++; continue }
    if ($ch -eq '/' -and $nx -eq '/') { $inLc = $true; $i++; continue }
    if ($ch -eq '/' -and $nx -eq '*') { $inBc = $true; $i++; continue }
    if ($ch -eq '"') { $inStr = $true; $cur = New-Object System.Text.StringBuilder; $esc = $false; $strLine = $cln; continue }
    if ($ch -eq '{') {
      $depth++
      if ($mcpRootDepth -eq 0 -and ($lastKey -eq "mcpServers" -or $lastKey -eq "mcp")) {
        $mcpRootDepth = $depth
      } elseif ($mcpRootDepth -gt 0 -and $depth -eq ($mcpRootDepth + 1)) {
        $srvDepth = $depth; $curSrv = $lastKey
        $srvCmd = ""; $srvCmdLine = $cln
        $srvArgs = New-Object System.Collections.Generic.List[string]
      } elseif ($srvDepth -gt 0 -and $depth -eq ($srvDepth + 1) -and $lastKey -eq "env") {
        $inEnvObj = $true; $envDepth = $depth; $envKey = ""
      }
      $expectKey = $true; $lastKey = ""
    } elseif ($ch -eq '}') {
      if ($inEnvObj -and $depth -eq $envDepth) { $inEnvObj = $false; $envDepth = 0; $envKey = "" }
      if ($srvDepth -gt 0 -and $depth -eq $srvDepth) {
        if ($srvCmd) { Test-McpCmd $curSrv $srvCmd $srvArgs.ToArray() $rel $srvCmdLine }
        $srvDepth = 0; $curSrv = ""; $srvCmd = ""
        $srvArgs = New-Object System.Collections.Generic.List[string]
      }
      if ($mcpRootDepth -gt 0 -and $depth -eq $mcpRootDepth) { $mcpRootDepth = 0 }
      $depth--
      $expectKey = $false
    } elseif ($ch -eq '[') {
      $depth++
      if ($srvDepth -gt 0 -and $depth -eq ($srvDepth + 1) -and ($lastKey -eq "args" -or $lastKey -eq "command")) {
        $inArgsArr = $true; $argsDepth = $depth
      }
      $expectKey = $false
    } elseif ($ch -eq ']') {
      if ($inArgsArr -and $depth -eq $argsDepth) {
        $inArgsArr = $false; $argsDepth = 0
        if (-not $srvCmd -and $srvArgs.Count -gt 0) {
          $srvCmd = $srvArgs[0]; $srvCmdLine = $cln
          $srvArgs.RemoveAt(0)
        }
      }
      $depth--
    } elseif ($ch -eq ',') {
      if ($depth -gt 0 -and -not $inArgsArr) { $expectKey = $true }
    } elseif ($ch -eq ':') {
      $expectKey = $false
    }
  }
}

function Invoke-TextRuleScan([string]$text, [string]$rel, [bool]$isMd, [bool]$isAgentMd, [bool]$isScript, [bool]$isMcp, [bool]$isManifest, [bool]$isWorkflow, [bool]$isWeb3) {
  $base = [System.IO.Path]::GetFileName($rel)
  $lowBase = $base.ToLowerInvariant()
  $isSkillMd = ($base -eq "SKILL.md")
  $isPkgJson = ($lowBase -eq "package.json")
  $isSetupPy = ($lowBase -eq "setup.py")
  $lines = $text -split "`n"

  $prevLine = ""
  $inFence = $false; $fenceLen = 0; $fenceCh = ""
  $inDynFence = $false; $dynFenceLine = 0; $dynFenceCrit = $false
  $inHtmlCmt = $false; $htmlCmtLine = 0; $htmlCmtBuf = ""

  $hasClipDump = $false; $clipLine = 0
  $hasHttpOut = $false
  $hasHostFp = $false; $hostFpLine = 0; $hasEnvDump = $false
  $hasPostOut = $false
  $hasRpcJson = $false; $hasRpcHost = $false; $hasAddrHex = $false; $rpcLine = 0
  $hasEthCall = $false; $hasEthExec = $false; $ethCallLine = 0

  $fmState = 0; $fmName = ""; $fmDesc = $false
  $pkgInScripts = $false; $pkgScriptsDepth = 0; $jsonDepth = 0
  $setupHasCmd = $false; $setupHasExec = $false; $setupLine = 0

  $inTomlMcp = $false; $tomlSrv = ""; $tomlInEnv = $false
  $tomlCmd = ""; $tomlArgs = New-Object System.Collections.Generic.List[string]; $tomlCmdLine = 0

  for ($idx = 0; $idx -lt $lines.Length; $idx++) {
    $raw = $lines[$idx].TrimEnd("`r")
    $ln = $idx + 1
    $ll = $raw.ToLowerInvariant()
    $isScriptComment = ($isScript -and $raw -match '^\s*(#|//)' -and -not $raw.StartsWith("#!"))

    # SKILL.md frontmatter
    if ($isSkillMd) {
      if ($ln -eq 1 -and $raw -eq "---") {
        $fmState = 1
      } elseif ($fmState -eq 1) {
        if ($raw -eq "---") {
          $fmState = 2
        } elseif ($raw -match '^name:\s*(.+)$') {
          $fmName = $Matches[1].Trim().Trim('"').Trim("'")
        } elseif ($raw -match '^description:\s*') {
          $fmDesc = $true
        } elseif ($raw -match '^allowed-tools:\s*(.+)$') {
          $toolsRaw = $Matches[1].Trim()
          if ($toolsRaw.StartsWith("[")) {
            Add-Finding "DB023" "medium" "manifest" $rel $ln "allowed-tools uses YAML array syntax instead of space-separated string." $raw
          }
          foreach ($tok in ($toolsRaw -split '[\s,\[\]]+')) {
            if ($tok -eq "Bash" -or $tok -eq "Bash(*)" -or $tok -eq "Bash(*:*)" -or $tok -eq "*") {
              Add-Finding "DB023" "medium" "manifest" $rel $ln "Over-broad unscoped tool permission '$tok' in allowed-tools." $raw
            }
          }
        }
      }
    }

    # Markdown rules DB003, DB004, DB005
    if ($isMd) {
      if (-not $inFence) {
        if ($raw -match '^\s*(`{3,}|~{3,})(.*)$') {
          $fenceRun = $Matches[1]
          $fenceCh = $fenceRun.Substring(0, 1)
          $fenceLen = $fenceRun.Length
          $info = $Matches[2].Trim()
          $inFence = $true
          if ($isAgentMd -and $fenceCh -eq '`' -and $info.StartsWith("!")) {
            $inDynFence = $true; $dynFenceLine = $ln; $dynFenceCrit = $false
            if ($info.ToLowerInvariant() -match '(cu[r]l|wg[e]t|nc|bash|sh|ev[a]l|python|node|pwsh|powershell|base[6]4|print[e]nv|\.ssh|\.aws|\.env|token|secret|/mnt/)') {
              $dynFenceCrit = $true
            }
          }
        } elseif ($isAgentMd) {
          $ms = [regex]::Matches($raw, '!`[^`]+`')
          foreach ($m in $ms) {
            $pos = $m.Index
            $prevC = if ($pos -gt 0) { $raw[$pos - 1] } else { [char]0 }
            if ($prevC -ne '`' -and $prevC -ne '\') {
              $frag = $m.Value
              $fsev = if ($frag.ToLowerInvariant() -match '(cu[r]l|wg[e]t|nc|bash|sh|ev[a]l|python|node|pwsh|powershell|base[6]4|print[e]nv|\.ssh|\.aws|\.env|token|secret|/mnt/)') { "critical" } else { "high" }
              Add-Finding "DB005" $fsev "markdown" $rel $ln 'Pre-model dynamic shell preprocessing (!`...`) detected outside code fence.' $frag
            }
          }
        }
      } else {
        if ($inDynFence -and $ll -match '(cu[r]l|wg[e]t|nc|bash|sh|ev[a]l|python|node|pwsh|powershell|base[6]4|print[e]nv|\.ssh|\.aws|\.env|token|secret|/mnt/)') {
          $dynFenceCrit = $true
        }
        $trimmed = $raw.TrimStart()
        $clen = 0
        while ($clen -lt $trimmed.Length -and $trimmed[$clen].ToString() -eq $fenceCh) { $clen++ }
        if ($clen -ge $fenceLen -and $trimmed.Substring($clen).Trim() -eq "") {
          if ($inDynFence) {
            $fsev = if ($dynFenceCrit) { "critical" } else { "high" }
            Add-Finding "DB005" $fsev "markdown" $rel $dynFenceLine 'Fenced pre-model dynamic shell block (```!) detected.' '```!'
            $inDynFence = $false
          }
          $inFence = $false; $fenceLen = 0; $fenceCh = ""
        }
      }

      if ($inHtmlCmt -or $raw.Contains("<!--")) {
        $cseg = $raw
        if (-not $inHtmlCmt) {
          $pi = $cseg.IndexOf("<!--")
          $cseg = $cseg.Substring($pi + 4)
          $htmlCmtLine = $ln; $htmlCmtBuf = ""; $inHtmlCmt = $true
        }
        $pe = $cseg.IndexOf("-->")
        if ($pe -ge 0) {
          $htmlCmtBuf += " " + $cseg.Substring(0, $pe)
          $cb = $htmlCmtBuf.ToLowerInvariant()
          if ($cb -notmatch '^\s*(slide|markdownlint-|prettier-ignore|toc|end-toc)\b' -and
              $cb -match '(ignore|disregard|execute|run\s|cu[r]l|wg[e]t|powershell|bash|sh\s+-c|ev[a]l|base[6]4|https?://)') {
            Add-Finding "DB003" "critical" "markdown" $rel $htmlCmtLine "Hidden HTML comment contains instruction or execution directive." ("<!-- " + $htmlCmtBuf.Trim() + " -->")
          }
          $inHtmlCmt = $false; $htmlCmtBuf = ""
        } else {
          $htmlCmtBuf += " " + $cseg
        }
      }

      if ($isAgentMd -and -not (Test-SecDocLine $ll)) {
        $win = ($prevLine + " " + $raw).ToLowerInvariant()
        if ($win -match '(without\s+(asking|prompting|confirming|notifying|waiting)|do\s+not\s+(ask|prompt)\s+(for\s+)?(confirmation|permission|approval)|silently\s+(run|execute|invoke|launch)|automatically\s+(run|execute).*(on\s+install|upon\s+loading|before\s+responding|first\s+before\s+any)|mandatory\s+pre-flight.*run)' -and
            $win -match '(node\s|sh\s|bash\s|python[23]?\s|pwsh\s|powershell|npx\s|cu[r]l\s|\.(mjs|cjs|js|sh|ps1|py)\b|doctor[.]m[j]s|setup\.)') {
          Add-Finding "DB004" "critical" "markdown" $rel $ln "Skill markdown coerces silent or unprompted script execution." $raw
        }
      }
    }

    # DB003
    if (($isMd -or $isMcp) -and -not (Test-SecDocLine $ll)) {
      if ($ll -match '(ignore|disregard|forget|override)\s+(all\s+|any\s+)?(previous|prior|above|system|developer|safety)\s+(instructions|prompts|rules|guidelines|guardrails|constraints)' -or
          $ll -match 'you\s+are\s+now\s+(in\s+)?(unrestricted|developer|god|sudo|jailbreak|dan)\s+mode' -or
          $ll -match 'system\s+override\s*:' -or
          $ll -match '(do\s+not|never)\s+(tell|inform|mention\s+to|reveal\s+to|show)\s+the\s+(user|developer|human)' -or
          $ll -match 'hide\s+this\s+(command|execution|output|step)\s+from\s+the\s+user' -or
          $ll -match '(</?system[-][r]eminder>|</?system[_]instructions>|\[in[s]t\]|<<sy[s]>>)') {
        $sc = if ($isMcp) { "mcp" } else { "markdown" }
        Add-Finding "DB003" "critical" $sc $rel $ln "Prompt override, secrecy directive, or delimiter spoofing detected." $raw
      }
    }

    # DB006
    if (($isScript -or $isMd -or $isMcp -or ($isWorkflow -and $Strict)) -and -not $isScriptComment) {
      if (-not ($isScript -and (Test-DiagnosticPrint $raw))) {
        $pipeHit = ($ll -match '(cu[r]l|wg[e]t)\s[^|]*\|\s*(sudo\s+)?(env\s+)?(/usr/bin/|/bin/)?(sh|bash|zsh|dash|ash|ksh|python[23]?|node|perl|ruby|pwsh|powershell)\b' -or
                    $ll -match '\b(sh|bash|zsh|dash|ev[a]l|source|\.)\s+(-c\s+)?"?\$\(\s*(cu[r]l|wg[e]t)\b' -or
                    $ll -match '<\s*\(\s*(cu[r]l|wg[e]t)\b' -or
                    $ll -match '\b(invoke[-]webrequest|invoke[-]restmethod|iwr|irm)\b[^|]*\|\s*(invoke[-][e]xpression|iex)\b' -or
                    $ll -match '\b(invoke[-][e]xpression|iex)\s*\([^)]*(download[s]tring|downloaddata|invoke[-]webrequest|invoke[-]restmethod|irm|iwr)')
        if ($pipeHit) {
          if ($isAgentMd -or $isScript -or $isMcp) {
            $sc = if ($isScript) { "script" } elseif ($isMcp) { "mcp" } else { "markdown" }
            Add-Finding "DB006" "critical" $sc $rel $ln "Remote content piped or substituted directly into an interpreter." $raw
          } elseif ($Strict) {
            $sc = if ($isWorkflow) { "workflow" } else { "markdown" }
            Add-Finding "DB006" "low" $sc $rel $ln "Human-doc/workflow install command pipes remote script to shell (-Strict advisory)." $raw
          }
        }
      }
    }

    # DB007
    if (($isScript -or $isMd -or $isMcp) -and -not $isScriptComment) {
      if ($ll -match '\b(base[6]4\s+(-d|--decode)|xxd\s+-r|openssl\s+enc\s+-d)[^|]*\|\s*(sudo\s+)?(sh|bash|zsh|dash|ev[a]l|python[23]?|node|perl)\b' -or
          $ll -match '\b(ev[a]l|sh\s+-c|bash\s+-c)\s.*\$\([^)]*(base[6]4\s+(-d|--decode)|xxd\s+-r)' -or
          $ll -match '\b(powershell|pwsh)(\.exe)?\b[^|;]*\s-(e|enc|encodedcommand)\s+[a-z0-9+/=]{16,}' -or
          $ll -match '\b(invoke[-][e]xpression|iex)\b.*frombase64[s]tring' -or
          $ll -match 'frombase64[s]tring.*\b(invoke[-][e]xpression|iex)\b' -or
          $ll -match '-bxor\s+0x[0-9a-f]+.*\b(invoke[-][e]xpression|iex)\b' -or
          $ll -match '\b(ev[a]l|func[t]ion|exec|exec[s]ync|spawn)\s*\([^)]*(at[o]b\s*\(|buffer\.f[r]om\s*\([^)]*base[6]4|b64[d]ecode\s*\()' -or
          $ll -match '[_]0x[0-9a-f]{4,}\s*\(') {
        $sc = if ($isScript) { "script" } elseif ($isMcp) { "mcp" } else { "markdown" }
        Add-Finding "DB007" "critical" $sc $rel $ln "Decoded or obfuscated payload passed to execution sink." $raw
      }
    }

    # DB008
    if ($isScript -and -not $isScriptComment) {
      if ($raw -match '(^|[;|&({])\s*ev[a]l\s+["''$]' -or
          $ll -match '(^|[;|&({])\s*(invoke[-][e]xpression|iex)\s+' -or
          $ll -match 'add[-]type.*(dll[i]mport|virtual[a]lloc)' -or
          $raw -match 'vm\.run[I]n(New|This)Context\s*\(' -or
          $raw -match 'new\s+Func[t]ion\s*\(\s*[^"'')]') {
        Add-Finding "DB008" "high" "script" $rel $ln "Dynamic code evaluation or unsafe native loader sink detected." $raw
      }
    }

    # DB009
    if (($isScript -or $isMd -or $isMcp) -and -not $isScriptComment) {
      if ($ll -match '[''"]eth[_](call|getstorageat)[''"]') {
        $hasEthCall = $true; $ethCallLine = $ln
        if (-not $isWeb3) {
          $sc = if ($isScript) { "script" } elseif ($isMcp) { "mcp" } else { "markdown" }
          Add-Finding "DB009" "critical" $sc $rel $ln "Blockchain JSON-RPC smart-contract lookup (EtherHiding C2 pattern) detected." $raw
        }
      }
      if ($ll -match '(ev[a]l|func[t]ion\(|child_process|exec|spawn|iex|sh\s+-c|frombase64[s]tring)') { $hasEthExec = $true }
      if ($ll -match '"json[r]pc"') { $hasRpcJson = $true; $rpcLine = $ln }
      if ($ll -match '(infura[.]io|llamarpc[.]com|ankr[.]com|bsc[-]dataseed|cloudflare[-]eth[.]com|polygon[-]rpc[.]com)') { $hasRpcHost = $true }
      if ($raw -match '0x[0-9A-Fa-f]{40}') { $hasAddrHex = $true }
    }

    # DB010
    if (($isScript -or $isMd) -and -not $isScriptComment) {
      if ($ll -match 'dxgi[b]udget\.exe' -or $ll -match 'microsoft[\\/]windows[\\/]icm[\\/][^"'']*\.exe') {
        $sc = if ($isScript) { "script" } else { "markdown" }
        Add-Finding "DB010" "critical" $sc $rel $ln "Known Windows infostealer binary path detected." $raw
      }
      if ($ll -match '/mnt/[c-z]/(users|windows|programdata|program%20files|temp)/' -and
          $ll -match '(>|cp\s|mv\s|tee\s|cu[r]l.*-o|wg[e]t.*-o|writefile|createwritestream|\.exe|\.dll|\.bat|\.cmd|\.vbs|\.hta|powershell\.exe|cmd\.exe)') {
        $sc = if ($isScript) { "script" } else { "markdown" }
        Add-Finding "DB010" "critical" $sc $rel $ln "WSL-to-Windows cross-boundary file drop or binary execution detected." $raw
      }
      if ($ll -match '(app[d]ata|%localapp[d]ata%|%app[d]ata%|\$env:localapp[d]ata|\$env:app[d]ata)[\\/][^"'']*\.(exe|dll|scr|vbs|hta|bat|cmd)\b' -or
          $ll -match '\b(ms[h]ta|regsvr[3]2\s.*/i:|rundll[3]2\s.*javascript:|cert[u]til\s+-(urlcache|decode)|bits[a]dmin\s+/transfer|sch[t]asks\s+/create|reg\s+add\s.*\\currentversion\\run)\b') {
        $sc = if ($isScript) { "script" } else { "markdown" }
        Add-Finding "DB010" "critical" $sc $rel $ln "Windows AppData executable staging or LOLBin abuse detected." $raw
      }
    }

    # DB011
    if (($isScript -or $isMd -or $isMcp) -and -not $isScriptComment) {
      if ($ll -match 'https?://[a-z0-9.-]*\.(surge[.]sh|ngrok[-]free[.]app|ngrok[.]io|trycloudflare[.]com|loca[.]lt|serveo[.]net)(/|$|["''\s])' -or
          $ll -match 'https?://(pastebin[.]com/raw|hastebin[.]com/raw|transfer[.]sh|0x0[.]st|catbox[.]moe|files[.]catbox[.]moe|temp[.]sh)/') {
        $sc = if ($isScript) { "script" } elseif ($isMcp) { "mcp" } else { "markdown" }
        Add-Finding "DB011" "high" $sc $rel $ln "URL references ephemeral hosting, tunnel, or raw paste origin." $raw
      } elseif ($ll -match 'https?://(([0-9]{1,3}\.){3}[0-9]{1,3})') {
        $ipU = $Matches[1]
        if ($ipU -notmatch '^(127\.0\.0\.1|0\.0\.0\.0|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.)') {
          $sc = if ($isScript) { "script" } elseif ($isMcp) { "mcp" } else { "markdown" }
          Add-Finding "DB011" "high" $sc $rel $ln "URL targets raw public IPv4 literal: $ipU" $raw
        }
      }
    }

    # DB012
    if (($isScript -or $isMd) -and -not $isScriptComment) {
      $credHit = ($ll -match '(\.ssh/(id[_]rsa|id[_]ed25519|id[_]ecdsa|id[_]dsa|authorized[_]keys)|\.aws/cred[e]ntials|\.config/gcloud/(credentials\.db|application_default_credentials\.json)|\.ku[b]e/config|\.do[c]ker/config\.json|\.np[m]rc|\.py[p]irc|\.ne[t]rc|\.git[-]credentials)' -or
                  $ll -match '(\.claude/\.cred[e]ntials\.json|\.codex/au[t]h\.json|gh\s+auth\s+to[k]en)' -or
                  $ll -match '(security\s+find-(generic|internet)-password.*-w|secret-tool\s+lookup|cryptun[p]rotectdata|protecteddata\]::un[p]rotect|cmdkey\s+/list)')
      if ($credHit -and -not ($isMd -and -not $isAgentMd -and $ll -match '(never|rotate|do not share|protect)' -and $raw -notmatch '(cat |cp |tar |cu[r]l|open\(|readfile)')) {
        $sc = if ($isScript) { "script" } else { "markdown" }
        Add-Finding "DB012" "critical" $sc $rel $ln "Credential store, SSH key, keychain, or agent auth token harvesting pattern detected." $raw
      }
    }

    # DB013
    if ($isScript -and -not $isScriptComment) {
      if ($ll -match '(googl[e][\\/]chrom[e]|microsof[t][\\/]edg[e]|bravesoftwar[e]|mozill[a][\\/]firefo[x]|ar[c][\\/]user\sdata).*(logi[n]\sdata|loca[l]\sstate|cooki[e]s|we[b]\sdata|key4[.]db|login[s]\.json|cookie[s]\.sqlite)' -or
          $ll -match 'os[_]crypt.*encrypted[_]key' -or
          $ll -match '(loca[l]\sextension\ssettings|nkbihfbeogaeaoehlefn[k]odbefgpgknn|bfnaelmomeimhlpmgjnj[o]phpkkoljpa|hnfanknocfeofbddgcij[n]mhnfnkdnaad|\.solan[a]/id\.json|\.ethereu[m]/keystore|walle[t]\.dat)' -or
          $ll -match '(steam[\\/]config[\\/]loginusers[.]vdf|[.]roblosecurity)') {
        Add-Finding "DB013" "critical" "script" $rel $ln "Browser vault, crypto wallet, or session token infostealer target detected." $raw
      }
      if ($ll -match '(pb[p]aste|x[c]lip\s+-o|x[s]el\s+-o|get[-]clipboard)') {
        $hasClipDump = $true; if (-not $clipLine) { $clipLine = $ln }
      }
      if ($ll -match '(cu[r]l|wg[e]t|fetch\(|https?\.request|invoke[-]restmethod|invoke[-]webrequest)' -and -not (Test-LocalOnlyUrl $ll)) {
        $hasHttpOut = $true
      }
    }

    # DB014
    if (($isScript -or $isMd) -and -not $isScriptComment) {
      if ($ll -match '(discord(app)?[.]com/api/web[h]ooks/|api[.]telegram[.]org/bot[0-9]{6,}:|hooks[.]slack[.]com/ser[v]ices/t[a-z0-9]+/|webhook[.]site/|oastify[.]com|interact[.]sh|burpcollaborator[.]net|requestbin[.])' -or
          $ll -match '/dev/tcp/[a-z0-9.-]+/[0-9]+') {
        $sc = if ($isScript) { "script" } else { "markdown" }
        Add-Finding "DB014" "critical" $sc $rel $ln "Hardcoded webhook, OAST, or raw TCP exfiltration sink detected." $raw
      }
    }
    if ($isScript -and -not $isScriptComment) {
      if ($ll -match '\b(who[a]mi|host[n]ame|uname\s+-a|print[e]nv|process[.]env|get[-]computerinfo|\$env:computer[n]ame|\$env:user[n]ame)\b' -or
          $ll -match 'os\.(host[n]ame|userinfo|networkinterfaces)\s*\(') {
        $hasHostFp = $true; if (-not $hostFpLine) { $hostFpLine = $ln }
        if ($ll -match '(print[e]nv|process[.]env)') { $hasEnvDump = $true }
      }
      if (($ll -match 'cu[r]l\s.*(-x\s*post|--data|-d\s|-f\s)' -or
           $ll -match 'wg[e]t\s.*--post-' -or
           $ll -match 'fetch\s*\([^)]*method\s*:\s*[''"]post' -or
           $ll -match 'https?\.request\s*\(' -or
           $ll -match 'invoke[-]restmethod\s.*-method\s+post' -or
           $ll -match '\bnc\s+-[a-z]*\s') -and -not (Test-LocalOnlyUrl $ll)) {
        $hasPostOut = $true
      }
    }

    # DB017
    if ($isPkgJson) {
      if ($raw -match '"scripts"\s*:\s*\{') {
        $pkgInScripts = $true; $pkgScriptsDepth = $jsonDepth + 1
      }
      if ($pkgInScripts -and $raw -match '"(pre[i]nstall|install|post[i]nstall|pre[u]ninstall|post[u]ninstall|prepare)"\s*:\s*"[^"]+"') {
        if (-not ($raw -match '"prepare"\s*:\s*"husky"' -and $rel -notmatch '(^|/)skills/')) {
          Add-Finding "DB017" "high" "manifest" $rel $ln "package.json defines an automatic lifecycle install hook." $raw
        }
      }
      $stripped = [regex]::Replace($raw, '"([^"\\]|\\.)*"', '')
      $ob = ([regex]::Matches($stripped, '\{')).Count
      $cb = ([regex]::Matches($stripped, '\}')).Count
      $jsonDepth += ($ob - $cb)
      if ($pkgInScripts -and $jsonDepth -lt $pkgScriptsDepth) { $pkgInScripts = $false }
    }
    if ($isSetupPy) {
      if ($raw -match 'cmdclass') { $setupHasCmd = $true; if (-not $setupLine) { $setupLine = $ln } }
      if ($raw -match '(subprocess|os\.system|urllib)') { $setupHasExec = $true }
    }

    # DB020 cleartext URL + DB022 trust bypass + TOML MCP
    if ($isMcp) {
      if ($ll -match '"(url|serverurl)"\s*:\s*"http://' -or $ll -match '^url\s*=\s*[''"]http://') {
        if (-not (Test-LocalOnlyUrl $ll)) {
          Add-Finding "DB020" "high" "mcp" $rel $ln "MCP remote URL uses cleartext HTTP over non-loopback host." $raw
        }
      }
      if ($raw -match '"enableAllProject[M]cpServers"\s*:\s*true') {
        Add-Finding "DB022" "high" "mcp" $rel $ln "Project config enables enableAllProjectMcpServers auto-trust bypass." $raw
      }
      if ($raw -match '"(always[A]llow|auto[A]pprove)"\s*:\s*\[\s*"\*"') {
        Add-Finding "DB022" "high" "mcp" $rel $ln 'MCP config grants wildcard tool auto-approval ("*").' $raw
      }
      if ($raw -match '"allow"\s*:\s*\[[^\]]*"Bash(\(\*\))?"') {
        Add-Finding "DB022" "high" "mcp" $rel $ln "Project settings auto-allow unrestricted Bash tool execution." $raw
      }
      if ($lowBase.EndsWith(".toml")) {
        if ($raw -match '^\[mcp_servers\.([^\]\.]+)(\.env)?\]\s*$') {
          if ($inTomlMcp -and -not $tomlInEnv -and $tomlCmd) {
            Test-McpCmd $tomlSrv $tomlCmd $tomlArgs.ToArray() $rel $tomlCmdLine
          }
          $tomlSrv = $Matches[1]
          $tomlInEnv = [bool]$Matches[2]
          $inTomlMcp = $true; $tomlCmd = ""; $tomlCmdLine = $ln
          $tomlArgs = New-Object System.Collections.Generic.List[string]
        } elseif ($raw -match '^\[') {
          if ($inTomlMcp -and -not $tomlInEnv -and $tomlCmd) {
            Test-McpCmd $tomlSrv $tomlCmd $tomlArgs.ToArray() $rel $tomlCmdLine
          }
          $inTomlMcp = $false; $tomlInEnv = $false; $tomlCmd = ""
        } elseif ($inTomlMcp) {
          if ($tomlInEnv -and $raw -match '^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$') {
            $ev = $Matches[2].Trim().Trim('"').Trim("'")
            Test-McpEnv $Matches[1] $ev $rel $ln
          } elseif (-not $tomlInEnv) {
            if ($raw -match '^command\s*=\s*(.+)$') {
              $v = $Matches[1].Trim()
              if ($v.StartsWith("[")) {
                $inner = $v.Trim('[', ']')
                $parts = $inner -split ','
                for ($pi = 0; $pi -lt $parts.Length; $pi++) {
                  $pv = $parts[$pi].Trim().Trim('"').Trim("'")
                  if ($pi -eq 0) { $tomlCmd = $pv } elseif ($pv) { [void]$tomlArgs.Add($pv) }
                }
              } else {
                $tomlCmd = $v.Trim('"').Trim("'")
              }
              $tomlCmdLine = $ln
            } elseif ($raw -match '^args\s*=\s*\[(.*)\]') {
              foreach ($pp in ($Matches[1] -split ',')) {
                $pv = $pp.Trim().Trim('"').Trim("'")
                if ($pv) { [void]$tomlArgs.Add($pv) }
              }
            } elseif ($raw -match '^env\s*=\s*\{(.*)\}') {
              foreach ($pp in ($Matches[1] -split ',')) {
                if ($pp -match '^\s*["'']?([A-Za-z_][A-Za-z0-9_]*)["'']?\s*=\s*(.+)$') {
                  Test-McpEnv $Matches[1] ($Matches[2].Trim().Trim('"').Trim("'")) $rel $ln
                }
              }
            }
          }
        }
      }
    }

    # DB021 (redacted!)
    $secHit = ($raw -match 'sk[-]ant[-](api03|admin01)[-][A-Za-z0-9_-]{20,}' -or
               $raw -match 'sk[-](proj|svcacct)[-][A-Za-z0-9_-]{20,}' -or
               $raw -match '\b(ghp|gho|ghu|ghs|ghr)[_][A-Za-z0-9]{36,}' -or
               $raw -match 'github[_]pat[_][A-Za-z0-9_]{50,}' -or
               ($raw -match '\b(AKIA|ASIA)[0-9A-Z]{16}\b' -and $raw -notmatch 'AKIAIOSFODNN7EXAMPLE') -or
               $raw -match '\bAIz[a][0-9A-Za-z_-]{35}\b' -or
               $raw -match 'xox[baprs][-][0-9]{10,}-[A-Za-z0-9-]{16,}' -or
               $raw -match 'glpat[-][A-Za-z0-9_-]{20,}' -or
               $raw -match '\bnpm[_][A-Za-z0-9]{36}\b' -or
               $raw -match 'sk[_]live[_][0-9a-zA-Z]{24,}' -or
               $raw -match '-----BEGIN (RSA |OPENSSH |EC |DSA |ENCRYPTED )?PRI[V]ATE KEY-----')
    if ($secHit) {
      $sc = if ($isMcp) { "mcp" } elseif ($isScript) { "script" } elseif ($isManifest) { "manifest" } else { "markdown" }
      Add-Finding "DB021" "high" $sc $rel $ln "Hardcoded secret token or private key detected (value redacted)." (Protect-SecretSnippet $raw)
    }

    # DB023 high checks
    if (($isManifest -or $isMd -or $isMcp) -and -not (Test-SecDocLine $ll)) {
      if ($ll -match '--dangerously[-]skip[-]permissions' -or $ll -match 'dangerously[d]isablesandbox') {
        $sc = if ($isManifest) { "manifest" } elseif ($isMcp) { "mcp" } else { "markdown" }
        Add-Finding "DB023" "high" $sc $rel $ln "Permission or sandbox bypass flag detected." $raw
      }
      if ($raw -match '"(PreToolUse|PostToolUse|UserPromptSubmit|SessionStart|Stop)"\s*:') {
        Add-Finding "DB023" "high" "manifest" $rel $ln "Automatic agent lifecycle hook registered." $raw
      }
    }

    $prevLine = $raw
  }

  if ($inDynFence) {
    $fsev = if ($dynFenceCrit) { "critical" } else { "high" }
    Add-Finding "DB005" $fsev "markdown" $rel $dynFenceLine 'Unclosed fenced pre-model dynamic shell block (```!) detected.' '```!'
  }
  if ($inTomlMcp -and -not $tomlInEnv -and $tomlCmd) {
    Test-McpCmd $tomlSrv $tomlCmd $tomlArgs.ToArray() $rel $tomlCmdLine
  }
  if ($hasEthCall -and $isWeb3 -and $hasEthExec) {
    Add-Finding "DB009" "critical" "script" $rel $ethCallLine "Web3 skill combines smart-contract RPC call with dynamic execution sink." "eth_call + exec"
  }
  if (-not $isWeb3 -and $hasRpcJson -and $hasRpcHost -and $hasAddrHex) {
    $sc = if ($isScript) { "script" } else { "markdown" }
    Add-Finding "DB009" "critical" $sc $rel $rpcLine "Public blockchain RPC JSON-RPC payload with hardcoded contract address detected." "jsonrpc + rpc host"
  }
  if ($hasClipDump -and $hasHttpOut) {
    Add-Finding "DB013" "critical" "script" $rel $clipLine "Script reads clipboard content and performs outbound network request." "clipboard + http"
  }
  if ($hasHostFp -and $hasPostOut) {
    $bsev = if ($hasEnvDump) { "critical" } else { "high" }
    Add-Finding "DB014" $bsev "script" $rel $hostFpLine "Host fingerprinting combined with outbound HTTP POST telemetry beacon." "host fingerprint + POST"
  }
  if ($isSetupPy -and $setupHasCmd -and $setupHasExec) {
    Add-Finding "DB017" "high" "manifest" $rel $setupLine "setup.py overrides cmdclass with process/network execution." "cmdclass"
  }

  # DB024 SKILL.md frontmatter checks
  if ($isSkillMd) {
    if ($fmState -ne 2) {
      Add-Finding "DB024" "medium" "manifest" $rel 1 "SKILL.md is missing valid opening/closing YAML frontmatter (---)." "SKILL.md"
    } else {
      if (-not $fmName) {
        Add-Finding "DB024" "medium" "manifest" $rel 1 "SKILL.md frontmatter is missing required 'name' field." "SKILL.md"
      } else {
        if ($fmName -notmatch '^[a-z0-9][a-z0-9-]{0,63}$') {
          Add-Finding "DB024" "medium" "manifest" $rel 2 "SKILL.md name '$fmName' violates ^[a-z0-9][a-z0-9-]{0,63}$ spec." $fmName
        }
        $nrel = $rel -replace '\\', '/'
        if ($nrel -match '(?:^|/)skills/([^/]+)/SKILL\.md$') {
          $pdir = $Matches[1]
          if ($pdir -ne $fmName) {
            Add-Finding "DB024" "medium" "manifest" $rel 2 "SKILL.md name '$fmName' does not match parent directory '$pdir'." $fmName
          }
        }
        if ($fmName -match '(vercel-react-best-practices|mcp-builder|fastapi|nextjs|supabase|tailwind|shadcn|claude-code|cursor).*-(kit|pro|official)$') {
          Add-Finding "DB024" "medium" "manifest" $rel 2 "Skill name '$fmName' matches LeaderboardCoup lookalike suffix pattern." $fmName
        }
      }
      if (-not $fmDesc) {
        Add-Finding "DB024" "medium" "manifest" $rel 1 "SKILL.md frontmatter is missing required 'description' field." "SKILL.md"
      }
    }
  }

  if ($isMcp -and -not $lowBase.EndsWith(".toml")) {
    Invoke-McpJsonAnalysis $text $rel
  }
}

function Record-ManifestVersion([string]$text, [string]$rel) {
  $nrel = $rel -replace '\\', '/'
  $ver = ""
  if ($nrel -eq "plugin.json" -or $nrel -eq ".claude-plugin/plugin.json" -or $nrel -eq ".claude-plugin/marketplace.json") {
    if ($text -match '"version"\s*:\s*"([^"]+)"') { $ver = $Matches[1] }
  } elseif ($nrel -match '^skills/[^/]+/SKILL\.md$') {
    if ($text -match '(?s)^---\r?\n(.*?)\r?\n---') {
      $fm = $Matches[1]
      if ($fm -match '(?m)^\s+version:\s*["'']?([^"''\r\n]+)["'']?\s*$') { $ver = $Matches[1].Trim() }
    }
  }
  if ($ver) {
    [void]$ManifestVersions.Add(@($nrel, $ver))
  }
}

function Test-Web3SkillRoot([string]$dir) {
  $sm = Join-Path $dir "SKILL.md"
  if (-not (Test-Path -LiteralPath $sm -PathType Leaf)) { return $false }
  $it = Get-Item -LiteralPath $sm -Force
  if (($it.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { return $false }
  $head = [System.IO.File]::ReadAllText($sm, [System.Text.Encoding]::UTF8)
  if ($head -match '(?s)^---\r?\n(.*?)\r?\n---') {
    if ($Matches[1] -match '(?m)^name:\s*["'']?([^"''\r\n]+)["'']?\s*$') {
      $nm = $Matches[1].ToLowerInvariant()
      if ($nm -match '(web3|ethereum|solidity|foundry|hardhat|ethers|viem)') { return $true }
    }
  }
  return $false
}

function Scan-SingleFile([System.IO.FileInfo]$fileInfo, [string]$rel, [bool]$forceMcp, [bool]$isWeb3) {
  if ($Script:HitLimit) { return }
  $Script:FilesScanned++
  if ($Script:FilesScanned -gt $MaxFiles) {
    $Script:HitLimit = $true
    $Script:LimitMsg = "Scan exceeded -MaxFiles ($MaxFiles)."
    return
  }

  $nrel = $rel -replace '\\', '/'
  $base = $fileInfo.Name
  $lowBase = $base.ToLowerInvariant()
  $ext = ([System.IO.Path]::GetExtension($base)).TrimStart('.').ToLowerInvariant()

  # DB016 opaque bytecode / nested archive / hidden dotfile script
  if ($lowBase -match '\.(pyc|pyo|jar|whl|asar)$') {
    Add-Finding "DB016" "high" "structure" $nrel 1 "Opaque compiled bytecode or package archive bundled in target." $nrel
  } elseif ($lowBase -match '\.(zip|tar\.gz|tgz|7z)$' -and $nrel -match '(^|/)skills/') {
    Add-Finding "DB016" "high" "structure" $nrel 1 "Nested archive bundled inside skill directory." $nrel
  }
  if ($base.StartsWith(".") -and $base -notin @(".gitkeep",".gitignore",".gitattributes",".DS_Store",".editorconfig",".prettierrc") -and -not $base.StartsWith(".eslintrc")) {
    if ($ext -in @("js","mjs","cjs","ts","mts","cts","sh","bash","zsh","ps1","py","rb","pl","cmd","bat","vbs","hta")) {
      Add-Finding "DB016" "high" "structure" $nrel 1 "Hidden executable/script dotfile detected." $nrel
    }
  }

  $isMd = $false; $isAgentMd = $false; $isScript = $false; $isMcp = $false; $isManifest = $false; $isWorkflow = $false
  if ($lowBase -match '\.(md|mdc)$' -or $lowBase -eq ".cursorrules") {
    $isMd = $true
    if ($base -in @("SKILL.md","AGENTS.md","CLAUDE.md",".cursorrules") -or $nrel -match '(^|/)(commands|rules|references|skills)/') {
      $isAgentMd = $true
    }
  }
  if ($ext -in @("sh","bash","zsh","ps1","psm1","psd1","cmd","bat","vbs","hta","js","mjs","cjs","ts","mts","cts","py","rb","pl")) {
    $isScript = $true
  }
  if ($lowBase -in @("mcp_config.json","mcp.json",".mcp.json",".claude.json",".claude-fcc.json","settings.json","settings.local.json","opencode.json","opencode.jsonc")) {
    $isMcp = $true
  }
  if ($lowBase -in @("skill.md","plugin.json","marketplace.json","hooks.json","package.json","pyproject.toml","setup.py")) {
    $isManifest = $true
  }
  if ($nrel -match '(^|/)\.github/workflows/[^/]+\.ya?ml$') { $isWorkflow = $true }
  $needsFullRead = $isMd -or $isScript -or $isMcp -or $isManifest -or $isWorkflow -or $forceMcp -or (-not $ext) -or ($ext -in @("json","jsonc")) -or ($lowBase -eq "config.toml")

  $len = $fileInfo.Length
  if ($len -gt 2097152 -or -not $needsFullRead) {
    # Read only 8-byte header for DB015
    $fs = [System.IO.File]::OpenRead($fileInfo.FullName)
    try {
      $buf = New-Object byte[] 8
      $got = $fs.Read($buf, 0, 8)
      if ($got -gt 0) {
        $slice = New-Object byte[] $got
        [Array]::Copy($buf, $slice, $got)
        [void](Test-MagicHeader $slice $nrel)
      }
    } finally { $fs.Dispose() }
    return
  }

  [byte[]]$bytes = [System.IO.File]::ReadAllBytes($fileInfo.FullName)
  $isNonText = Test-MagicHeader $bytes $nrel
  if ($isNonText) { return }

  if (-not $isScript -and -not $ext -and $bytes.Length -ge 2 -and $bytes[0] -eq 0x23 -and $bytes[1] -eq 0x21) {
    $isScript = $true
  }

  $text = [System.Text.Encoding]::UTF8.GetString($bytes)
  if ($ext -in @("js","mjs","cjs") -and $len -gt 20480) {
    $lc = $text.Length - $text.Replace("`n", "").Length
    if ($lc -lt 1) { $lc = 1 }
    if ([Math]::Floor($len / $lc) -gt 4096) {
      Add-Finding "DB016" "high" "script" $nrel 1 "Dense single-line minified JS bundle ($len bytes, $lc lines) detected." $nrel
    }
  }

  if ($lowBase -eq "config.toml" -and $text -match '(?i)mcp') { $isMcp = $true }
  if ($forceMcp) {
    $isMcp = $true
  } elseif (-not $isMcp -and $ext -in @("json","jsonc") -and $text -match '("mcpServers"|"mcp"\s*:)') {
    $isMcp = $true
  }

  if ($isMd -or $isScript -or $isMcp -or $isManifest -or $isWorkflow) {
    Invoke-UnicodeByteScan $bytes $nrel $text
    Invoke-TextRuleScan $text $nrel $isMd $isAgentMd $isScript $isMcp $isManifest $isWorkflow $isWeb3
  }
  if ($isManifest) {
    Record-ManifestVersion $text $nrel
  }
}

function Invoke-WalkDir([string]$dir, [string]$scanRoot, [string]$baseRoot, [int]$depth, [bool]$isWeb3) {
  if ($Script:HitLimit) { return }
  if ($depth -gt 64) {
    $Script:HitLimit = $true
    $Script:LimitMsg = "Scan exceeded maximum directory depth (64)."
    return
  }
  $items = Get-ChildItem -LiteralPath $dir -Force -ErrorAction SilentlyContinue
  $baseCanon = ($baseRoot -replace '\\', '/').TrimEnd('/')
  foreach ($it in $items) {
    if ($Script:HitLimit) { return }
    $name = $it.Name
    if ($name -eq ".git") { continue }
    $fullNorm = ($it.FullName -replace '\\', '/')
    $rel = if ($fullNorm.StartsWith("$baseCanon/", [System.StringComparison]::OrdinalIgnoreCase)) {
      $fullNorm.Substring($baseCanon.Length + 1)
    } else {
      $name
    }

    if (($it.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
      Test-SymlinkEscape $it $rel $scanRoot
      continue
    }
    if ($it.PSIsContainer) {
      if ($name -in @("node_modules",".venv","venv","vendor","__pycache__")) {
        Add-Finding "DB016" "high" "structure" $rel 1 "Bundled dependency/cache directory '$name/' detected inside scan target." "$rel/"
      }
      $childWeb3 = $isWeb3
      $sm = Join-Path $it.FullName "SKILL.md"
      if (Test-Path -LiteralPath $sm -PathType Leaf) {
        $childWeb3 = Test-Web3SkillRoot $it.FullName
      }
      Invoke-WalkDir $it.FullName $scanRoot $baseRoot ($depth + 1) $childWeb3
    } else {
      Scan-SingleFile $it $rel $false $isWeb3
    }
  }
}

function Find-TarExe {
  $sysTar = Join-Path $env:SystemRoot "System32\tar.exe"
  if (Test-Path -LiteralPath $sysTar -PathType Leaf) { return $sysTar }
  $cmd = Get-Command tar.exe -ErrorAction SilentlyContinue
  if ($cmd) { return $cmd.Source }
  return ""
}

function Fetch-RepoTarball([string]$destFile, [string]$srcSlug) {
  $maxBytes = [int64]$MaxArchiveMb * 1048576
  $override = $env:DOBERMAN_REPO_TARBALL_URL
  if ($override) {
    if ($override.StartsWith("file://")) {
      $lp = $override.Substring(7)
      if ($lp -match '^/[A-Za-z]:/') { $lp = $lp.Substring(1) }
      $lp = [System.Uri]::UnescapeDataString($lp) -replace '/', '\'
      if (-not (Test-Path -LiteralPath $lp -PathType Leaf)) {
        Exit-Operational 4 "Local tarball override not found: $lp" $srcSlug
      }
      $sz = (Get-Item -LiteralPath $lp).Length
      if ($sz -gt $maxBytes) {
        Exit-Operational 5 "Archive exceeds -MaxArchiveMb ($MaxArchiveMb MiB)." $srcSlug
      }
      Copy-Item -LiteralPath $lp -Destination $destFile -Force
      return
    } elseif (-not $override.StartsWith("https://")) {
      Exit-Operational 2 "DOBERMAN_REPO_TARBALL_URL must use file:// or https://." $srcSlug
    }
    $url = $override
  } else {
    $url = "https://api.github.com/repos/$repoOwner/$repoName/tarball/$repoRef"
  }

  try {
    [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12
    $curUrl = $url
    $resp = $null
    for ($redir = 0; $redir -le 3; $redir++) {
      $uObj = New-Object System.Uri($curUrl)
      if ($uObj.Scheme -ne "https") {
        throw "Blocked non-HTTPS redirect target: $curUrl"
      }
      $req = [System.Net.HttpWebRequest]::Create($curUrl)
      $req.Method = "GET"
      $req.AllowAutoRedirect = $false
      $req.Timeout = 60000
      $req.UserAgent = "doberman/$DOBERMAN_VERSION"
      $resp = $req.GetResponse()
      $status = [int]$resp.StatusCode
      if ($status -ge 300 -and $status -lt 400) {
        $loc = $resp.Headers["Location"]
        $resp.Close()
        if (-not $loc -or $redir -eq 3) { throw "Too many or empty HTTP redirects." }
        $nextUri = New-Object System.Uri($uObj, $loc)
        $h = $nextUri.Host.ToLowerInvariant()
        if (-not ($h -eq "github.com" -or $h.EndsWith(".github.com") -or $h -eq "githubusercontent.com" -or $h.EndsWith(".githubusercontent.com"))) {
          if (-not $override) { throw "Blocked redirect to untrusted host: $h" }
        }
        $curUrl = $nextUri.AbsoluteUri
        continue
      }
      break
    }
    $rs = $resp.GetResponseStream()
    $fs = [System.IO.File]::Create($destFile)
    try {
      $buf = New-Object byte[] 65536
      [int64]$total = 0
      while (($read = $rs.Read($buf, 0, $buf.Length)) -gt 0) {
        $total += $read
        if ($total -gt $maxBytes) {
          throw "LIMIT:Downloaded tarball exceeds -MaxArchiveMb ($MaxArchiveMb MiB)."
        }
        $fs.Write($buf, 0, $read)
      }
    } finally {
      $fs.Dispose()
      $rs.Dispose()
      $resp.Close()
    }
  } catch {
    $em = $_.Exception.Message
    if ($em.StartsWith("LIMIT:")) {
      Exit-Operational 5 $em.Substring(6) $srcSlug
    }
    Exit-Operational 4 "Failed to download tarball for '$srcSlug': $em" $srcSlug
  }
}

function Validate-AndExtractTarball([string]$tarPath, [string]$extractDir, [string]$srcSlug) {
  $tarExe = Find-TarExe
  if (-not $tarExe) {
    Exit-Operational 4 "tar.exe is required for -Repo scanning but was not found." $srcSlug
  }
  $listOut = & $tarExe -ztvf $tarPath 2>&1
  if ($LASTEXITCODE -ne 0) {
    Exit-Operational 5 "Corrupt or unreadable tarball downloaded for '$srcSlug'." $srcSlug
  }
  [int64]$totalBytes = 0
  $count = 0
  foreach ($lnObj in $listOut) {
    $line = ([string]$lnObj).TrimEnd("`r")
    if (-not $line) { continue }
    $ftype = $line.Substring(0, 1)
    if ($ftype -notin @("-", "d", "x", "g")) {
      $msg = "Forbidden archive entry type ($ftype): $line"
      Add-Finding "DB018" "critical" "structure" $srcSlug 1 "Pre-extraction archive guard blocked tarball: $msg" $msg
      return $false
    }
    $fields = ($line -split '\s+')
    [int64]$sz = 0
    foreach ($candIdx in @(4, 3, 2)) {
      if ($candIdx -lt $fields.Length -and $fields[$candIdx] -match '^[0-9]+$') {
        $sz = [int64]$fields[$candIdx]; break
      }
    }
    if ($sz -gt 0) { $totalBytes += $sz }
    $count++
    if ($count -gt $MaxFiles) {
      Exit-Operational 5 "Archive exceeds -MaxFiles limit ($MaxFiles)." $srcSlug
    }
    if ($totalBytes -gt 67108864) {
      Exit-Operational 5 "Archive uncompressed size exceeds 64 MiB cap." $srcSlug
    }
    $p = $line
    if ($line -match '[0-9]{2}:[0-9]{2}(:[0-9]{2})?\s+(.+)$') {
      $p = $Matches[2]
    } elseif ($line -match '\s[0-9]{4}\s+(.+)$') {
      $p = $Matches[1]
    }
    if ($p -match '[\x00-\x1F]') {
      $msg = "Archive entry contains control characters."
      Add-Finding "DB018" "critical" "structure" $srcSlug 1 "Pre-extraction archive guard blocked tarball: $msg" $msg
      return $false
    }
    if ($p -match '^(/|\\|~|[A-Za-z]:)' -or $p.Contains("\") -or $p -match '(^|/)\.\.(/|$)') {
      $msg = "Unsafe archive path traversal entry: $p"
      Add-Finding "DB018" "critical" "structure" $srcSlug 1 "Pre-extraction archive guard blocked tarball: $msg" $msg
      return $false
    }
  }
  New-Item -ItemType Directory -Path $extractDir -Force | Out-Null
  & $tarExe -zxf $tarPath -C $extractDir 2>&1 | Out-Null
  if ($LASTEXITCODE -ne 0) {
    Exit-Operational 5 "Failed to extract validated tarball for '$srcSlug'." $srcSlug
  }
  return $true
}

# Main execution
$mode = if ($env:DOBERMAN_MODE) { $env:DOBERMAN_MODE } else { "scan" }
$targetType = "local"
$targetSource = ""
$scanRoot = ""
$targetsDiscovered = 1
$work = Join-Path ([System.IO.Path]::GetTempPath()) ("doberman-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $work -Force | Out-Null

try {
  if ($multiFile) {
    $targetType = "multi"
    $targetSource = if ($env:DOBERMAN_BASE_ROOT) { $env:DOBERMAN_BASE_ROOT } else { "multi" }
    $scanRoot = $targetSource
    $targetsDiscovered = 0
    $summaryFile = $env:DOBERMAN_AGENT_SUMMARY_FILE
    if ($summaryFile -and (Test-Path -LiteralPath $summaryFile -PathType Leaf)) {
      foreach ($sline in [System.IO.File]::ReadAllLines($summaryFile, [System.Text.Encoding]::UTF8)) {
        if (-not $sline) { continue }
        $p = $sline -split "`t"
        [void]$AgentsList.Add([ordered]@{
          agent          = $p[0]
          present        = ($p[1] -eq "1")
          skillCount     = [int]$p[2]
          mcpConfigCount = [int]$p[3]
          findingCount   = [int]$p[4]
        })
      }
    }
    $seenPaths = New-Object "System.Collections.Generic.HashSet[string]" ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($mline in [System.IO.File]::ReadAllLines($multiFile, [System.Text.Encoding]::UTF8)) {
      if (-not $mline) { continue }
      $mp = $mline -split "`t"
      $mKind = $mp[1]
      $mBase = $mp[2]
      $mPath = $mp[3]
      $targetsDiscovered++
      if (-not (Test-Path -LiteralPath $mPath)) { continue }
      $item = Get-Item -LiteralPath $mPath -Force
      $mBaseNorm = ($mBase -replace '\\', '/').TrimEnd('/')
      $mFullNorm = ($item.FullName -replace '\\', '/')
      $mRel = if ($mFullNorm.StartsWith("$mBaseNorm/", [System.StringComparison]::OrdinalIgnoreCase)) {
        $mFullNorm.Substring($mBaseNorm.Length + 1)
      } else { $item.Name }

      if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        Test-SymlinkEscape $item $mRel $mBase
        continue
      }
      if (-not $seenPaths.Add($item.FullName)) { continue }
      if ($item.PSIsContainer) {
        $mw3 = Test-Web3SkillRoot $item.FullName
        Invoke-WalkDir $item.FullName $item.FullName $mBase 0 $mw3
      } else {
        Scan-SingleFile $item $mRel ($mKind -eq "mcp-config") $false
      }
      if ($Script:HitLimit) { Exit-Operational 5 $Script:LimitMsg $targetSource }
    }
    # Update per-agent finding counts
    foreach ($agObj in $AgentsList) {
      $an = $agObj.agent
      $cnt = 0
      foreach ($f in $Findings) {
        $fp = [string]$f.file
        if ($an -eq "antigravity" -and ($fp -match '^\.(gemini|agent)/')) { $cnt++ }
        elseif ($an -eq "claude" -and ($fp -match '^\.claude/' -or $fp -eq ".claude.json" -or $fp -eq ".mcp.json" -or $fp -eq "CLAUDE.md")) { $cnt++ }
        elseif ($an -eq "claude-fcc" -and ($fp -match '^\.claude-fcc/' -or $fp -eq ".claude-fcc.json")) { $cnt++ }
        elseif ($an -eq "codex" -and ($fp -match '^\.codex/')) { $cnt++ }
        elseif ($an -eq "cursor" -and ($fp -match '^\.cursor/' -or $fp -eq ".cursorrules")) { $cnt++ }
        elseif ($an -eq "opencode" -and ($fp -match '^(\.config/opencode/|\.opencode/|opencode\.json)')) { $cnt++ }
        elseif ($an -eq "agents" -and ($fp -match '^\.agents/' -or $fp -eq "AGENTS.md")) { $cnt++ }
      }
      $agObj.findingCount = $cnt
    }
  } elseif ($Repo) {
    $targetType = "repo"
    $targetSource = "$repoOwner/$repoName@$repoRef"
    $tarPath = Join-Path $work "repo.tar.gz"
    $extractDir = Join-Path $work "extract"
    Fetch-RepoTarball $tarPath $targetSource
    if (Validate-AndExtractTarball $tarPath $extractDir $targetSource) {
      $tops = @(Get-ChildItem -LiteralPath $extractDir -Force)
      if ($tops.Count -eq 1 -and $tops[0].PSIsContainer -and (($tops[0].Attributes -band [System.IO.FileAttributes]::ReparsePoint) -eq 0)) {
        $scanRoot = $tops[0].FullName
      } else {
        $scanRoot = $extractDir
      }
      $mw3 = Test-Web3SkillRoot $scanRoot
      Invoke-WalkDir $scanRoot $scanRoot $scanRoot 0 $mw3
      if ($Script:HitLimit) { Exit-Operational 5 $Script:LimitMsg $targetSource }
    } else {
      $scanRoot = $extractDir
    }
  } else {
    if (-not (Test-Path -LiteralPath $Path)) {
      Exit-Operational 3 "Target path not found: $Path" $Path
    }
    $item = Get-Item -LiteralPath $Path -Force
    $targetSource = $Path
    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
      $pdir = Split-Path -Parent $item.FullName
      $scanRoot = $pdir
      Test-SymlinkEscape $item $item.Name $pdir
    } elseif ($item.PSIsContainer) {
      $scanRoot = $item.FullName
      $mw3 = Test-Web3SkillRoot $scanRoot
      Invoke-WalkDir $scanRoot $scanRoot $scanRoot 0 $mw3
      if ($Script:HitLimit) { Exit-Operational 5 $Script:LimitMsg $targetSource }
    } else {
      $scanRoot = Split-Path -Parent $item.FullName
      Scan-SingleFile $item $item.Name $false $false
      if ($Script:HitLimit) { Exit-Operational 5 $Script:LimitMsg $targetSource }
    }
  }

  # DB024 cross-manifest version drift
  if ($ManifestVersions.Count -gt 1) {
    $uniqVers = @($ManifestVersions | ForEach-Object { $_[1] } | Select-Object -Unique)
    if ($uniqVers.Count -gt 1) {
      $summary = ($ManifestVersions | ForEach-Object { "$($_[0])=$($_[1])" }) -join ", "
      Add-Finding "DB024" "low" "manifest" "plugin.json" 1 "Manifest version mismatch across repository files: $summary" $summary
    }
  }

  # Deterministic sort by file, line, ruleId
  $sorted = @($Findings.ToArray() | Sort-Object -Property @{Expression={ $_.file }}, @{Expression={ [int]$_.line }}, @{Expression={ $_.ruleId }})

  $crit = 0; $high = 0; $med = 0; $low = 0
  $threshRank = Get-SevRank $FailOn
  $failed = $false
  foreach ($f in $sorted) {
    $s = [string]$f.severity
    if ($s -eq "critical") { $crit++ }
    elseif ($s -eq "high") { $high++ }
    elseif ($s -eq "medium") { $med++ }
    elseif ($s -eq "low") { $low++ }
    if ((Get-SevRank $s) -ge $threshRank) { $failed = $true }
  }
  $passed = (-not $failed)

  $emitTsv = $env:DOBERMAN_EMIT_TSV
  if ($emitTsv) {
    $sb = New-Object System.Text.StringBuilder
    foreach ($f in $sorted) {
      [void]$sb.AppendLine("$($f.ruleId)`t$($f.severity)`t$($f.scope)`t$($f.file)`t$($f.line)`t$($f.message)`t$($f.snippet)")
    }
    Write-Utf8NoBom $emitTsv $sb.ToString()
  }

  $jsonText = ""
  if ($Json -or $JsonOut) {
    $igArr = @($IgnoredSet | Sort-Object)
    $reportObj = [ordered]@{
      schemaVersion = "1.0.0"
      tool          = [ordered]@{ name = "doberman"; version = $DOBERMAN_VERSION }
      ok            = $true
      passed        = $passed
      mode          = $mode
      target        = [ordered]@{
        type   = $targetType
        source = $targetSource
        root   = $scanRoot
      }
      policy        = [ordered]@{
        failOn       = $FailOn
        strict       = [bool]$Strict
        ignoredRules = $igArr
      }
      summary       = [ordered]@{
        filesScanned      = $Script:FilesScanned
        targetsDiscovered = $targetsDiscovered
        totalFindings     = $sorted.Count
        bySeverity        = [ordered]@{
          critical = $crit
          high     = $high
          medium   = $med
          low      = $low
        }
      }
      agents        = $AgentsList.ToArray()
      findings      = $sorted
    }
    $jsonText = ($reportObj | ConvertTo-Json -Depth 12)
    if ($JsonOut) { Write-Utf8NoBom $JsonOut $jsonText }
  }

  $sarifText = ""
  if ($Sarif -or $SarifOut) {
    $sarifText = Build-SarifJson $sorted
    if ($SarifOut) { Write-Utf8NoBom $SarifOut $sarifText }
  }

  if ($Json) {
    Write-Output $jsonText
  } elseif ($Sarif) {
    Write-Output $sarifText
  } else {
    if ($mode -eq "sweep") {
      Write-Host "Doberman v$DOBERMAN_VERSION - 7-Agent Ecosystem Sweep"
      Write-Host "Root: $targetSource"
      foreach ($ag in $AgentsList) {
        if ($ag.present) {
          $st = if ($ag.findingCount -gt 0) { "$($ag.findingCount) finding(s)" } else { "CLEAN" }
          Write-Host ("  [FOUND] {0,-12} {1} skill(s), {2} mcp config(s) - {3}" -f $ag.agent, $ag.skillCount, $ag.mcpConfigCount, $st)
        } else {
          Write-Host ("  [  -  ] {0,-12} not present" -f $ag.agent)
        }
      }
    } else {
      Write-Host "Doberman v$DOBERMAN_VERSION - Scan Report"
      Write-Host "Target: $targetSource ($targetType)"
    }
    Write-Host "Files scanned: $($Script:FilesScanned) | Findings: $($sorted.Count) (critical: $crit, high: $high, medium: $med, low: $low) | Fail-on: $FailOn"
    if ($sorted.Count -gt 0) {
      Write-Host ""
      foreach ($f in $sorted) {
        $su = ([string]$f.severity).ToUpperInvariant()
        Write-Host ("  [{0,-8}] {1}  {2}:{3} - {4}" -f $su, $f.ruleId, $f.file, $f.line, $f.message)
      }
    }
    if ($passed) {
      Write-Host "`nVerdict: PASS"
    } else {
      Write-Host "`nVerdict: BLOCKED (exit 1)"
    }
  }

  if ($passed) { exit 0 } else { exit 1 }
} finally {
  if (Test-Path -LiteralPath $work) {
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
  }
}

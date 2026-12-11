param(
  [string]$Profile = 'aegis-stage',
  [string]$Source = 'C:\dev\dsh-aegis',
  [switch]$Check
)
$ErrorActionPreference = 'Stop'
$sourcePkg = Join-Path $Source 'package.json'
if (-not (Test-Path $sourcePkg)) { throw "source package.json missing: $Source" }
$sourceReal = (Resolve-Path $Source).Path
$profileDir = Join-Path $env:USERPROFILE ".dsh\profiles\$Profile"
$profilePkg = Join-Path $profileDir 'package.json'
if (-not (Test-Path $profilePkg)) { throw "profile not found: $profileDir" }
$target = Join-Path $profileDir 'node_modules\dsh-aegis'
$pkg = Get-Content $sourcePkg -Raw | ConvertFrom-Json
Write-Host "source : $sourceReal (dsh-aegis $($pkg.version))"
Write-Host "profile: $profileDir"

if (Test-Path $target) {
  $item = Get-Item $target -Force
  $targets = @($item.Target)
  if ($item.LinkType -eq 'Junction') {
    if ($targets -contains $sourceReal) {
      Write-Host "OK: junction already points at source"
      if ($Check) { exit 0 }
      exit 0
    }
    throw "junction points elsewhere: $target -> $($targets -join ', ')"
  }
  throw "target exists and is not a junction: $target (refusing to overwrite)"
}

if ($Check) {
  Write-Host "CHECK: would create junction $target -> $sourceReal"
  exit 0
}

New-Item -ItemType Directory -Force -Path (Split-Path $target) | Out-Null
New-Item -ItemType Junction -Path $target -Target $sourceReal | Out-Null
Write-Host "linked: $target -> $sourceReal"
Write-Host "next  : dsh --profile $Profile --no-open --port 0"

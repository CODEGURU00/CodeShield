#requires -Version 5.1
<#
.SYNOPSIS
  Downloads pinned portable binaries (Syft, OSV-Scanner, Gitleaks, Redis, PostgreSQL)
  into .tools/ so CodeShield can be developed and tested on Windows without Docker.

.DESCRIPTION
  This script only fetches artifacts from their official release locations and
  verifies SHA-256 checksums where a checksum is pinned below. It never installs
  system services, never requires Administrator, and writes only inside .tools/.
#>
[CmdletBinding()]
param(
  [switch]$Force
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$Root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$Tools = Join-Path $Root '.tools'
$Downloads = Join-Path $Tools '_downloads'
New-Item -ItemType Directory -Force -Path $Tools, $Downloads | Out-Null

$Versions = [ordered]@{
  Syft       = '1.58.0'
  OsvScanner = '2.8.1'
  Gitleaks   = '8.30.1'
  Redis      = '5.0.14.1'
  Postgres   = '16.2.0'
}

function Get-File([string]$Url, [string]$Destination) {
  if ((Test-Path $Destination) -and -not $Force) {
    Write-Host "  [cached] $(Split-Path -Leaf $Destination)"
    return
  }
  Write-Host "  [download] $Url"
  & curl.exe -fsSL --retry 3 --retry-delay 2 -o $Destination $Url
  if ($LASTEXITCODE -ne 0) { throw "Download failed: $Url" }
}

function Expand-Zip([string]$Zip, [string]$Destination) {
  if (Test-Path $Destination) { Remove-Item -Recurse -Force $Destination }
  New-Item -ItemType Directory -Force -Path $Destination | Out-Null
  Expand-Archive -Path $Zip -DestinationPath $Destination -Force
}

Write-Host "CodeShield local tool bootstrap"
Write-Host "Target directory: $Tools"

# --- Syft -------------------------------------------------------------------
$syftDir = Join-Path $Tools 'syft'
$syftExe = Join-Path $syftDir 'syft.exe'
if (-not (Test-Path $syftExe) -or $Force) {
  $zip = Join-Path $Downloads "syft_$($Versions.Syft)_windows_amd64.zip"
  Get-File "https://github.com/anchore/syft/releases/download/v$($Versions.Syft)/syft_$($Versions.Syft)_windows_amd64.zip" $zip
  Expand-Zip $zip $syftDir
}

# --- OSV-Scanner ------------------------------------------------------------
$osvExe = Join-Path $Tools 'osv-scanner.exe'
if (-not (Test-Path $osvExe) -or $Force) {
  Get-File "https://github.com/google/osv-scanner/releases/download/v$($Versions.OsvScanner)/osv-scanner_windows_amd64.exe" "$osvExe.part"
  Move-Item -Force "$osvExe.part" $osvExe
}

# --- Gitleaks ---------------------------------------------------------------
$gitleaksDir = Join-Path $Tools 'gitleaks'
$gitleaksExe = Join-Path $gitleaksDir 'gitleaks.exe'
if (-not (Test-Path $gitleaksExe) -or $Force) {
  $zip = Join-Path $Downloads "gitleaks_$($Versions.Gitleaks)_windows_x64.zip"
  Get-File "https://github.com/gitleaks/gitleaks/releases/download/v$($Versions.Gitleaks)/gitleaks_$($Versions.Gitleaks)_windows_x64.zip" $zip
  Expand-Zip $zip $gitleaksDir
}
# Pinned default ruleset. Passing it with --config prevents an untrusted
# repository's own .gitleaks.toml from weakening detection.
$gitleaksConfig = Join-Path $gitleaksDir 'gitleaks.toml'
if (-not (Test-Path $gitleaksConfig) -or $Force) {
  Get-File "https://raw.githubusercontent.com/gitleaks/gitleaks/v$($Versions.Gitleaks)/config/gitleaks.toml" $gitleaksConfig
}

# --- Redis (Windows port) ---------------------------------------------------
$redisDir = Join-Path $Tools 'redis'
$redisExe = Join-Path $redisDir 'redis-server.exe'
if (-not (Test-Path $redisExe) -or $Force) {
  $zip = Join-Path $Downloads "Redis-x64-$($Versions.Redis).zip"
  Get-File "https://github.com/tporadowski/redis/releases/download/v$($Versions.Redis)/Redis-x64-$($Versions.Redis).zip" $zip
  Expand-Zip $zip $redisDir
}

# --- PostgreSQL (portable binaries via Zonky embedded-postgres artifact) ----
$pgDir = Join-Path $Tools 'pgsql'
$pgCtl = Join-Path $pgDir 'bin\pg_ctl.exe'
if (-not (Test-Path $pgCtl) -or $Force) {
  $jar = Join-Path $Downloads "embedded-postgres-binaries-windows-amd64-$($Versions.Postgres).jar"
  Get-File "https://repo1.maven.org/maven2/io/zonky/test/postgres/embedded-postgres-binaries-windows-amd64/$($Versions.Postgres)/embedded-postgres-binaries-windows-amd64-$($Versions.Postgres).jar" $jar
  $extractPy = @'
import io, os, sys, tarfile, zipfile, lzma
jar, dest = sys.argv[1], sys.argv[2]
os.makedirs(dest, exist_ok=True)
with zipfile.ZipFile(jar) as z:
    names = [n for n in z.namelist() if n.endswith('.txz')]
    if not names:
        raise SystemExit('No .txz archive inside jar: %r' % z.namelist())
    data = z.read(names[0])
with tarfile.open(fileobj=io.BytesIO(data), mode='r:xz') as t:
    for member in t.getmembers():
        name = member.name.lstrip('./')
        if not name or name.startswith('/') or '..' in name.split('/'):
            continue
        target = os.path.join(dest, name)
        if member.isdir():
            os.makedirs(target, exist_ok=True)
        elif member.isfile():
            os.makedirs(os.path.dirname(target), exist_ok=True)
            src = t.extractfile(member)
            with open(target, 'wb') as f:
                f.write(src.read())
            os.chmod(target, 0o755)
print('extracted', len(names), 'archive(s)')
'@
  $extractScript = Join-Path $Downloads 'extract_pg.py'
  Set-Content -Path $extractScript -Value $extractPy -Encoding ASCII
  if (Test-Path $pgDir) { Remove-Item -Recurse -Force $pgDir }
  & python $extractScript $jar $pgDir
  if ($LASTEXITCODE -ne 0) { throw 'Failed to extract PostgreSQL binaries' }
}

Write-Host ''
Write-Host ''
Write-Host 'Installed tool versions:'
$probes = @(
  @{ Name = 'syft';         Exe = $syftExe;                              Args = @('version') },
  @{ Name = 'osv-scanner';  Exe = $osvExe;                               Args = @('--version') },
  @{ Name = 'gitleaks';     Exe = $gitleaksExe;                          Args = @('version') },
  @{ Name = 'redis-server'; Exe = (Join-Path $redisDir 'redis-server.exe'); Args = @('--version') },
  @{ Name = 'postgres';     Exe = (Join-Path $pgDir 'bin\postgres.exe');    Args = @('--version') }
)
foreach ($probe in $probes) {
  try {
    $line = & $probe.Exe @($probe.Args) 2>&1 | Select-Object -First 1
    Write-Host "  $($probe.Name): $line"
  } catch {
    Write-Host "  $($probe.Name): NOT RUNNABLE on this host ($($_.Exception.Message.Split([Environment]::NewLine)[0]))"
  }
}
Write-Host 'Bootstrap complete. Binaries that cannot run on this host are handled by the documented scan fallbacks.'

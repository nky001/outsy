#Requires -Version 5.1
<#
.SYNOPSIS
  Install the Outsy Linux node (daemon, helper, CLI) into its own WSL2 distribution.

.DESCRIPTION
  Outsy's daemon and helper use Linux networking (namespaces, nftables, TUN), so on Windows
  they run inside a dedicated WSL2 distribution. This script creates that distribution; it never
  modifies, replaces or unregisters any other distribution. Uninstall only removes a distribution
  that carries the marker file /etc/outsy-managed written by this script.

.EXAMPLE
  .\install-wsl.ps1 -Release .\outsy-0.1.0-x86_64.tar.gz -Sha256 <hash>
  .\install-wsl.ps1 -Release https://example.org/outsy-0.1.0-x86_64.tar.gz -Sha256 <hash> -Upgrade
  .\install-wsl.ps1 -Uninstall
#>
[CmdletBinding()]
param(
    # Linux release tarball built by packaging/build-release.sh: a path or an https URL.
    [string]$Release,
    # SHA-256 of the tarball (required: nothing is installed unverified).
    [string]$Sha256,
    [string]$DistroName = 'outsy',
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA 'Outsy\wsl'),
    # Rootfs the dedicated distribution is created from.
    [string]$BaseDistro = 'Ubuntu-24.04',
    # Install a new release into an existing Outsy distribution (state is kept).
    [switch]$Upgrade,
    # Remove the dedicated distribution (and its state). Needs the marker file.
    [switch]$Uninstall
)

$ErrorActionPreference = 'Stop'

function Fail([string]$m) { Write-Error "outsy-install: $m"; exit 1 }

function Get-Distros {
    # wsl.exe prints UTF-16; strip NULs so comparisons work.
    @(& wsl.exe -l -q 2>$null | ForEach-Object { ($_ -replace "`0", '').Trim() } | Where-Object { $_ })
}

function Invoke-InDistro([string]$Name, [string]$Script) {
    & wsl.exe -d $Name -u root -- bash -c $Script
    if ($LASTEXITCODE -ne 0) { Fail "command failed inside '$Name': $Script" }
}

if (-not (Get-Command wsl.exe -ErrorAction SilentlyContinue)) {
    Fail "WSL is not installed. Run 'wsl --install --no-distribution' in an elevated shell, reboot, then retry."
}
$exists = (Get-Distros) -contains $DistroName

if ($Uninstall) {
    if (-not $exists) { Write-Host "No distribution named '$DistroName'; nothing to do."; exit 0 }
    & wsl.exe -d $DistroName -u root -- test -f /etc/outsy-managed
    if ($LASTEXITCODE -ne 0) {
        Fail "'$DistroName' has no /etc/outsy-managed marker, so it was not created by this installer. Refusing to remove it."
    }
    & wsl.exe --unregister $DistroName
    Write-Host "Removed distribution '$DistroName'. Other distributions were not touched."
    exit 0
}

if (-not $Release) { Fail 'pass -Release <tarball path or URL>' }
if (-not $Sha256) { Fail 'pass -Sha256 <hash of the tarball>: nothing is installed unverified' }
if ($exists -and -not $Upgrade) {
    Fail "a distribution named '$DistroName' already exists. Use -Upgrade to install a new release into it, or choose another -DistroName."
}
if (-not $exists -and $Upgrade) { Fail "-Upgrade given but '$DistroName' does not exist." }

# Fetch and verify the release before touching WSL.
$tmp = Join-Path ([IO.Path]::GetTempPath()) ("outsy-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    $tar = Join-Path $tmp 'outsy-release.tar.gz'
    if ($Release -match '^https://') {
        Invoke-WebRequest -Uri $Release -OutFile $tar -UseBasicParsing
    } elseif ($Release -match '^[a-z]+://') {
        Fail 'only https:// URLs are accepted'
    } else {
        Copy-Item -LiteralPath $Release -Destination $tar
    }
    $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $tar).Hash.ToLowerInvariant()
    if ($actual -ne $Sha256.Trim().ToLowerInvariant()) {
        Fail "checksum mismatch: expected $Sha256, got $actual"
    }

    if (-not $exists) {
        & wsl.exe --version *> $null
        if ($LASTEXITCODE -ne 0) { Fail "this WSL is too old for 'wsl --install --name'. Run 'wsl --update'." }
        New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
        Write-Host "Creating distribution '$DistroName' from $BaseDistro in $InstallDir ..."
        & wsl.exe --install -d $BaseDistro --name $DistroName --location $InstallDir --no-launch
        if ($LASTEXITCODE -ne 0) { Fail 'could not create the distribution' }
        # systemd runs the daemon and helper units; the marker authorizes -Uninstall.
        Invoke-InDistro $DistroName "printf '[boot]\nsystemd=true\n' > /etc/wsl.conf && touch /etc/outsy-managed"
        & wsl.exe --terminate $DistroName
    }

    $wslTar = (& wsl.exe -d $DistroName -u root -- wslpath -a $tar).Trim()
    Invoke-InDistro $DistroName @"
set -eu
rm -rf /root/outsy-release && mkdir -p /root/outsy-release
tar -xzf '$wslTar' -C /root/outsy-release
d=`$(ls -d /root/outsy-release/outsy-* | head -1)
cd "`$d" && ./install.sh install .
"@
    Write-Host ''
    Write-Host "Outsy is installed in the '$DistroName' distribution."
    Write-Host "Run Linux-side commands with:  outsy-wsl status"
    Write-Host "Create the node config inside it:  wsl -d $DistroName -u root -- nano /etc/outsy/node.toml"
} finally {
    Remove-Item -Recurse -Force -LiteralPath $tmp -ErrorAction SilentlyContinue
}

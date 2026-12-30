#Requires -Version 5.1
<#
.SYNOPSIS
    Installs or uninstalls postie on Windows (zero-admin user install to %LOCALAPPDATA%\Programs\postie).
.PARAMETER Version
    Specific release version to install (e.g. "0.2.0"). Defaults to the latest GitHub Release.
.PARAMETER InstallDir
    Target directory for postie.exe. Defaults to "$env:LOCALAPPDATA\Programs\postie".
.PARAMETER LocalBinary
    Path to a local postie.exe binary (skips download; useful for offline or local builds).
.PARAMETER Uninstall
    Removes postie.exe and cleans InstallDir from the user PATH.
.EXAMPLE
    irm https://raw.githubusercontent.com/gtfostudios/postie/main/packaging/windows/install.ps1 | iex
.EXAMPLE
    .\install.ps1 -Version 0.2.0
.EXAMPLE
    .\install.ps1 -Uninstall
#>
[CmdletBinding()]
param(
    [string]$Version = "latest",
    [string]$InstallDir = (Join-Path $env:LOCALAPPDATA "Programs\postie"),
    [string]$LocalBinary = "",
    [switch]$Uninstall
)

$ErrorActionPreference = "Stop"
$Repo = "gtfostudios/postie"

function Remove-FromUserPath([string]$Dir) {
    $norm = $Dir.TrimEnd('\')
    $current = [Environment]::GetEnvironmentVariable("Path", "User")
    if ([string]::IsNullOrEmpty($current)) { return }
    $parts = $current -split ';' | Where-Object {
        $_.Trim() -ne '' -and $_.Trim().TrimEnd('\') -ine $norm
    }
    [Environment]::SetEnvironmentVariable("Path", ($parts -join ';'), "User")
}

function Add-ToUserPath([string]$Dir) {
    $norm = $Dir.TrimEnd('\')
    $current = [Environment]::GetEnvironmentVariable("Path", "User")
    $parts = @()
    if (-not [string]::IsNullOrEmpty($current)) {
        $parts = @($current -split ';' | Where-Object { $_.Trim() -ne '' })
    }
    $exists = $parts | Where-Object { $_.Trim().TrimEnd('\') -ieq $norm }
    if (-not $exists) {
        $updated = ($parts + $norm) -join ';'
        [Environment]::SetEnvironmentVariable("Path", $updated, "User")
    }
    if (($env:Path -split ';') -notcontains $norm) {
        $env:Path = "$env:Path;$norm"
    }
}

if ($Uninstall) {
    $exe = Join-Path $InstallDir "postie.exe"
    if (Test-Path $exe) {
        Remove-Item -Force $exe
        Write-Host "Removed $exe"
    }
    if ((Test-Path $InstallDir) -and ((Get-ChildItem -Force $InstallDir).Count -eq 0)) {
        Remove-Item -Force $InstallDir
    }
    Remove-FromUserPath $InstallDir
    Write-Host "postie uninstalled and removed from user PATH."
    exit 0
}

New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
$destExe = Join-Path $InstallDir "postie.exe"

if (-not [string]::IsNullOrEmpty($LocalBinary)) {
    if (-not (Test-Path $LocalBinary)) {
        throw "Local binary not found: $LocalBinary"
    }
    Copy-Item -Force $LocalBinary $destExe
    Write-Host "Installed local binary to $destExe"
} else {
    $tag = if ($Version -eq "latest") {
        $rel = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers @{ "User-Agent" = "postie-installer" }
        $rel.tag_name
    } else {
        if ($Version.StartsWith("v")) { $Version } else { "v$Version" }
    }
    $verNum = $tag.TrimStart('v')
    $zipName = "postie-$verNum-x86_64-windows.zip"
    $baseUrl = "https://github.com/$Repo/releases/download/$tag"
    $tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("postie-install-" + [System.Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null
    try {
        $zipPath = Join-Path $tmpDir $zipName
        $sumsPath = Join-Path $tmpDir "SHA256SUMS"
        Write-Host "Downloading $zipName ($tag)..."
        Invoke-WebRequest -Uri "$baseUrl/$zipName" -OutFile $zipPath -UseBasicParsing
        Invoke-WebRequest -Uri "$baseUrl/SHA256SUMS" -OutFile $sumsPath -UseBasicParsing

        $expectedLine = Get-Content $sumsPath | Where-Object { $_ -match ("\s+" + [regex]::Escape($zipName) + "$") } | Select-Object -First 1
        if (-not $expectedLine) {
            throw "Checksum entry for $zipName not found in SHA256SUMS"
        }
        $expectedHash = ($expectedLine -split '\s+')[0].ToLowerInvariant()
        $actualHash = (Get-FileHash -Algorithm SHA256 -Path $zipPath).Hash.ToLowerInvariant()
        if ($actualHash -ne $expectedHash) {
            throw "SHA-256 mismatch for $zipName (expected $expectedHash, got $actualHash)"
        }
        Write-Host "Verified SHA-256: $actualHash"

        Expand-Archive -Path $zipPath -DestinationPath $tmpDir -Force
        $extracted = Join-Path $tmpDir "postie.exe"
        if (-not (Test-Path $extracted)) {
            throw "postie.exe not found inside $zipName"
        }
        Copy-Item -Force $extracted $destExe
    } finally {
        Remove-Item -Recurse -Force $tmpDir -ErrorAction SilentlyContinue
    }
}

Add-ToUserPath $InstallDir
Write-Host "Installed: $(& $destExe -V)"
Write-Host "Added $InstallDir to user PATH. Open a new terminal to run 'postie'."

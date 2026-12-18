<#
.SYNOPSIS
    Builds the release binary of Certify Decoder and compiles the Windows Inno Setup installer.
.PARAMETER Version
    Optional version override (e.g. "0.2.0"). Defaults to the version in Cargo.toml.
.PARAMETER SkipCargoBuild
    Skip running `cargo build --release` and package the existing target\release\certify-decoder.exe.
.PARAMETER OutputDir
    Directory where the compiled installer EXE will be written (defaults to target\installer).
.PARAMETER IsccPath
    Optional explicit path to Inno Setup's ISCC.exe.
.PARAMETER CreatePortableZip
    Also generate a portable ZIP archive containing certify-decoder.exe, LICENSE, and README.md.
#>
[CmdletBinding()]
param(
    [string]$Version = "",
    [switch]$SkipCargoBuild,
    [string]$OutputDir = "",
    [string]$IsccPath = "",
    [switch]$CreatePortableZip
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$CargoToml = Join-Path $RepoRoot "Cargo.toml"

if ($Version) {
    $AppVersion = $Version.Trim().TrimStart('v', 'V')
} else {
    $VersionLine = Select-String -Path $CargoToml -Pattern '^\s*version\s*=\s*"([^"]+)"' | Select-Object -First 1
    if (-not $VersionLine) {
        throw "Could not determine package version from $CargoToml"
    }
    $AppVersion = $VersionLine.Matches[0].Groups[1].Value
}

# Locate ISCC.exe
if (-not $IsccPath) {
    $cmd = Get-Command "ISCC.exe" -ErrorAction SilentlyContinue
    if ($cmd) {
        $IsccPath = $cmd.Source
    } else {
        $candidates = @(
            "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
            "$env:ProgramFiles\Inno Setup 6\ISCC.exe",
            "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe"
        )
        $IsccPath = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
    }
}

if (-not $IsccPath -or -not (Test-Path $IsccPath)) {
    throw "Inno Setup 6 (ISCC.exe) was not found. Install Inno Setup 6 or pass -IsccPath."
}

if (-not $SkipCargoBuild) {
    Write-Host "Building Certify Decoder v$AppVersion (release)..." -ForegroundColor Cyan
    Push-Location $RepoRoot
    $prevVer = $env:CERTIFY_APP_VERSION
    try {
        $env:CERTIFY_APP_VERSION = $AppVersion
        & cargo build --release --locked
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build --release failed with exit code $LASTEXITCODE"
        }
    } finally {
        if ($null -eq $prevVer) {
            Remove-Item Env:\CERTIFY_APP_VERSION -ErrorAction SilentlyContinue
        } else {
            $env:CERTIFY_APP_VERSION = $prevVer
        }
        Pop-Location
    }
}

$ExePath = Join-Path $RepoRoot "target\release\certify-decoder.exe"
if (-not (Test-Path $ExePath)) {
    throw "Release binary not found at $ExePath"
}

if (-not $OutputDir) {
    $OutputDir = Join-Path $RepoRoot "target\installer"
}
New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
$ResolvedOut = (Resolve-Path $OutputDir).Path

$IssFile = Join-Path $PSScriptRoot "certify-decoder.iss"
Write-Host "Compiling Windows installer with $IsccPath..." -ForegroundColor Cyan
& $IsccPath `
    "/DMyAppVersion=$AppVersion" `
    "/DMyExePath=$ExePath" `
    "/DMyOutputDir=$ResolvedOut" `
    $IssFile

if ($LASTEXITCODE -ne 0) {
    throw "ISCC.exe failed with exit code $LASTEXITCODE"
}

$SetupExe = Join-Path $ResolvedOut "CertifyDecoderSetup-$AppVersion-x64.exe"
Write-Host "Installer created: $SetupExe" -ForegroundColor Green

if ($CreatePortableZip) {
    $ZipPath = Join-Path $ResolvedOut "certify-decoder-$AppVersion-windows-x64.zip"
    if (Test-Path $ZipPath) {
        Remove-Item -Force $ZipPath
    }
    Compress-Archive -Path @(
        $ExePath,
        (Join-Path $RepoRoot "LICENSE"),
        (Join-Path $RepoRoot "README.md")
    ) -DestinationPath $ZipPath
    Write-Host "Portable ZIP created: $ZipPath" -ForegroundColor Green
}

<#
.SYNOPSIS
    Builds the release binary of Certify Decoder and compiles the Windows Inno Setup installer.
.PARAMETER SkipCargoBuild
    Skip running `cargo build --release` and package the existing target\release\certify-decoder.exe.
.PARAMETER OutputDir
    Directory where the compiled installer EXE will be written (defaults to target\installer).
.PARAMETER IsccPath
    Optional explicit path to Inno Setup's ISCC.exe.
#>
[CmdletBinding()]
param(
    [switch]$SkipCargoBuild,
    [string]$OutputDir = "",
    [string]$IsccPath = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$CargoToml = Join-Path $RepoRoot "Cargo.toml"

# Read version from Cargo.toml
$VersionLine = Select-String -Path $CargoToml -Pattern '^\s*version\s*=\s*"([^"]+)"' | Select-Object -First 1
if (-not $VersionLine) {
    throw "Could not determine package version from $CargoToml"
}
$AppVersion = $VersionLine.Matches[0].Groups[1].Value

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
    try {
        & cargo build --release
        if ($LASTEXITCODE -ne 0) {
            throw "cargo build --release failed with exit code $LASTEXITCODE"
        }
    } finally {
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

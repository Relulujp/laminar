#Requires -Version 5.1
<#
.SYNOPSIS
  Relulu.jp Laminar v1.0 — 1-command Windows release builder, zero-scatter ZIP packager & Defender verifier.
  Builds `start.exe` (both Tauri v2 Desktop GUI and lightweight single-file edition),
  preserves PE symbol/unwind structure (`strip = "none"`), runs Windows Defender
  pre-ship verification (`MpCmdRun.exe -Scan -ScanType 3`), and packages single-root-folder
  portable ZIP archives (`Laminar/start.exe`) that never scatter files or internal folders on extraction.
#>
[CmdletBinding()]
param(
    [switch]$CliOnly,
    [switch]$SkipTests,
    [switch]$SkipDefenderScan
)

$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem
$RepoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $RepoRoot

function Invoke-DefenderFileScan {
    param([Parameter(Mandatory = $true)][string]$FilePath)
    if ($SkipDefenderScan) {
        return
    }
    $MpCmdCandidates = @(
        (Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe'),
        'C:\Program Files\Windows Defender\MpCmdRun.exe'
    )
    $MpCmd = $MpCmdCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
    if ($null -eq $MpCmd) {
        Write-Host "  [Defender] MpCmdRun.exe not found on host; skipping local scan for $FilePath"
        return
    }
    $Resolved = (Resolve-Path $FilePath).Path
    & $MpCmd -Scan -ScanType 3 -File $Resolved -DisableRemediation
    if ($LASTEXITCODE -ne 0) {
        throw "Windows Defender custom scan flagged or failed (exit $LASTEXITCODE) on $Resolved"
    }
    Write-Host "  [Defender] Clean (0 detections): $Resolved"
}

function New-ZeroScatterReleaseZip {
    param(
        [Parameter(Mandatory = $true)][string]$StartExeSource,
        [Parameter(Mandatory = $true)][string]$ZipDestination,
        [Parameter(Mandatory = $true)][string]$EditionLabel,
        [switch]$IncludeCliUsage
    )
    $StageParent = Join-Path ([System.IO.Path]::GetTempPath()) ("cpo_pkg_" + [System.Guid]::NewGuid().ToString('N'))
    $RootFolderName = 'Laminar'
    $PackageDir = Join-Path $StageParent $RootFolderName
    New-Item -ItemType Directory -Force -Path $PackageDir | Out-Null

    try {
        Copy-Item -Path $StartExeSource -Destination (Join-Path $PackageDir 'start.exe') -Force
        if (Test-Path (Join-Path $RepoRoot 'LICENSE')) {
            Copy-Item -Path (Join-Path $RepoRoot 'LICENSE') -Destination (Join-Path $PackageDir 'LICENSE') -Force
        }
        $ReadmeLines = if ($IncludeCliUsage) {
            @(
                "Laminar v1.0.0 ($EditionLabel) - Relulu.jp",
                "",
                "start.exe を起動すると対話メニューが開きます。",
                "  .\start.exe quick   UAC なしで一時ファイル整理と重い標準設定オフを実行",
                "  .\start.exe tune    おすすめ最適化を一括適用",
                "  .\start.exe undo    直前の変更を復元"
            )
        } else {
            @(
                "Laminar v1.0.0 ($EditionLabel) - Relulu.jp",
                "",
                "このフォルダ内の start.exe をダブルクリックして起動します。"
            )
        }
        [System.IO.File]::WriteAllLines((Join-Path $PackageDir 'README.txt'), $ReadmeLines, [System.Text.UTF8Encoding]::new($false))

        if (Test-Path $ZipDestination) {
            Remove-Item -Force $ZipDestination
        }
        [System.IO.Compression.ZipFile]::CreateFromDirectory(
            $StageParent,
            $ZipDestination,
            [System.IO.Compression.CompressionLevel]::Optimal,
            $false
        )

        # Verify single enclosing root directory and zero nested subfolders inside Laminar/
        $Archive = [System.IO.Compression.ZipFile]::OpenRead($ZipDestination)
        try {
            $Entries = @($Archive.Entries | Where-Object { $_.FullName -ne '' })
            if ($Entries.Count -eq 0) {
                throw "Generated ZIP archive is empty: $ZipDestination"
            }
            foreach ($Entry in $Entries) {
                $Norm = $Entry.FullName.Replace('\', '/')
                $Parts = @($Norm.TrimEnd('/').Split('/'))
                if ($Parts[0] -ne $RootFolderName) {
                    throw "ZIP scatter violation: top-level entry '$Norm' is outside '$RootFolderName/'"
                }
                if ($Parts.Count -gt 2) {
                    throw "ZIP internal subfolder scatter violation: nested path '$Norm' found inside '$RootFolderName/'"
                }
            }
            $HasStart = $Entries | Where-Object { $_.FullName.Replace('\', '/') -eq "$RootFolderName/start.exe" }
            if ($null -eq $HasStart) {
                throw "ZIP missing '$RootFolderName/start.exe': $ZipDestination"
            }
        } finally {
            $Archive.Dispose()
        }
    } finally {
        if (Test-Path $StageParent) {
            Remove-Item -Recurse -Force $StageParent
        }
    }
}

try {
    if (-not $SkipTests) {
        Write-Host '[1/5] Running workspace and Tauri command tests + Clippy...'
        $env:RUSTFLAGS = '-D warnings'
        cargo test --workspace --all-targets
        if ($LASTEXITCODE -ne 0) { throw 'workspace tests failed' }
        cargo clippy --workspace --all-targets -- -D warnings
        if ($LASTEXITCODE -ne 0) { throw 'workspace clippy failed' }
        cargo test --manifest-path src-tauri/Cargo.toml --no-default-features
        if ($LASTEXITCODE -ne 0) { throw 'src-tauri tests failed' }
        cargo clippy --manifest-path src-tauri/Cargo.toml --no-default-features --all-targets -- -D warnings
        if ($LASTEXITCODE -ne 0) { throw 'src-tauri clippy failed' }
    }

    $DistDir = Join-Path $RepoRoot 'dist'
    New-Item -ItemType Directory -Force -Path $DistDir | Out-Null

    if ($CliOnly) {
        Write-Host '[2/2] Building standalone single-binary launcher & CLI (start.exe)...'
        cargo build --release --target x86_64-pc-windows-msvc -p optimizer-cli
        if ($LASTEXITCODE -ne 0) { throw 'standalone start.exe build failed' }

        $LiteExe = Join-Path $DistDir 'start.exe'
        Copy-Item 'target/x86_64-pc-windows-msvc/release/start.exe' $LiteExe -Force
        Invoke-DefenderFileScan -FilePath $LiteExe

        $LiteZip = Join-Path $DistDir 'Laminar-v1.0.0-windows-x64-lite.zip'
        New-ZeroScatterReleaseZip -StartExeSource $LiteExe -ZipDestination $LiteZip -EditionLabel 'Lightweight Console & CLI Edition' -IncludeCliUsage
        Invoke-DefenderFileScan -FilePath $LiteZip
        $LiteHash = (Get-FileHash $LiteZip -Algorithm SHA256).Hash.ToLower()
        Write-Host "Zero-scatter Lite ZIP ready: $LiteZip (SHA-256: $LiteHash)"
        return
    }

    Write-Host '[2/4] Building elevated-worker.exe sidecar and pinning SHA-256...'
    cargo build --release --target x86_64-pc-windows-msvc -p elevated-worker
    if ($LASTEXITCODE -ne 0) { throw 'elevated-worker.exe build failed' }

    $BinDir = Join-Path $RepoRoot 'src-tauri/binaries'
    New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
    $SidecarTarget = Join-Path $BinDir 'elevated-worker-x86_64-pc-windows-msvc.exe'
    Copy-Item 'target/x86_64-pc-windows-msvc/release/elevated-worker.exe' $SidecarTarget -Force
    Invoke-DefenderFileScan -FilePath $SidecarTarget

    $WorkerHash = (Get-FileHash $SidecarTarget -Algorithm SHA256).Hash.ToLower()
    $env:CREATOR_OPT_WORKER_SHA256 = $WorkerHash
    Write-Host "Pinned CREATOR_OPT_WORKER_SHA256 = $WorkerHash"

    if (Get-Command cargo-tauri -ErrorAction SilentlyContinue) {
        Write-Host '[3/4] Building portable Windows Tauri v2 desktop start.exe...'
        cargo tauri build --no-bundle --target x86_64-pc-windows-msvc
        if ($LASTEXITCODE -ne 0) { throw 'cargo tauri build failed' }
    } else {
        Write-Host '[3/4] cargo-tauri not installed; building portable Windows Tauri desktop start.exe...'
        cargo build --release --manifest-path src-tauri/Cargo.toml --target x86_64-pc-windows-msvc
        if ($LASTEXITCODE -ne 0) { throw 'src-tauri start.exe build failed' }
    }

    $GuiBin = 'src-tauri/target/x86_64-pc-windows-msvc/release/start.exe'
    if (Test-Path $GuiBin) {
        Invoke-DefenderFileScan -FilePath $GuiBin
        $PortableGuiZip = Join-Path $DistDir 'Laminar-v1.0.0-windows-x64.zip'
        New-ZeroScatterReleaseZip -StartExeSource $GuiBin -ZipDestination $PortableGuiZip -EditionLabel 'Desktop GUI Edition'
        Invoke-DefenderFileScan -FilePath $PortableGuiZip
        $GuiZipHash = (Get-FileHash $PortableGuiZip -Algorithm SHA256).Hash.ToLower()
        Write-Host "Zero-scatter Desktop GUI ZIP ready: $PortableGuiZip (SHA-256: $GuiZipHash)"
    }

    Write-Host '[4/4] Windows-only portable ZIP build and Defender checks completed.'
} finally {
    Pop-Location
}

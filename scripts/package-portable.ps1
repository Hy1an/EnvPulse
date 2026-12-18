param(
    [string]$Version = "",
    [string]$OutDir = "",
    [string]$DesktopExe = ""
)

$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($Version)) {
    $cargoToml = Get-Content (Join-Path $repoRoot "Cargo.toml") -Raw
    if ($cargoToml -match '(?m)^version\s*=\s*"([^"]+)"') {
        $Version = $Matches[1]
    } else {
        throw "无法从 Cargo.toml 解析版本号"
    }
}

if ([string]::IsNullOrWhiteSpace($OutDir)) {
    $OutDir = Join-Path $repoRoot "target\release\bundle\portable"
}
if ([string]::IsNullOrWhiteSpace($DesktopExe)) {
    $DesktopExe = Join-Path $repoRoot "target\release\envpulse-desktop.exe"
}

if (-not (Test-Path $DesktopExe)) {
    throw "未找到桌面端可执行文件: $DesktopExe"
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$stage = Join-Path ([System.IO.Path]::GetTempPath()) ("envpulse-portable-" + [System.Guid]::NewGuid().ToString("N").Substring(0, 8))
try {
    New-Item -ItemType Directory -Force -Path $stage | Out-Null
    Copy-Item $DesktopExe (Join-Path $stage "EnvPulse.exe")
    Set-Content -Path (Join-Path $stage "portable.flag") -Value "portable" -NoNewline -Encoding UTF8

    $readme = @"
EnvPulse v${Version} — Windows Portable Edition
================================================

1. Double-click EnvPulse.exe to launch the EnvPulse Desktop Console.
2. Because portable.flag exists in this folder, all configs, rules, snapshots,
   shared skills, window state, WebView2 cache, and logs are stored in ./data/
   next to EnvPulse.exe without leaving data in %LOCALAPPDATA% or %APPDATA%.
3. Delete portable.flag to switch back to standard system data directory mode.
4. License: MIT
"@
    Set-Content -Path (Join-Path $stage "README.txt") -Value $readme -Encoding UTF8

    $zipPath = Join-Path $OutDir "EnvPulse_${Version}_windows_x64_portable.zip"
    if (Test-Path $zipPath) {
        Remove-Item $zipPath -Force
    }
    Compress-Archive -Path (Join-Path $stage "*") -DestinationPath $zipPath -Force
    Write-Output (Get-Item $zipPath).FullName
}
finally {
    if (Test-Path $stage) {
        Remove-Item $stage -Recurse -Force -ErrorAction SilentlyContinue
    }
}

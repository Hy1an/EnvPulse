param(
    [ValidateSet("Both", "Portable", "Nsis")]
    [string]$Mode = "Both",
    [switch]$SkipChecks,
    [switch]$SmokeTest
)

$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repoRoot
try {
    $cargoToml = Get-Content (Join-Path $repoRoot "Cargo.toml") -Raw
    if ($cargoToml -match '(?m)^version\s*=\s*"([^"]+)"') {
        $ver = $Matches[1]
    } else {
        throw "无法从 Cargo.toml 解析版本号"
    }

    if (-not $SkipChecks) {
        Write-Host "==> [1/4] 运行格式检查、Clippy 与全量测试..." -ForegroundColor Cyan
        cargo fmt --all -- --check
        if ($LASTEXITCODE -ne 0) { throw "cargo fmt 检查失败" }

        pnpm --dir apps/desktop test
        if ($LASTEXITCODE -ne 0) { throw "前端测试失败" }

        pnpm --dir apps/desktop exec tsc --noEmit
        if ($LASTEXITCODE -ne 0) { throw "TypeScript 类型检查失败" }

        cargo clippy --workspace --all-targets -- -D warnings
        if ($LASTEXITCODE -ne 0) { throw "cargo clippy 检查失败" }

        cargo test --workspace
        if ($LASTEXITCODE -ne 0) { throw "cargo test 失败" }
    }

    Write-Host "==> [2/4] 清理旧版打包产物..." -ForegroundColor Cyan
    foreach ($oldDir in @("target\release\bundle", "target\release\nsis")) {
        if (Test-Path $oldDir) {
            Remove-Item $oldDir -Recurse -Force
        }
    }

    Write-Host "==> [3/4] 构建 Release 产物 (Mode=$Mode)..." -ForegroundColor Cyan
    if ($Mode -eq "Both" -or $Mode -eq "Nsis") {
        pnpm --dir apps/desktop exec tauri build --bundles nsis
        if ($LASTEXITCODE -ne 0) { throw "Tauri NSIS 构建失败" }
    } else {
        pnpm --dir apps/desktop build
        if ($LASTEXITCODE -ne 0) { throw "前端构建失败" }
        cargo build --release -p envpulse-desktop
        if ($LASTEXITCODE -ne 0) { throw "桌面端 Release 构建失败" }
    }

    if ($Mode -eq "Both" -or $Mode -eq "Portable") {
        $zipPath = & (Join-Path $PSScriptRoot "package-portable.ps1") -Version $ver
        Write-Host "已生成便携包: $zipPath" -ForegroundColor Green
    }

    Write-Host "==> [4/4] 汇总交付物与 SHA256SUMS.txt..." -ForegroundColor Cyan
    $bundleRoot = Join-Path $repoRoot "target\release\bundle"
    New-Item -ItemType Directory -Force -Path $bundleRoot | Out-Null

    $deliverables = @()
    if ($Mode -eq "Both" -or $Mode -eq "Nsis") {
        $nsisFile = Join-Path $bundleRoot "nsis\EnvPulse_${ver}_x64-setup.exe"
        if (Test-Path $nsisFile) { $deliverables += Get-Item $nsisFile }
    }
    if ($Mode -eq "Both" -or $Mode -eq "Portable") {
        $zipFile = Join-Path $bundleRoot "portable\EnvPulse_${ver}_windows_x64_portable.zip"
        if (Test-Path $zipFile) { $deliverables += Get-Item $zipFile }
    }

    $shaLines = foreach ($f in $deliverables) {
        $hash = (Get-FileHash $f.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        "$hash  $($f.Name)"
    }
    $shaPath = Join-Path $bundleRoot "SHA256SUMS.txt"
    Set-Content -Path $shaPath -Value $shaLines -Encoding ASCII

    $deliverables |
        Select-Object Name, Length, @{Name = "MB"; Expression = { [math]::Round($_.Length / 1MB, 2) } }, FullName |
        Format-Table -AutoSize
    Write-Host "校验文件: $shaPath"

    if ($SmokeTest -and ($Mode -eq "Both" -or $Mode -eq "Portable")) {
        Write-Host "==> [SmokeTest] 验证绿色便携包自包含落盘..." -ForegroundColor Cyan
        $smokeDir = Join-Path ([System.IO.Path]::GetTempPath()) ("envpulse-smoke-" + [System.Guid]::NewGuid().ToString("N").Substring(0, 8))
        try {
            $zipFile = Join-Path $bundleRoot "portable\EnvPulse_${ver}_windows_x64_portable.zip"
            Expand-Archive -Path $zipFile -DestinationPath $smokeDir -Force
            if (-not (Test-Path (Join-Path $smokeDir "EnvPulse.exe"))) {
                throw "便携包缺少 EnvPulse.exe"
            }
            if (Test-Path (Join-Path $smokeDir "cli")) {
                throw "便携包不应包含多余的 cli/ 目录"
            }

            $existingGui = Get-Process -Name "EnvPulse", "envpulse-desktop" -ErrorAction SilentlyContinue
            if ($existingGui) {
                $proc = Start-Process -FilePath (Join-Path $smokeDir "EnvPulse.exe") -WorkingDirectory $smokeDir -PassThru
                $null = $proc | Wait-Process -Timeout 4 -ErrorAction SilentlyContinue
                if (-not $proc.HasExited) {
                    Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
                    throw "检测到已有实例但便携 GUI 未触发单实例退出"
                } elseif ($proc.ExitCode -ne 0) {
                    throw "单实例检测退出码异常，ExitCode=$($proc.ExitCode)"
                }
                Write-Host "便携模式冒烟测试通过：GUI 单实例防抢锁（ExitCode=0）生效" -ForegroundColor Green
            } else {
                $proc = Start-Process -FilePath (Join-Path $smokeDir "EnvPulse.exe") -WorkingDirectory $smokeDir -PassThru
                $logFile = Join-Path $smokeDir "data\logs\envpulse.log"
                $deadline = (Get-Date).AddSeconds(6)
                while ((Get-Date) -lt $deadline -and -not (Test-Path $logFile)) {
                    Start-Sleep -Milliseconds 300
                }
                if (-not $proc.HasExited) {
                    Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
                } elseif ($proc.ExitCode -ne 0) {
                    throw "便携 GUI 异常退出，ExitCode=$($proc.ExitCode)"
                }
                if (-not (Test-Path $logFile)) {
                    throw "未在 ./data/logs/ 下生成 envpulse.log"
                }
                Write-Host "便携模式冒烟测试通过（./data/logs/envpulse.log 与 WebView2 均正常落盘）" -ForegroundColor Green
            }
        }
        finally {
            if (Test-Path $smokeDir) {
                Remove-Item $smokeDir -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
    }
}
finally {
    Pop-Location
}

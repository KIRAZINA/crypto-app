param(
    [switch]$SkipTests,
    [switch]$Launch,
    [switch]$KeepJunction
)

$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$junction = "C:\crypto-dev"
$createdJunction = $false
$workRoot = $repoRoot

function Invoke-Checked {
    param(
        [string]$Step,
        [scriptblock]$Action
    )
    Write-Host ""
    Write-Host "==> $Step"
    & $Action
    if ($LASTEXITCODE -ne 0) {
        throw "$Step failed with exit code $LASTEXITCODE"
    }
}

try {
    if ($repoRoot -match "[ ()]") {
        if (Test-Path -LiteralPath $junction) {
            $junctionItem = Get-Item -LiteralPath $junction -Force
            if ($junctionItem.LinkType -eq "Junction") {
                $currentTarget = ($junctionItem.Target | Select-Object -First 1).TrimEnd("\")
                if ($currentTarget -ne $repoRoot.TrimEnd("\")) {
                    & cmd.exe /c "rmdir `"$junction`"" | Out-Null
                    New-Item -ItemType Junction -Path $junction -Target $repoRoot | Out-Null
                    $createdJunction = $true
                }
            }
            else {
                throw "$junction already exists and is not a junction. Remove it or choose another short path."
            }
        }
        else {
            New-Item -ItemType Junction -Path $junction -Target $repoRoot | Out-Null
            $createdJunction = $true
        }
        $workRoot = $junction
    }

    $installedToolchains = @(rustup toolchain list | ForEach-Object { ($_ -split "\s+")[0] })
    if ($installedToolchains -contains "stable-x86_64-pc-windows-gnu") {
        $toolchain = "stable-x86_64-pc-windows-gnu"
    }
    else {
        $gnuToolchain = $installedToolchains | Where-Object { $_ -like "*-windows-gnu" } | Select-Object -First 1
        if (-not $gnuToolchain) {
            throw "No *-windows-gnu Rust toolchain is installed. Run: rustup toolchain install stable-x86_64-pc-windows-gnu"
        }
        $toolchain = $gnuToolchain
    }
    $env:RUSTUP_TOOLCHAIN = $toolchain
    $env:CFLAGS = "-g0"
    Write-Host "Toolchain: $toolchain"
    Write-Host "Work root: $workRoot"

    Set-Location -LiteralPath $workRoot

    if (-not (Test-Path -LiteralPath "node_modules")) {
        Invoke-Checked "npm install" { npm install --no-audit --no-fund }
    }

    Invoke-Checked "TypeScript typecheck" { npx tsc --noEmit }
    Invoke-Checked "Frontend production build" { npm run build }

    $indexHtml = Join-Path $repoRoot "dist\index.html"
    if (-not (Test-Path -LiteralPath $indexHtml)) {
        throw "dist\index.html was not produced by the frontend build."
    }

    Set-Location -LiteralPath (Join-Path $workRoot "src-tauri")

    Invoke-Checked "Clean binary crate artifacts" { cargo clean -p crypto-app-tauri }

    if (-not $SkipTests) {
        Invoke-Checked "Cargo tests" { cargo test }
    }

    Invoke-Checked "Release build" { cargo build --release --features tauri/custom-protocol }

    $builtExe = Join-Path $workRoot "src-tauri\target\release\crypto-app-tauri.exe"
    if (-not (Test-Path -LiteralPath $builtExe)) {
        throw "Release executable not found: $builtExe"
    }

    $releaseBin = Join-Path $repoRoot "release-bin"
    New-Item -ItemType Directory -Path $releaseBin -Force | Out-Null
    $releaseExe = Join-Path $releaseBin "crypto-app-tauri.exe"
    Copy-Item -LiteralPath $builtExe -Destination $releaseExe -Force

    $loaderDll = Join-Path $workRoot "src-tauri\target\release\WebView2Loader.dll"
    if (-not (Test-Path -LiteralPath $loaderDll)) {
        $loaderDll = Get-ChildItem -LiteralPath (Join-Path $workRoot "src-tauri\target\release\deps") -Filter "WebView2Loader.dll" -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty FullName
    }
    if (-not $loaderDll) {
        throw "WebView2Loader.dll not found under src-tauri\target\release; the standalone exe needs it beside it."
    }
    $releaseLoader = Join-Path $releaseBin "WebView2Loader.dll"
    Copy-Item -LiteralPath $loaderDll -Destination $releaseLoader -Force

    Write-Host ""
    Write-Host "Ready-to-run executable:"
    Write-Host "  $releaseExe"
    Write-Host "  $releaseLoader"

    if ($Launch) {
        Write-Host "Launching..."
        Start-Process -FilePath $releaseExe
    }
}
finally {
    Set-Location -LiteralPath $repoRoot
    if ($createdJunction -and -not $KeepJunction) {
        & cmd.exe /c "rmdir `"$junction`"" | Out-Null
    }
}

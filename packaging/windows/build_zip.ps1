param(
    [string]$Output = 'dist/hypha-windows-x64.zip',
    [string]$InstallerOutput = '',
    [string]$WintunArchive = $env:HYPHA_WINTUN_ARCHIVE,
    [string]$InnoSetup = $env:HYPHA_ISCC
)

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$target = 'x86_64-pc-windows-msvc'
$stage = Join-Path ([IO.Path]::GetTempPath()) ('hypha-windows-' + [guid]::NewGuid())
$wintunSha256 = '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51'

Push-Location $repo
try {
    $Output = [IO.Path]::GetFullPath($Output)
    New-Item -ItemType Directory -Path "$stage/package" | Out-Null
    cargo build --release --locked --target $target -p hyphactl -p hyphad -p hypha-ca
    if ($LASTEXITCODE -ne 0) { throw 'Hypha core build failed.' }
    cargo build --release --locked --target $target --manifest-path bins/hypha-desktop/Cargo.toml
    if ($LASTEXITCODE -ne 0) { throw 'Hypha desktop build failed.' }

    $coreTarget = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { 'target' }
    $desktopTarget = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { 'bins/hypha-desktop/target' }
    foreach ($binary in @('hyphactl.exe', 'hyphad.exe', 'hypha-ca.exe')) {
        Copy-Item "$coreTarget/$target/release/$binary" "$stage/package"
    }
    Copy-Item "$desktopTarget/$target/release/hypha.exe" "$stage/package/Hypha.exe"

    if ($WintunArchive) {
        Copy-Item $WintunArchive "$stage/wintun.zip"
    } else {
        Invoke-WebRequest 'https://www.wintun.net/builds/wintun-0.14.1.zip' -OutFile "$stage/wintun.zip"
    }
    if ((Get-FileHash "$stage/wintun.zip" -Algorithm SHA256).Hash -ne $wintunSha256) {
        throw 'Wintun archive checksum mismatch.'
    }
    Expand-Archive "$stage/wintun.zip" "$stage/driver"
    Copy-Item "$stage/driver/wintun/bin/amd64/wintun.dll" "$stage/package"
    Copy-Item "$stage/driver/wintun/LICENSE.txt" "$stage/package/Wintun-LICENSE.txt"

    $signTool = $env:HYPHA_SIGNTOOL
    if ($signTool) {
        foreach ($binary in Get-ChildItem "$stage/package/*.exe") {
            & $signTool $binary.FullName
            if ($LASTEXITCODE -ne 0) { throw "Signing failed for $($binary.Name)." }
        }
    }

    if ($InstallerOutput) {
        if (!$InnoSetup) {
            $command = Get-Command ISCC.exe -ErrorAction SilentlyContinue
            if ($command) { $InnoSetup = $command.Source }
            else { $InnoSetup = Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6/ISCC.exe' }
        }
        if (!(Test-Path $InnoSetup -PathType Leaf)) { throw 'Inno Setup compiler not found. Set HYPHA_ISCC or pass -InnoSetup.' }
        $version = Select-String -Path bins/hypha-desktop/Cargo.toml -Pattern '^version\s*=\s*"([^"]+)"' | Select-Object -First 1
        $version = $version.Matches[0].Groups[1].Value
        $python = if ($env:HYPHA_PYTHON) { $env:HYPHA_PYTHON } else { 'python' }
        & $python packaging/windows/gen_ico.py "$stage/Hypha.ico"
        if ($LASTEXITCODE -ne 0) { throw 'Could not generate the setup icon.' }
        $InstallerOutput = [IO.Path]::GetFullPath($InstallerOutput)
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $InstallerOutput) | Out-Null
        $innoArgs = @("/DAppVersion=$version", "/DSourceDir=$stage/package", "/DIconFile=$stage/Hypha.ico", "/DOutputDir=$stage")
        if ($signTool) { $innoArgs += '/Shypha=$q' + $signTool + '$q $f'; $innoArgs += '/DSignCommand=1' }
        & $InnoSetup @innoArgs (Join-Path $PSScriptRoot 'hypha.iss')
        if ($LASTEXITCODE -ne 0) { throw 'Inno Setup build failed.' }
        Move-Item "$stage/hypha-windows-x64-setup.exe" $InstallerOutput -Force
        Write-Output "Built $InstallerOutput"
    }

    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $Output) | Out-Null
    Compress-Archive -Path "$stage/package/*" -DestinationPath $Output -Force
    Write-Output "Built $Output"
} finally {
    Pop-Location
    if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
}

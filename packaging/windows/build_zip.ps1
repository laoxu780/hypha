param(
    [string]$Output = 'dist/hypha-windows-x64.zip'
)

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$stage = Join-Path ([IO.Path]::GetTempPath()) ('hypha-windows-' + [guid]::NewGuid())
$target = 'x86_64-pc-windows-msvc'
$wintunSha256 = '07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51'

Push-Location $repo
try {
    $Output = [IO.Path]::GetFullPath($Output)
    New-Item -ItemType Directory -Path "$stage/package" | Out-Null
    cargo build --release --locked --target $target -p hypha -p hyphad -p hypha-ca
    if ($LASTEXITCODE -ne 0) { throw 'Hypha core build failed.' }
    cargo build --release --locked --target $target --manifest-path bins/hypha-tray/Cargo.toml
    if ($LASTEXITCODE -ne 0) { throw 'Hypha desktop build failed.' }

    $coreTarget = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { 'target' }
    $trayTarget = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { 'bins/hypha-tray/target' }
    foreach ($binary in @('hypha.exe', 'hyphad.exe', 'hypha-ca.exe')) {
        Copy-Item "$coreTarget/$target/release/$binary" "$stage/package"
    }
    Copy-Item "$trayTarget/$target/release/hypha-tray.exe" "$stage/package"

    Invoke-WebRequest 'https://www.wintun.net/builds/wintun-0.14.1.zip' -OutFile "$stage/wintun.zip"
    if ((Get-FileHash "$stage/wintun.zip" -Algorithm SHA256).Hash -ne $wintunSha256) {
        throw 'Wintun archive checksum mismatch.'
    }
    Expand-Archive "$stage/wintun.zip" "$stage/driver"
    Copy-Item "$stage/driver/wintun/bin/amd64/wintun.dll" "$stage/package"
    Copy-Item "$stage/driver/wintun/LICENSE.txt" "$stage/package/Wintun-LICENSE.txt"

    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $Output) | Out-Null
    Compress-Archive -Path "$stage/package/*" -DestinationPath $Output -Force
    Write-Output "Built $Output"
} finally {
    Pop-Location
    if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
}

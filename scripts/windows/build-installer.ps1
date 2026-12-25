param(
    [string]$BuildDir = "build/windows-amd64",
    [string]$WinFspDir = "C:\Program Files (x86)\WinFsp",
    [string]$OutDir = "dist"
)
$ErrorActionPreference = "Stop"
if (-not (Test-Path (Join-Path $WinFspDir "inc\winfsp\winfsp.h"))) {
    throw "WinFsp SDK header not found; set -WinFspDir to the SDK directory."
}

cmake --fresh -S . -B $BuildDir -DCMAKE_BUILD_TYPE=Release `
    -DDEZED_DAEMON=ON -DDEZED_WINFSP_DIR="$WinFspDir" -DBUILD_TESTING=OFF
if ($LASTEXITCODE -ne 0) { throw "Build or packaging command failed (exit $LASTEXITCODE)." }
cmake --build $BuildDir --config Release --clean-first --parallel
if ($LASTEXITCODE -ne 0) { throw "Build or packaging command failed (exit $LASTEXITCODE)." }

$exe = Join-Path $BuildDir "Release\dezed.exe"
if (-not (Test-Path $exe)) {
    $exe = Join-Path $BuildDir "dezed.exe"
}
$exe = (Resolve-Path $exe).Path
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$OutDir = (Resolve-Path $OutDir).Path
$version = (Select-String -Path CMakeLists.txt -Pattern '^project\(dezed VERSION ([0-9.]+)').Matches.Groups[1].Value
$outFile = Join-Path $OutDir "dezed-$version-setup-x64.exe"
$daemonExe = Join-Path (Split-Path $exe) "dezed-daemon.exe"

makensis "/DDEZED_VERSION=$version" "/DDEZED_EXE=$exe" "/DDEZED_DAEMON_EXE=$daemonExe" "/DOUT_FILE=$outFile" packaging/windows/dezed.nsi
if ($LASTEXITCODE -ne 0) { throw "Build or packaging command failed (exit $LASTEXITCODE)." }
Write-Host "Built $outFile"

param(
    [string]$Prefix = "$env:LOCALAPPDATA\Programs\dezed",
    [string]$WinFspDir = "C:\Program Files (x86)\WinFsp",
    [switch]$EnableStartup,
    [switch]$Uninstall
)
$ErrorActionPreference = "Stop"

$runKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
$envKey = "HKCU:\Environment"

if ($Uninstall) {
    Remove-ItemProperty -Path $runKey -Name "dezed" -ErrorAction SilentlyContinue
    $currentPath = (Get-ItemProperty -Path $envKey -Name "Path" -ErrorAction SilentlyContinue).Path
    if ($currentPath) {
        $binDir = Join-Path $Prefix "bin"
        $filtered = ($currentPath -split ';') | Where-Object { $_ -and ($_ -ne $binDir) -and ($_ -ne $Prefix) }
        Set-ItemProperty -Path $envKey -Name "Path" -Value ($filtered -join ';')
    }
    Remove-Item -Recurse -Force $Prefix -ErrorAction SilentlyContinue
    Write-Host "Uninstalled dezed from $Prefix (user config and WinFsp preserved)."
    exit 0
}

cmake -S . -B build/win-source -DCMAKE_BUILD_TYPE=Release `
    -DDEZED_DAEMON=ON -DDEZED_WINFSP_DIR="$WinFspDir" -DBUILD_TESTING=OFF
cmake --build build/win-source --config Release --parallel
cmake --install build/win-source --config Release --prefix "$Prefix"

$binDir = Join-Path $Prefix "bin"
$currentPath = (Get-ItemProperty -Path $envKey -Name "Path" -ErrorAction SilentlyContinue).Path
$parts = @($currentPath -split ';' | Where-Object { $_ })
if ($parts -notcontains $binDir) {
    Set-ItemProperty -Path $envKey -Name "Path" -Value (($parts + $binDir) -join ';')
}

if ($EnableStartup) {
    $exe = Join-Path $binDir "dezed.exe"
    Set-ItemProperty -Path $runKey -Name "dezed" -Value "`"$exe`" --run-daemon"
}

Write-Host "Installed dezed to $Prefix. Open a new shell to use 'dezed'."

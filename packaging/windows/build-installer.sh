#!/bin/sh
set -eu

repo_dir=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
version=$(sed -n 's/^project(dezed VERSION \([0-9.]*\).*/\1/p' "$repo_dir/CMakeLists.txt")
exe_path="${1:-$repo_dir/build/win-daemon/dezed.exe}"
out_dir="${2:-$repo_dir/dist}"
daemon_path="$(dirname -- "$exe_path")/dezed-daemon.exe"

if [ ! -f "$exe_path" ]; then
    echo "Windows executable not found: $exe_path" >&2
    exit 1
fi
if [ ! -f "$daemon_path" ]; then
    echo "Windows daemon launcher not found: $daemon_path" >&2
    exit 1
fi
if ! command -v makensis >/dev/null 2>&1; then
    echo "makensis is required to build the Windows .exe installer (install nsis)." >&2
    exit 1
fi

mkdir -p "$out_dir"
out_file="$out_dir/dezed-${version}-setup-x64.exe"
makensis -DDEZED_VERSION="$version" -DDEZED_EXE="$exe_path" -DDEZED_DAEMON_EXE="$daemon_path" -DOUT_FILE="$out_file" \
    "$repo_dir/packaging/windows/dezed.nsi"
echo "Built $out_file"

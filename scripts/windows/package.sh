#!/bin/sh
set -eu

repo_dir=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
build_dir="${BUILD_DIR:-$repo_dir/build/win-daemon}"
out_dir="${OUT_DIR:-$repo_dir/dist}"
sdk_dir="${WINFSP_DIR:-$repo_dir/build/winfsp-deps}"
version=$(sed -n 's/^project(dezed VERSION \([0-9.]*\).*/\1/p' "$repo_dir/CMakeLists.txt")

if [ ! -f "$sdk_dir/inc/winfsp/winfsp.h" ]; then
    echo "WinFsp SDK header not found: $sdk_dir/inc/winfsp/winfsp.h (set WINFSP_DIR)" >&2
    exit 1
fi
if [ -z "$version" ]; then
    echo "Could not determine project version from CMakeLists.txt" >&2
    exit 1
fi
if ! command -v makensis >/dev/null 2>&1; then
    echo "makensis is required (install nsis)" >&2
    exit 1
fi

cmake --fresh -S "$repo_dir" -B "$build_dir" \
    -DCMAKE_TOOLCHAIN_FILE="$repo_dir/cmake/toolchains/mingw-w64-x86_64.cmake" \
    -DCMAKE_BUILD_TYPE=Release -DDEZED_DAEMON=ON \
    -DDEZED_WINFSP_DIR="$sdk_dir" -DBUILD_TESTING=OFF
cmake --build "$build_dir" --clean-first --parallel

mkdir -p "$out_dir"
out_file="$out_dir/dezed-${version}-setup-x64.exe"
makensis -DDEZED_VERSION="$version" -DDEZED_EXE="$build_dir/dezed.exe" \
    -DDEZED_DAEMON_EXE="$build_dir/dezed-daemon.exe" -DOUT_FILE="$out_file" \
    "$repo_dir/packaging/windows/dezed.nsi"
echo "Built $out_file"

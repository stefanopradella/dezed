#!/bin/sh
set -eu

repo_dir=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
build_dir="$repo_dir/build/linux"

cmake -S "$repo_dir" -B "$build_dir" -G 'Unix Makefiles' -DCMAKE_BUILD_TYPE=Release
cmake --build "$build_dir" --parallel

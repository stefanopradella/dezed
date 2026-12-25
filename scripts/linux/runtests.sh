#!/bin/sh
set -eu

repo_dir=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)

exec ctest --test-dir "$repo_dir/build/linux" --output-on-failure

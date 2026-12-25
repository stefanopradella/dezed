#!/bin/sh
set -eu

deb_path="${1:?Usage: test-deb.sh PATH_TO_DEB}"
if [ ! -f "$deb_path" ]; then
    echo "Package not found: $deb_path" >&2
    exit 1
fi

inspect_dir=$(mktemp -d "${TMPDIR:-/tmp}/dezed-deb-test.XXXXXX")
trap 'rm -rf "$inspect_dir"' EXIT

dpkg-deb --info "$deb_path"
dpkg-deb --contents "$deb_path"
dpkg-deb --extract "$deb_path" "$inspect_dir"

test -x "$inspect_dir/usr/bin/dezed"
unit_file=$(find "$inspect_dir/usr" -name 'dezed-daemon.service' | head -n 1)
test -n "$unit_file"
grep -q '^ExecStart=/usr/bin/dezed --run-daemon$' "$unit_file"
grep -q '^WantedBy=graphical-session.target$' "$unit_file"
test -f "$inspect_dir/usr/share/doc/dezed/LICENSE"
test -s "$inspect_dir/usr/share/doc/dezed/THIRD_PARTY_NOTICES.txt"
test -f "$inspect_dir/usr/share/doc/dezed/README.md"
app_id=io.github.stefanopradella.dezed
test -s "$inspect_dir/usr/share/icons/hicolor/256x256/apps/$app_id.png"
test -s "$inspect_dir/usr/share/pixmaps/dezed.png"
test -s "$inspect_dir/usr/share/metainfo/$app_id.metainfo.xml"
grep -q '<name>Stefano Pradella</name>' "$inspect_dir/usr/share/metainfo/$app_id.metainfo.xml"
grep -q "<icon type=\"stock\">$app_id</icon>" "$inspect_dir/usr/share/metainfo/$app_id.metainfo.xml"
test "$(dpkg-deb --field "$deb_path" Maintainer)" = 'Stefano Pradella <stefano.pradella.97@gmail.com>'

if command -v ldd >/dev/null 2>&1; then
    ldd_out=$(ldd "$inspect_dir/usr/bin/dezed")
    echo "$ldd_out" | grep -q 'libfuse3'
    echo "$ldd_out" | grep -q 'libgio-2.0'
fi

"$inspect_dir/usr/bin/dezed" --help >/dev/null
echo "test-deb: PASS ($deb_path)"

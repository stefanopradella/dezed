#!/bin/sh
set -eu

repo_dir=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
build_dir="${1:-$repo_dir/build/linux-deb}"
out_dir="${2:-$repo_dir/dist}"
version=$(sed -n 's/^project(dezed VERSION \([0-9.]*\).*/\1/p' "$repo_dir/CMakeLists.txt")
if [ -z "$version" ]; then
    echo "Could not determine project version from CMakeLists.txt" >&2
    exit 1
fi

arch=$(dpkg --print-architecture)
stage_dir=$(mktemp -d "${TMPDIR:-/tmp}/dezed-deb-stage.XXXXXX")
chmod 0755 "$stage_dir"
trap 'rm -rf "$stage_dir"' EXIT

cmake --fresh -S "$repo_dir" -B "$build_dir" -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX=/usr \
    -DDEZED_FUSE=ON -DDEZED_DAEMON=ON -DBUILD_TESTING=OFF
cmake --build "$build_dir" --clean-first --parallel
DESTDIR="$stage_dir" cmake --install "$build_dir"

mkdir -p "$stage_dir/DEBIAN" "$out_dir"
cat > "$stage_dir/DEBIAN/control" <<EOF
Package: dezed
Version: ${version}
Section: utils
Priority: optional
Architecture: ${arch}
Maintainer: Stefano Pradella <stefano.pradella.97@gmail.com>
Depends: libc6, libstdc++6, libgcc-s1, fuse3 (>= 3.2), libfuse3-4 | libfuse3-3, libglib2.0-0t64 | libglib2.0-0, zenity | kdialog
Description: ZoneCentral and PRIM'X .zed CLI tool and USB auto-mount daemon
 Extracts PRIM'X .zed archives and mounts encrypted ZoneCentral folders
 and USB volumes on demand using a per-user desktop daemon.
EOF

cat > "$stage_dir/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "configure" ] && command -v systemctl >/dev/null 2>&1; then
    systemctl --global enable dezed-daemon.service >/dev/null 2>&1 || true
fi
EOF

cat > "$stage_dir/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "remove" ] && command -v systemctl >/dev/null 2>&1; then
    systemctl --global disable dezed-daemon.service >/dev/null 2>&1 || true
fi
EOF

cat > "$stage_dir/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
if command -v systemctl >/dev/null 2>&1; then
    systemctl --global daemon-reload >/dev/null 2>&1 || true
fi
EOF

chmod 0755 "$stage_dir/DEBIAN/postinst" "$stage_dir/DEBIAN/prerm" "$stage_dir/DEBIAN/postrm"
chmod 0755 "$stage_dir/usr/bin/dezed"

deb_path="$out_dir/dezed_${version}_${arch}.deb"
dpkg-deb --root-owner-group --build "$stage_dir" "$deb_path"
echo "Built $deb_path"

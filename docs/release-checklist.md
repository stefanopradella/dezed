# Release verification

Target: v1.1.0. The remote v1.0.0 tag already exists; no GitHub releases were
published when checked on 2026-12-25. Keep the release title equal to its tag.

## Automated checks completed on 2026-12-25

- Go core tests passed.
- Linux release build with FUSE and daemon enabled passed seven CTest checks.
- Session integration passed outside the sandbox with Unix sockets enabled.
- Debian package creation passed. The current review package passed `test-deb.sh`, including checks for the CLI, systemd user unit, third-party notices, and dezed logo. The AppStream metadata passed validation. The package is `dezed` 1.1.0 for `amd64`.
- Windows x86-64 cross-build with WinFsp headers and NSIS installer creation passed.
- Windows PATH tests passed under Wine using a disposable registry key. Cases cover empty/missing values, removal at each position, duplicates, case-insensitive matching, unrelated entries, empty entries, unexpanded variables, registry types, and values longer than NSIS's string limit.

The Linux and cross-build checks used Ubuntu 26.04 with Go 1.27.5, GCC 15.2,
MinGW GCC 13, and the WinFsp 2.0 headers. Ubuntu 24.04 baseline testing is pending.

## Native Windows checks completed on 2026-12-25

- `unit_winfsp_mount.exe` passed on Windows with the installed WinFsp runtime, including its root-open dispatcher regression test. `unit_user_path.exe` passed using a disposable registry key.
- On Windows 11 build 26300, verified the existing mounted X: shortcut below the Quick Access divider and immediately above This PC. Verified the X:, Y:, and Z: ordering with temporary shell entries. A newly registered shortcut also appeared in the correct group in an already-open Explorer window.
- Windows extracted the dezed logo from the installer and both packaged executables. A native password dialog smoke test confirmed the logo, masked input, and cancellation.
- The live sidebar check used the existing mount. The rebuilt NSIS install, upgrade and uninstall flows still need an end-to-end pass.

## Required before publication

- [ ] Build and test on Ubuntu 24.04, then generate the release Debian package there. Install on a clean desktop, verify dependencies, login startup, upgrade and removal.
- [ ] Run `cli_mount` and `daemon_linux` on Ubuntu with Python 3, access to `/dev/fuse`, and disposable zone data. Confirm both tests ran and passed. Verify unlock, cancel, unplug, lock, and expiry behavior on the desktop.
- [ ] On Windows 10/11, install without WinFsp and confirm the CLI runs. Install WinFsp and verify USB detection, password retry/cancel, unplug, drive-letter exhaustion, lock/remount, and sign-in startup.
- [ ] On disposable Windows zone data, create, edit, truncate, rename and delete files and directories. Verify protected metadata remains protected. Check resulting files byte-for-byte through ZoneCentral as a black-box interoperability oracle.
- [ ] With Explorer already open, install and mount on a clean Windows profile, then repeat when upgrading from a build with the previous Explorer shortcuts. Confirm the shortcuts appear below Quick Access and immediately above This PC in X:, Y:, Z: order when several drives are mounted. Verify that lock, unplug, and uninstall remove the shortcuts and that upgrade replaces the previous registrations.
- [ ] Verify Windows upgrade and uninstall while the daemon is running. In a fresh shell, confirm that install adds dezed to the user PATH and uninstall removes its entry. Verify unrelated PATH entries and user configuration are preserved. Test both startup component choices.
- [ ] Review and commit the intended source changes. Rebuild both packages from that commit, verify the CLI and package versions are 1.1.0, and regenerate and verify the checksums. Point the v1.1.0 tag at the commit used for both builds.

Use the [build prerequisites in the README](../README.md#build-and-package-from-source).
Run the Linux checks on Ubuntu 24.04 amd64:

```sh
go -C libs/zc_core test ./...
cmake -S . -B build/release-tests -DCMAKE_BUILD_TYPE=Release -DDEZED_FUSE=ON -DDEZED_DAEMON=ON -DBUILD_TESTING=ON
cmake --build build/release-tests --parallel
ctest --test-dir build/release-tests --output-on-failure
sh scripts/linux/package.sh
sh scripts/linux/test-deb.sh dist/dezed_1.1.0_amd64.deb
```

Windows native unit checks, from a developer shell with Go, a C compiler and
WinFsp SDK installed (the kernel driver is needed for live mounts):

```powershell
cmake -S . -B build/windows-tests -DDEZED_DAEMON=ON '-DDEZED_WINFSP_DIR=C:\Program Files (x86)\WinFsp' -DBUILD_TESTING=ON
cmake --build build/windows-tests --config Release --parallel
ctest --test-dir build/windows-tests -C Release --output-on-failure
```

Build the Windows release installer with `sh scripts/windows/package.sh` on the
documented cross-build host. For a native Windows build, run
`./scripts/windows/build-installer.ps1` with NSIS on `PATH` and pass `-WinFspDir`
if the SDK is installed outside the default location.

## Workspace files reviewed

The untracked launcher draft duplicates the tracked GUI launcher; its PATH
logic was adapted into the tracked launcher and a tested registry helper.
The untracked volume-monitor test expects shutdown callbacks that the current
monitor interface does not provide, so it is unsuitable for inclusion as-is.
The untracked planning files contain older assumptions, and the directories
named after GitHub hostnames contain local Markdown artifacts. These files
were preserved and are outside the release source changes.

## Publication preparation

Release notes and the asset manifest are in `docs/releases/`. On 2026-12-25,
all listed files were present and both rebuilt review packages matched their
entries in `dist/SHA256SUMS`. The Windows installer metadata reported 1.1.0.
Build both packages from the release commit, including the Debian package on
Ubuntu 24.04. Generate and verify checksums for those final artifacts:

```sh
(cd dist && sha256sum dezed_1.1.0_amd64.deb dezed-1.1.0-setup-x64.exe > SHA256SUMS)
(cd dist && sha256sum --check SHA256SUMS)
```

Use the `github-release.sh` script from sp-utils-matlab for publication, with
`--repo stefanopradella/dezed --tag v1.1.0 --title v1.1.0`, the notes file
`docs/releases/v1.1.0.md`, and manifest `docs/releases/v1.1.0-assets.txt`.
Preview with `--dry-run`. Push the unannotated tag on the verified release
commit before invoking the script to publish.

- [ ] Confirm the preview uses the `v1.1.0` title and tag, the release notes and all three assets from the manifest.
- [ ] After publication, download the published assets and verify them with the published `SHA256SUMS`. Confirm the README's latest-release link leads to `v1.1.0`.

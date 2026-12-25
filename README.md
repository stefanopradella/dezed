# dezed

`dezed` extracts files from a PRIM’X `.zed` archive using a recipient password or a password-protected ZAF access file. It also inspects ZoneCentral folder metadata and exports supported encrypted zones using a ZAF identity. The C++20 CLI calls the reusable `zc_core` library through a C API.

## Build from scratch

The build requires CMake 3.20 or newer, a C and C++20 toolchain, and Go 1.27.1 or newer. CMake enables cgo and builds the reader into the executable. The first build downloads the Go modules pinned in `libs/zc_core/go.mod` and `go.sum`, unless they are already cached.

Go downloads the pinned reader fork with RSA and ZAF support as a regular module dependency. [Reader fork revision](https://github.com/stefanopradella/zed/commit/f64baf0471e80998d84915e7e34f9e01e2dc1930)

### Ubuntu

Use Ubuntu 24.04 LTS or newer with Go 1.27.1 or newer on `PATH`. These commands build a native Linux binary and cross-compile for Windows x86-64. [Go installation guide for Linux](https://go.dev/doc/install)

```sh
sudo apt update
sudo apt install build-essential cmake g++-mingw-w64-x86-64-posix
```

Run the builds from the repository root.

```sh
cmake -S . -B build/linux -G 'Unix Makefiles' -DCMAKE_BUILD_TYPE=Release
cmake --build build/linux --parallel

cmake -S . -B build/windows-amd64 -G 'Unix Makefiles' -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_TOOLCHAIN_FILE=cmake/toolchains/mingw-w64-x86_64.cmake
cmake --build build/windows-amd64 --parallel
```

The binaries are `build/linux/dezed` and `build/windows-amd64/dezed.exe`.

## Usage

From the repository root on Linux, run the command below with an archive named `Test.zed` in the current directory. On Windows, use `build/windows-amd64/dezed.exe`.

```sh
./build/linux/dezed Test.zed
```

Once `dezed` is on `PATH`, pass the archive path with `--source` or as a positional argument. Use `--output` to choose a destination.

```sh
dezed Test.zed
dezed --source Test.zed --output "exported files"
dezed --force Test.zed --output "exported files"
dezed --help
```

Extraction preserves the archive’s directory structure. The current directory is the default destination.

Existing directories can be reused. By default, an existing file at an extracted path stops extraction. Use `--force` to replace matching regular files in an archive or zone export while preserving unrelated files. Symlinks and file/directory conflicts at extracted paths still stop extraction. The destination filesystem must support hard links to publish new files. A disk error or a new conflict during publication can leave completed files and created directories in place.

A directory passed to `--source` can be inspected with `--info`. The reader supports a `.zcctl` version `0100`, structure version 1, with AES-256 CBC-CTS-3. `--redact` hides identifying details. Include `--zaf` to check whether the access file's public key matches a zone recipient. Both operations use public metadata and require no password.

```sh
dezed --source /path/to/zone --info --redact
dezed --source /path/to/zone --info --redact --zaf Test.zaf
```

Zone export requires a valid control seal and exports empty files, short files (`1..15` bytes, bound to the uppercase basename), and multi-chunk files (`512`-byte `CBC-CS3` chunks with `513..527`-byte merged final chunks). [ZoneCentral format notes](docs/zonecentral-file-format.md)

When you omit `--zaf`, `dezed` looks for ZAF files directly in the source directory in filename order. It tries each matching identity with its cached password when available. If none unlocks the zone, it prompts once and tries that password with each matching identity. With `-p`, it uses the supplied password and skips the cache lookup. Pass `--zaf` to select an access file explicitly.

```sh
dezed --source /path/to/zone --output /path/to/export
dezed --source /path/to/zone --zaf Test.zaf --no-session --output /path/to/export
```

| Short         | Long                           | Effect                                                                   |
| ------------- | ------------------------------ | ------------------------------------------------------------------------ |
|               | `--source PATH`                | Select the archive or zone directory.                                    |
| `-i`          | `--info`                       | Display archive properties or inspect zone metadata.                     |
| `-k FILE`     | `--keyfile FILE`, `--zaf FILE` | Use a ZAF access file for archive or zone unlock and recipient matching. |
|               | `--zaf-info FILE`              | Display ZAF access-file properties without prompting.                    |
| `-p PASSWORD` | `--password PASSWORD`          | Supply the password for extraction or inspection.                        |
| `-o DIR`      | `--output DIR`                 | Select the extraction directory and create it if needed.                 |
|               | `--force`                      | Overwrite existing regular files at extracted paths.                     |
| `-r`          | `--redact`                     | Hide the creator, timestamp, and recipient names in the info report.     |
| `-h`          | `--help`                       | Show usage and exit.                                                     |

### Mount a ZoneCentral folder on Linux

Build with FUSE 3 support on Ubuntu.

```sh
sudo apt install fuse3 libfuse3-dev pkg-config
cmake -S . -B build/linux-fuse -DCMAKE_BUILD_TYPE=Release -DDEZED_FUSE=ON
cmake --build build/linux-fuse --parallel
```

Start `dezed` as the desktop user who will read the files. With `--mount` alone, it mounts under `~/ZoneCentral Mounts/` using the source folder's name, with an underscore in place of any leading dot. GNOME Files (Nautilus) picks up the mount as a location in its sidebar.

```sh
./build/linux-fuse/dezed --source /path/to/zone --mount
```

Like zone export, the mount searches directly inside the source folder for matching ZAF files when you omit `--zaf`. Enter the password once at the hidden prompt. To choose a particular access file, pass `--zaf Test.zaf`. To choose a mount location, pass `--mount DIR` with an existing empty directory outside the source tree. Use a non-hidden directory under your home directory for Nautilus sidebar visibility.

The foreground mount exposes a read-only view to the mounting user. It validates the zone control seal at startup and decrypts file ranges as applications read them. Linux can cache decrypted pages for ordinary reads and read-only memory mapping. Keep the backing zone stable until unmounting, and remount to pick up any changes.

To unmount, press Ctrl+C in the mount's terminal or run the following from another terminal.

```sh
fusermount3 -u "$HOME/ZoneCentral Mounts/zone"
```

### Password input

Omit `--password` to reuse a session password or enter one at the hidden terminal prompt. Both input methods accept up to 1,024 UTF-8 bytes. Quote a command-line password so the shell passes it as one argument. One enclosing pair of square brackets is stripped, so use an extra pair when both outer brackets are part of the password.

```sh
dezed Test.zed --password '[example password]'
dezed -i -p 'example password' Test.zed
```

Passwords passed as arguments can be visible in process listings and stored in shell history. [Linux process arguments](https://man7.org/linux/man-pages/man5/proc_pid_cmdline.5.html), [Bash history](https://www.gnu.org/software/bash/manual/bash.pdf#page=174)

### Archive information

`--info` displays a read-only report with the encryption mode, key size, creator, format version, local creation time, and access entries stored in the archive. It lists password recipients, RSA entries, and ZAF references. ZAF references show the stored key-file name when available. Local key-file availability and the contents of a referenced personal access list are outside this report. `--redact` hides access labels and key-file names.

```sh
dezed --info Test.zed
dezed -i -r Test.zed
```

### Personal access files

Use `--zaf` with an explicit file path. `dezed` checks that its public key belongs to an archive recipient before prompting for the ZAF password. The same option works with `--info`. To inspect the key file itself, use `--zaf-info FILE` or `--info --zaf FILE` without an archive.

```sh
dezed --source Test.zed --zaf Test.zaf --no-session --output extracted
dezed --zaf-info Test.zaf --redact
```

The reader supports the version 0100 ZAF envelope, RSA private keys encoded as PKCS#1 or PKCS#8 DER, and the documented RSAES-PKCS1-v1_5 archive wrapping. Archives with metadata seals authenticate the control record and catalog during RSA unlock. `--redact` hides identifying access labels and dates. The key-file report omits directory-service metadata.

### Session persistence

After a successful interactive extraction or inspection, `dezed` caches the password in a per-user agent. Later commands can reuse it without a terminal. If a cached password fails, `dezed` prompts once when a terminal is available. Interactive operation still works when the agent is unavailable.

| Option | Effect |
| --- | --- |
| `--unlock` | Prompt once and cache the password without opening an archive. Can also take `-p`. |
| `--remount` | On Windows, ask the running daemon to retry connected, locked drives, prompting for each password. |
| `--lock` | Wipe cached passwords and stop the agent. On Windows, also unmount daemon-managed drives; use `--remount` or reconnect the USB drive to unlock them again. |
| `--session-status` | Show whether the agent is running, the entry count, and remaining TTL. |
| `--no-session` | Bypass the agent for this archive command. `DEZED_NO_SESSION=1` has the same effect. |
| `-s`, `--session` | Cache a `-p` password after successful extraction or inspection. |
| `--ttl DURATION` | Set the idle timeout for new entries, from `10s` to `24h`. The default is `15m`. |

An explicit `-p` password bypasses cache reads. Add `--session` to cache it after a successful operation. A cache hit refreshes the idle timeout without extending the eight-hour lifetime. An empty agent exits after one minute.

ZAF passwords use a separate cache entry bound to the access-file identity and RSA public key. `--unlock --zaf FILE` verifies the ZAF password before caching it. Renaming or moving the same access file preserves its cache entry.

The agent keeps the cache and its message buffer in locked memory. Linux uses a private Unix socket under `$XDG_RUNTIME_DIR/dezed`, or `/tmp/dezed-uid-<uid>` when that variable is unset. Windows uses a local named pipe restricted to the current user and requests exclusion of the vault from Windows Error Reporting. The agent requires its memory protections before accepting passwords. Processes running as the same user can access the cache. [Windows Error Reporting memory exclusion](https://learn.microsoft.com/en-us/windows/win32/api/werapi/nf-werapi-werregisterexcludedmemoryblock)

```sh
dezed --unlock --ttl 30m
dezed --info Test.zed
dezed --session-status
dezed --lock
```

## Core API

Include `zc_core.h` and link `zc_core`. Call `zc_extract` with an archive path, UTF-8 password bytes and their length, and a destination directory. The return value is `ZC_OK` on success or an error code from the header.

```c
int status = zc_extract((zc_extract_request){archive, password, password_length, "."});
```

`zc_info` returns the property report as a UTF-8 string. For a supported zone directory it reports public control metadata without a password. Release the returned string with `free()`.

Call `zc_zaf_prepare` to obtain the key-file scope and check an optional archive or zone match. Pass the ZAF path and its password in `zc_zaf_request` to `zc_extract_with_zaf`. The optional scope binds extraction to the same ZAF identity. For zones, `zc_info_with_zaf` checks the public recipient and reports control metadata. `zc_zaf_verify` checks a password for session setup and `zc_zaf_info` reads key-file metadata.

Call `zc_zone_open` with a ZAF request to open a read-only zone. Use `zc_zone_stat` and `zc_zone_readdir` to browse the directory index, and `zc_zone_file_open` and `zc_zone_read` to read file ranges. Close individual files with `zc_zone_file_close` and release the zone with `zc_zone_close`.

The core uses a BSD-3-Clause fork of `go-fde/zed` for archive reading and decryption. [Reader documentation](https://pkg.go.dev/github.com/go-fde/zed)

## Verify

Run `go -C libs/zc_core test ./...` for the zone parser and export tests. For the CLI tests, run `ctest --test-dir build/linux --output-on-failure`. On Unix, the extraction and session tests use Python 3.9+ and local test data. CTest reports a skip when the required test data is missing. Optional ZoneCentral test data covers redacted inspection and authenticated export. The session test uses a private runtime directory and needs permission to create Unix sockets. To build with sanitizers on Linux, configure a separate build directory with `-DDEZED_SANITIZERS=ON`.

Run `ctest --test-dir build/linux-fuse -R cli_mount --output-on-failure` for the FUSE integration test. Live mounting requires access to `/dev/fuse`, `fusermount3`, and disposable ZoneCentral test data.

Use `go -C libs/zc_core test -run '^$' -bench BenchmarkZoneReads -benchmem` to measure streaming export, sequential range reads, and random range reads on an in-memory test file.

## Desktop USB daemon

When built with `-DDEZED_DAEMON=ON`, `dezed` includes a per-user desktop daemon (`dezed --run-daemon`) that watches OS-mounted USB partitions. When a supported ZoneCentral partition is connected, it prompts once for the password via a masked desktop dialog (or reuses a matching ZAF-scoped cached password) and exposes a decrypted view:

- **Ubuntu (GNOME / Nautilus):** mounted under `~/ZoneCentral Mounts/dezed <label>` with collision-safe suffixes for identically labeled drives. Read-only media is labeled `dezed <label> (Read-Only)`.
- **Windows (Explorer):** mounted as the first available drive letter among `X:`, `Y:`, `Z:` using WinFsp.

Writable media is mounted read-write so edits, saves, renames, and deletions synchronize directly to the encrypted backing zone without plaintext staging files. Control files (`.zcctl`), control backups (`ZONE.SAV`, `__*.ZC*`), and root `.zaf` key files are protected from modification.

### Daemon configuration

Create `~/.config/dezed/config.json` (on Windows, `%USERPROFILE%\.config\dezed\config.json`):

```json
{"ttl": "15m"}
```

The only supported key is `ttl` (duration string such as `"10s"`, `"15m"`, `"1h"`, `"24h"`, or bare integer seconds between `10` and `86400`). A missing file uses the `15m` default. An invalid config logs a redacted error and bypasses password caching for that unlock attempt. Manual CLI `--mount` remains read-only and independent of daemon configuration.

## Installation and packaging

### Build packages on Linux

Run `sh scripts/linux/package.sh` for Ubuntu or `sh scripts/windows/package.sh` for Windows. Each configures and builds before creating its package in `dist`. Install CMake 3.24 or newer, Go and the platform build dependencies; Windows cross-compilation also needs MinGW-w64, NSIS and WinFsp SDK headers. Set `WINFSP_DIR` to the SDK root if it is not `build/winfsp-deps`. Linux additionally needs FUSE and GIO development packages. Run these commands from the repository root and use the same repository copy for building and installing.

### Ubuntu `.deb` package

```sh
sudo apt install build-essential cmake pkg-config fuse3 libfuse3-dev libglib2.0-dev zenity
sh scripts/linux/package.sh
sh scripts/linux/test-deb.sh dist/dezed_1.1.0_amd64.deb
sudo apt install ./dist/dezed_1.1.0_amd64.deb
```

The `.deb` installs `/usr/bin/dezed` on `PATH` and registers the `dezed-daemon.service` systemd user unit activated by `graphical-session.target`. To manage the service manually:

```sh
systemctl --user status dezed-daemon.service
systemctl --user restart dezed-daemon.service
```

### Windows `.exe` installer

Build on Windows with WinFsp and NSIS installed (or cross-compile `dezed.exe` and package with `scripts/windows/package.sh` where `makensis` is available):

```powershell
.\scripts\windows\build-installer.ps1 -WinFspDir "C:\Program Files (x86)\WinFsp"
```

The installer checks for the WinFsp runtime (the CLI works without WinFsp), appends the install directory to the user `PATH` without disturbing unrelated entries, presents an opt-in dialog for starting `dezed-daemon.exe` at sign-in without a terminal window, and preserves `%USERPROFILE%\.config\dezed\config.json` and shared WinFsp drivers on uninstall. Both `dezed.exe` and `dezed-daemon.exe` must be included when packaging a cross-compiled build. To start the daemon manually without a terminal, run `dezed-daemon.exe`.

### Install from source

#### Ubuntu

```sh
cmake -S . -B build/linux-daemon -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_INSTALL_PREFIX=/usr/local -DDEZED_FUSE=ON -DDEZED_DAEMON=ON
cmake --build build/linux-daemon --parallel
sudo cmake --install build/linux-daemon
systemctl --user daemon-reload
systemctl --user enable --now dezed-daemon.service
```

To uninstall a source install:

```sh
systemctl --user disable --now dezed-daemon.service
sudo rm -f /usr/local/bin/dezed /usr/local/lib/systemd/user/dezed-daemon.service
sudo rm -rf /usr/local/share/doc/dezed
systemctl --user daemon-reload
```

#### Windows (PowerShell)

```powershell
.\scripts\windows\install-from-source.ps1 -WinFspDir "C:\Program Files (x86)\WinFsp" -EnableStartup
```

To uninstall:

```powershell
.\scripts\windows\install-from-source.ps1 -Uninstall
```

## Clean-room implementation

`dezed` follows a strict clean-room implementation policy. All container parsing and cryptographic behavior is developed strictly from public technical standards, independent open-source specifications and implementations, and black-box verification against test fixtures — without decompiling, disassembling, or copying proprietary PRIM’X software.

## License

`dezed` is free software distributed under the **GNU General Public License v3.0 or later** (`GPL-3.0-or-later`). See [LICENSE](LICENSE) for the full license text. This copyleft license is compatible with the project’s current and planned dependencies (including BSD-3-Clause, Apache-2.0, zlib, and GPLv3 components such as WinFsp).

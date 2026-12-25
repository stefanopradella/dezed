# dezed

`dezed` extracts files from a PRIM’X `.zed` archive using a recipient password or a password-protected ZAF access file.
It also inspects ZoneCentral folder metadata and exports supported encrypted zones using a ZAF identity.

## Table of contents

- [Installation](#installation)
  - [Windows and Ubuntu](#windows-and-ubuntu)
- [Usage](#usage)
  - [Daemon configuration](#daemon-configuration)
- [Build and package from source](#build-and-package-from-source)
  - [Ubuntu](#ubuntu)
  - [Windows x86-64 (cross-compile on Ubuntu)](#windows-x86-64-cross-compile-on-ubuntu)
- [CLI usage](#cli-usage)
  - [Extract a `.zed` archive](#extract-a-zed-archive)
  - [Extract an encrypted zone drive or folder](#extract-an-encrypted-zone-drive-or-folder)
  - [Inspect an encrypted container or folder](#inspect-an-encrypted-container-or-folder)
  - [Password caching and locking](#password-caching-and-locking)
  - [Mount a ZoneCentral folder (Linux only)](#mount-a-zonecentral-folder-linux-only)
  - [Personal access files](#personal-access-files)
- [Tests](#tests)
- [Scope and limitations](#scope-and-limitations)
- [Clean-room implementation](#clean-room-implementation)
- [License](#license)

## Installation

### Windows and Ubuntu

Download the latest installer from the [latest release page](https://github.com/stefanopradella/dezed/releases/latest).

The Ubuntu package installs `dezed` and a systemd user service for automatic mounting. The Windows installer includes `dezed.exe` and `dezed-daemon.exe`, with an option to start the daemon at sign-in. Automatic mounting on Windows requires the WinFsp runtime.

## Usage

`dezed-daemon` is started upon user login. Each time a new encrypted drive is inserted, it prompts for the password and creates a new drive where the vault files can be accessed.
After a successful password unlock, `dezed` caches the password in a per-user agent.

### Daemon configuration

The daemon settings can be configured using the configuration file located at `~/.config/dezed/config.json` (on Windows, `%USERPROFILE%\.config\dezed\config.json`).

```json
{
	"ttl": "15m"
}
```

The only supported parameter is `ttl`. It sets the idle timeout for a cached password (a duration string such as `"10s"`, `"15m"`, `"1h"`, or `"24h"`, or a bare integer from `10` to `86400` in seconds). Cache entries expire after at most eight hours.

## Build and package from source

Run the package script for your target from the repository root on Ubuntu 24.04 LTS or newer. Each script configures a clean release build, compiles the executables, and creates the installer in `dist/`.

Install the common build tools for either target.

```sh
sudo apt update
sudo apt install build-essential cmake
```

Both scripts require CMake 3.24 or newer and Go 1.27.1 or newer on `PATH`. If you installed Go in `/usr/local/go`, run `export PATH="/usr/local/go/bin:$PATH"` and check `go version` in the same terminal. The first build downloads any pinned Go modules that are missing from the local cache. [Go installation guide for Linux](https://go.dev/doc/install)

### Ubuntu

```sh
sudo apt install pkg-config libfuse3-dev libglib2.0-dev
sh scripts/linux/package.sh
```

The binary is `build/linux-deb/dezed`. The installer is `dist/dezed_<version>_<architecture>.deb`.

### Windows x86-64 (cross-compile on Ubuntu)

Install the cross-compiler and NSIS, then place the WinFsp 2.0 SDK headers in the script's default location.

```sh
sudo apt install g++-mingw-w64-x86-64-posix nsis curl
mkdir -p build/winfsp-deps
curl -fL https://github.com/winfsp/winfsp/archive/refs/tags/v2.0.tar.gz -o build/winfsp-v2.0.tar.gz
tar -xzf build/winfsp-v2.0.tar.gz -C build/winfsp-deps --strip-components=1 winfsp-2.0/inc
sh scripts/windows/package.sh
```

If you already have the SDK, skip the download and extraction, then run `WINFSP_DIR=/absolute/path/to/sdk sh scripts/windows/package.sh`. The SDK directory must contain `inc/winfsp/winfsp.h`.

The binaries are `build/win-daemon/dezed.exe` and `build/win-daemon/dezed-daemon.exe`. The installer is `dist/dezed-<version>-setup-x64.exe`.

## CLI usage

Run `dezed --help` to list the options available in your build. Run `dezed --version` for the version, copyright, and license.

### Extract a `.zed` archive

The current directory is the default destination. You can specify another folder using `--output`. You can also pass the archive path as a positional argument.
By default, an existing file at an extracted path stops extraction. Use `--force` to replace matching regular files in an archive or zone export.

```sh
dezed --source Test.zed
dezed --source Test.zed --output "archive_output"
dezed --source Test.zed --output "archive_output" --force
```

### Extract an encrypted zone drive or folder

Specify a destination using `--output DIR`. The destination must be separate from the source zone. It cannot be the zone itself, one of its parent directories, or a directory inside it. The program searches directly inside the source folder for matching ZAF files when you omit `--zaf`.

```sh
dezed --source /path/to/folder --output "archive_output"
dezed --source /path/to/folder --output "archive_output" --zaf Test.zaf
```

For automation or headless use, you can provide the access password using the `--password` argument.

```sh
dezed --source /path/to/folder --output "archive_output" --password "testpwd"
```

### Inspect an encrypted container or folder

`--info` reads public archive or zone metadata without a password. Use `--redact` to hide identifying details. Include `--zaf` to check whether the access file's public key matches an archive or zone recipient.

```sh
dezed --source Test.zed --info
dezed --source /path/to/folder --info --zaf Test.zaf
dezed --source /path/to/folder --info --redact
```

This produces the following output.

```text
ZoneCentral control metadata (unauthenticated)
Encryption: AES-CBC-CTS-3 - 256 bits
Format: 0100, structure 1
Label: [redacted]
Drive: [redacted]
Path: [redacted]

Accesses to this zone
  [redacted] (ZAF reference)
  [redacted] (ZAF reference)
```

### Password caching and locking

After a successful extraction, `dezed` caches a password entered at the prompt or supplied with `--password` in the per-user agent. A later extraction can reuse a cached password, with ZAF passwords scoped to their identities. Use `--no-cache` to skip reading and writing the cache for one extraction. Use `--ttl` to set the idle timeout for a new cache entry. The default is 15 minutes, and entries expire after at most eight hours.

```sh
dezed --source /path/to/folder --output "archive_output" --ttl 1h
dezed --source /path/to/folder --output "archive_output" --password "testpwd" --no-cache
```

Use `dezed --lock` to clear the password cache. On Windows, this also unmounts daemon drives. Use `dezed --remount` on Windows to retry those drives.

### Mount a ZoneCentral folder (Linux only)

On Linux, you can mount an encrypted zone using the `--mount` option. This exposes the unencrypted zone as a FUSE mountpoint under `"~/ZoneCentral Mounts"`.
To choose a mount location, pass `--mount DIR` with an existing empty directory.

```sh
dezed --source /path/to/zone --mount
```

The foreground mount prompts for its password without using the cache and exposes a read-only view to the mounting user.
To unmount, press Ctrl+C in the mount's terminal or run the following from another terminal.

```sh
fusermount3 -u "$HOME/ZoneCentral Mounts/zone"
```

### Personal access files

To inspect the key file itself, use `--zaf-info FILE` or `--info --zaf FILE` without an archive.

```sh
dezed --zaf-info Test.zaf --redact
```

This is the expected redacted output.

```text
ZAF access file information
Name: [redacted]
Public key: RSA - 3072 bits
Created on: [redacted]

Accesses to this key file
  [redacted] (ZAF reference)
  [redacted] (ZAF reference)
  [redacted] (password)
  [redacted] (password)
```

## Tests

The package scripts disable tests. For the standard Linux test build, run `sh scripts/linux/build.sh` from the repository root.

| Command                                                                 | What it tests                                                                                         | Required tools                                                                                                           |
| ----------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------ |
| `go -C libs/zc_core test ./...`                                         | Zone parsing, export, range reads, and writes                                                         | Go 1.27.1 or newer and a C compiler for cgo                                                                              |
| `ctest --test-dir build/linux --output-on-failure`                      | CLI and C++ unit tests                                                                                | CTest and a completed build in `build/linux`. The Unix extraction and session tests also require Python 3.9 or newer.    |
| `ctest --test-dir build/linux-fuse -R cli_mount --output-on-failure`    | FUSE mount integration                                                                                | CTest, Python 3.9 or newer, `fusermount3`, and a completed build in `build/linux-fuse` configured with `-DDEZED_FUSE=ON` |
| `go -C libs/zc_core test -run '^$' -bench BenchmarkZoneReads -benchmem` | Benchmarks streaming export, sequential range reads, and random range reads on an in-memory test file | Go 1.27.1 or newer and a C compiler for cgo                                                                              |

On Unix, the extraction and session tests require local test data. CTest reports a skip when the required test data is missing. Optional ZoneCentral test data covers redacted inspection and authenticated export. The session test uses a private runtime directory and needs permission to create Unix sockets.

Live mounting requires access to `/dev/fuse` and disposable ZoneCentral test data.

To build with sanitizers on Linux, configure a separate build directory with `-DDEZED_SANITIZERS=ON`.

## Scope and limitations

- **Archive formats.** `dezed` reads and extracts `.zed` versions `0100` (v1) and `0200` (v2). It supports AES-128, AES-192, and AES-256 with AES-CBC-STREAM or AES-CBC-CTS. The reader limits metadata to 64 MiB and each uncompressed archive file to 4 GiB. Archive creation, editing, and mounting are outside the CLI’s scope.
- **Passwords and keys.** Archive password records can use PKCS#12 with SHA-1 or SHA-256, or PBKDF2-HMAC-SHA-512. ZAF files must use wrapper version `0100`, structure version 1, and RSA keys from 2048 to 8192 bits. RSA recipients require PKCS#1 v1.5 wrapping. RSA-OAEP, non-RSA keys, standalone PEM keys, PKCS#12 certificate bundles, and hardware tokens are unsupported.
- **ZoneCentral folders.** Export and mounting require a root `.zcctl` with wrapper version `0100`, structure version 1, and AES-256-CBC-CTS-3. They also require a matching ZAF and a valid control seal. Direct password and X.509 recipients are visible in metadata only. Nested encrypted zones are unsupported.
- **Extraction destinations.** Zone export requires `--output` in a separate directory that neither contains the zone nor sits inside it. The destination filesystem must support hard links to publish new files. `--force` replaces regular files only. A failure while publishing can leave completed files and directories behind.
- **Mounting and writes.** The daemon handles USB volumes that the operating system has already mounted and requires a matching ZAF in the zone root. Linux uses FUSE 3 and offers read-only foreground mounts. Windows uses WinFsp and requires a free drive letter among `X:`, `Y:`, and `Z:`. Writable mounts protect control files and root ZAF files from modification.

## Clean-room implementation

`dezed` follows a strict clean-room implementation policy. All container parsing and cryptographic behavior is developed strictly from public technical standards, independent open-source specifications and implementations, and black-box verification against test fixtures — without decompiling, disassembling, or copying proprietary PRIM’X software.

## License

`dezed` is free software distributed under the **GNU General Public License v3.0 or later** (`GPL-3.0-or-later`). See [LICENSE](LICENSE) for the full license text. This copyleft license is compatible with the project’s current and planned dependencies (including BSD-3-Clause, Apache-2.0, zlib, and GPLv3 components such as WinFsp).

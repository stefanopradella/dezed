# dezed

`dezed` extracts a file from a PRIM’X `.zed` archive using the recipient’s password. The C++20 CLI calls a reusable `zc_core` library through a C API, leaving room for future ZoneCentral folder support.

## Build from scratch

The build requires CMake 3.20 or newer, a C and C++20 toolchain, and Go 1.27.1 or newer. CMake enables cgo and builds the reader into the executable. The first build downloads the Go modules pinned in `libs/zc_core/go.mod` and `go.sum`, unless they are already cached.

### Linux (Debian or Ubuntu)

Install CMake and the compiler toolchain.

```sh
sudo apt update
sudo apt install build-essential cmake
```

Install Go and confirm `go version` reports 1.27.1 or newer in the shell you will build from. [Go installation guide](https://go.dev/doc/install)

Run the build from the repository root. The executable is `build/dezed`.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
```

### Windows (MSYS2 UCRT64)

Install and update MSYS2, then open its **UCRT64** shell. Install the UCRT64 packages for Go, GCC, CMake, and Ninja. [MSYS2 setup](https://www.msys2.org/), [CMake in MSYS2](https://www.msys2.org/docs/cmake/)

```sh
pacman -S --needed mingw-w64-ucrt-x86_64-gcc mingw-w64-ucrt-x86_64-go \
  mingw-w64-ucrt-x86_64-cmake mingw-w64-ucrt-x86_64-ninja
```

Run the build from the repository root in the same shell. The executable is `build/dezed.exe`.

```sh
cmake -G Ninja -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
```

## Usage

From the repository root on Linux, run the command below with an archive named `Test.zed` in the current directory. On Windows, use `./build/dezed.exe` in the same command.

```sh
./build/dezed Test.zed
```

Once `dezed` is on `PATH`, run the command from the destination directory.

```sh
dezed Test.zed
```

Enter the archive password at the hidden terminal prompt, which accepts up to 1,024 UTF-8 bytes. Extraction writes the archive contents to the current directory by default. v0 supports one file at the archive root and requires a destination filesystem that supports hard links so it can publish the complete file without overwriting an existing entry.

## Core API

Include `zc_core.h` and link `zc_core`. Call `zc_extract` with an archive path, UTF-8 password bytes and their length, and an existing destination directory. The return value is `ZC_OK` on success or an error code from the header.

```c
int status = zc_extract((zc_extract_request){archive, password, password_length, "."});
```

v0 follows ZEDFREE’s password-extraction behavior. ZoneCentral-specific seals are outside the v0 scope. The core links `go-fde/zed` v0.4.0 (BSD-3-Clause) for archive reading and decryption. [Reader documentation](https://pkg.go.dev/github.com/go-fde/zed)

## Verify

Run `ctest --test-dir build --output-on-failure`. On Unix, the extraction test uses Python 3.9+ and local test data. To build with sanitizers on Linux, configure a separate build directory with `-DDEZED_SANITIZERS=ON`.

## Clean-room implementation

`dezed` follows a strict clean-room implementation policy. All container parsing and cryptographic behavior is developed strictly from public technical standards, independent open-source specifications and implementations, and black-box verification against test fixtures — without decompiling, disassembling, or copying proprietary PRIM’X software.

## License

`dezed` is free software distributed under the **GNU General Public License v3.0 or later** (`GPL-3.0-or-later`). See [LICENSE](LICENSE) for the full license text. This copyleft license is compatible with the project’s current and planned dependencies (including BSD-3-Clause, Apache-2.0, zlib, and GPLv3 components such as WinFsp).

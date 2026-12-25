#include "password_buffer.hpp"
#include "session.hpp"
#include "session_protocol.hpp"
#include "ttl.hpp"
#include "zone_unlock.hpp"
#include "zc_core.h"

#ifdef DEZED_FUSE
#include "fuse_mount.hpp"
#endif
#ifdef DEZED_DAEMON
#ifdef _WIN32
#include "windows/daemon_win.hpp"
#else
#include "linux/daemon_linux.hpp"
#endif
#endif

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <memory>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <termios.h>
#include <unistd.h>
#endif

namespace {

#ifdef _WIN32
using ArgumentCharacter = wchar_t;
#else
using ArgumentCharacter = char;
#endif
using Argument = std::basic_string_view<ArgumentCharacter>;

struct SessionOptions {
    bool disabled = false;
    std::uint32_t idleSeconds = session::DEFAULT_IDLE_SECONDS;
};

bool copyPassword(Argument value, PasswordBuffer<char>& password) {
    if (value.size() > MAX_PASSWORD_BYTES) {
        return false;
    }
    if (value.empty()) {
        return true;
    }
#ifdef _WIN32
    const int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
                                        static_cast<int>(value.size()), password.data.data(),
                                        MAX_PASSWORD_BYTES, nullptr, nullptr);
    if (size <= 0) {
        return false;
    }
    password.size = static_cast<std::size_t>(size);
#else
    std::ranges::copy(value, password.data.begin());
    password.size = value.size();
#endif
    return true;
}

#ifdef _WIN32
bool readPassword(PasswordBuffer<char>& password, bool keyFile) {
    const HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
    DWORD originalMode = 0;
    if (!GetConsoleMode(input, &originalMode) ||
        !SetConsoleMode(input, originalMode & ~(ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT))) {
        return false;
    }

    PasswordBuffer<wchar_t> wide;
    bool complete = false;
    std::cerr << (keyFile ? "ZAF password: " : "Password: ") << std::flush;
    for (;;) {
        wchar_t character = 0;
        DWORD count = 0;
        if (!ReadConsoleW(input, &character, 1, &count, nullptr) || count != 1 || character == 3) {
            break;
        }
        if (character == L'\r' || character == L'\n') {
            complete = true;
            break;
        }
        if (character == L'\b') {
            if (wide.size > 0) {
                --wide.size;
                if (wide.size > 0 && wide.data[wide.size] >= 0xdc00 && wide.data[wide.size] <= 0xdfff) {
                    --wide.size;
                }
            }
        } else if (wide.size < MAX_PASSWORD_BYTES) {
            wide.data[wide.size++] = character;
        } else {
            break;
        }
    }
    const bool restored = SetConsoleMode(input, originalMode);
    std::cerr << '\n';
    if (!complete || !restored) {
        return false;
    }
    return copyPassword({wide.data.data(), wide.size}, password);
}
#else
bool readPassword(PasswordBuffer<char>& password, bool keyFile) {
    termios original{};
    if (tcgetattr(STDIN_FILENO, &original) != 0) {
        return false;
    }
    termios hidden = original;
    hidden.c_iflag &= ~(IGNCR | INLCR);
    hidden.c_iflag |= ICRNL;
    hidden.c_lflag &= ~(ECHO | ECHONL | ISIG);
    hidden.c_lflag |= ICANON;
    // End the read on Ctrl-C so echo can be restored before returning.
    hidden.c_cc[VEOL] = 3;
    if (tcsetattr(STDIN_FILENO, TCSANOW, &hidden) != 0) {
        return false;
    }

    std::cerr << (keyFile ? "ZAF password: " : "Password: ") << std::flush;
    const auto size = read(STDIN_FILENO, password.data.data(), password.data.size());
    const bool complete = size > 0 && password.data[static_cast<std::size_t>(size) - 1] == '\n';
    const bool restored = tcsetattr(STDIN_FILENO, complete ? TCSANOW : TCSAFLUSH, &original) == 0;
    std::cerr << '\n';
    if (!complete || !restored) {
        return false;
    }
    password.size = static_cast<std::size_t>(size) - 1;
    return true;
}
#endif

bool terminalInput() {
#ifdef _WIN32
    DWORD mode = 0;
    return GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &mode) != 0;
#else
    return isatty(STDIN_FILENO) != 0;
#endif
}

bool getInputPassword(ArgumentCharacter* passwordArgument, PasswordBuffer<char>& password, bool keyFile) {
    if (passwordArgument == nullptr) {
        if (readPassword(password, keyFile)) {
            return true;
        }
        std::cerr << "dezed: could not read a password from the terminal\n";
        return false;
    }

    const Argument original{passwordArgument};
    Argument value = original;
    if (value.size() >= 2 && value.front() == '[' && value.back() == ']') {
        value.remove_prefix(1);
        value.remove_suffix(1);
    }
    const bool copied = copyPassword(value, password);
    clearPassword(passwordArgument, original.size());
    if (!copied) {
        std::cerr << "dezed: invalid password argument (maximum 1,024 UTF-8 bytes)\n";
    }
    return copied;
}

int archiveResult(int status, char* text = nullptr, bool zone = false) {
    const std::unique_ptr<char, decltype(&std::free)> report{text, &std::free};
    switch (status) {
    case ZC_OK:
        if (report) {
            std::cout << report.get() << std::flush;
            if (!std::cout) {
                std::cerr << "dezed: could not write source information\n";
                return EXIT_FAILURE;
            }
        }
        return EXIT_SUCCESS;
    case ZC_INVALID_ARGUMENT:
        std::cerr << (zone ? "dezed: invalid zone path, destination, or password input\n"
                           : "dezed: invalid archive path or password input\n");
        break;
    case ZC_INPUT_ERROR:
        std::cerr << (zone ? "dezed: could not open the zone control file\n" : "dezed: could not open the archive\n");
        break;
    case ZC_WRONG_PASSWORD:
        std::cerr << "dezed: incorrect password\n";
        break;
    case ZC_INVALID_ARCHIVE:
        std::cerr << (zone ? "dezed: invalid or damaged zone control file or unsafe zone entry\n"
                           : "dezed: invalid or damaged archive\n");
        break;
    case ZC_UNSUPPORTED:
        std::cerr << (zone ? "dezed: unsupported zone format, access method, or nested zone\n"
                           : "dezed: unsupported archive format or access method\n");
        break;
    case ZC_INVALID_KEYFILE:
        std::cerr << "dezed: could not read or unlock the ZAF key file\n";
        break;
    case ZC_NO_MATCHING_ACCESS:
        std::cerr << (zone ? "dezed: the ZAF key does not match a zone access entry\n"
                           : "dezed: the ZAF key does not match an archive access entry\n");
        break;
    case ZC_OUTPUT_EXISTS:
        std::cerr << "dezed: a conflicting output path already exists\n";
        break;
    case ZC_OUTPUT_ERROR:
        std::cerr << "dezed: could not write to the output directory\n";
        break;
    case ZC_ZONE_AUTHENTICATION_ERROR:
        std::cerr << "dezed: could not authenticate the zone control file with this ZAF\n";
        break;
    case ZC_ZONE_OUTPUT_OVERLAP:
        std::cerr << "dezed: the source zone and output directory must not overlap\n";
        break;
    default:
        std::cerr << (zone ? "dezed: could not read the zone file or write the output file\n"
                           : "dezed: could not read the archive payload or write the output file\n");
        break;
    }
    return EXIT_FAILURE;
}

int inspectSource(const char* source, const char* zaf, bool redact, bool zone) {
    const zc_zaf_request keyFile{source, zaf, nullptr, 0, nullptr, nullptr};
    char* report = nullptr;
    const int status = zaf == nullptr ? zc_info({source, nullptr, 0, redact}, &report)
                                      : zc_info_with_zaf(keyFile, redact, &report);
    return archiveResult(status, report, zone);
}

int runSource(const char* archivePath, const char* outputDirectory, const char* zafPath,
              ArgumentCharacter* passwordArgument, bool overwrite,
              const SessionOptions& options, bool zone) {
    static_assert(ZC_ZAF_SCOPE_SIZE == session::ZAF_SCOPE_BYTES);
    std::array<std::uint8_t, ZC_ZAF_SCOPE_SIZE> identity{};
    std::span<const std::uint8_t> scope;
    zc_zaf_request keyFile{archivePath, zafPath, nullptr, 0, nullptr, outputDirectory};
    if (zafPath != nullptr) {
        const int status = zc_zaf_prepare(keyFile, identity.data());
        if (status != ZC_OK) {
            return archiveResult(status, nullptr, zone);
        }
        keyFile.scope = identity.data();
        scope = identity;
    }

    int status = ZC_INVALID_ARGUMENT;
    {
        PasswordBuffer<char> password;
        const auto usePassword = [&] {
            if (zafPath != nullptr) {
                keyFile.password = password.data.data();
                keyFile.password_length = password.size;
                return zc_extract_with_zaf_options(keyFile, overwrite);
            }
            return zc_extract_with_options({archivePath, password.data.data(), password.size, outputDirectory},
                                           overwrite);
        };
        auto cached = session::Result::missing;
        if (!options.disabled && passwordArgument == nullptr) {
            cached = session::get(password, scope);
            if (cached == session::Result::error) {
                std::cerr << "dezed: could not read the session cache\n";
            }
        }
        bool needInput = cached != session::Result::ok;
        if (!needInput) {
            status = usePassword();
            needInput = status == ZC_WRONG_PASSWORD && terminalInput();
            if (needInput) {
                std::cerr << (zone ? "dezed: cached password did not unlock this zone, prompting...\n"
                                   : "dezed: cached password did not unlock this archive; prompting...\n");
            }
        }
        if (needInput) {
            password.clear();
            if (!getInputPassword(passwordArgument, password, zafPath != nullptr)) {
                return EXIT_FAILURE;
            }
            status = usePassword();
            if (status == ZC_OK && !options.disabled &&
                session::put(password, options.idleSeconds, scope) != session::Result::ok) {
                std::cerr << "dezed: could not cache the password for this session\n";
            }
        }
    }
    return archiveResult(status, nullptr, zone);
}

int lockSession() {
    bool ok = true;
#ifdef DEZED_DAEMON
#ifdef _WIN32
    if (!dezed::daemon::lockWindowsDaemonMounts()) {
#else
    if (!dezed::daemon::lockLinuxDaemonMounts()) {
#endif
        std::cerr << "dezed: could not unmount daemon drives\n";
        ok = false;
    }
#endif
    if (session::lock() == session::Result::error) {
        std::cerr << "dezed: could not lock the session agent\n";
        ok = false;
    }
    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}

std::uint32_t parseTtl(Argument value) {
#ifdef _WIN32
    return dezed::parseTtlSecondsWide(value);
#else
    return dezed::parseTtlSeconds(value);
#endif
}

int usage(bool help) {
    auto& output = help ? std::cout : std::cerr;
    output << "Usage: dezed [OPTIONS] --source PATH\n"
           << "       dezed [OPTIONS] ARCHIVE.zed\n"
           << "       dezed --zaf-info FILE [--redact]\n"
           << "       dezed --info --zaf FILE [--redact]\n"
           << "       dezed --lock\n"
#ifdef DEZED_DAEMON
           << "       dezed --remount\n"
#endif
#ifdef DEZED_FUSE
           << "       dezed --source ZONE [--zaf FILE] --mount [DIR]\n"
#endif
           << '\n'
           << "  --source PATH        Select an archive or ZoneCentral zone root\n"
           << "  --output DIR         Extract into DIR (required for zones, defaults to . for archives)\n"
           << "  --force              Overwrite existing regular files at extracted paths\n"
           << "  --password PASSWORD  Supply a password for extraction, optionally as '[PASSWORD]'\n"
           << "  --zaf FILE           Select a ZAF identity for an archive or zone\n"
           << "  --info               Show public archive or zone metadata without a password\n"
           << "  --zaf-info FILE      Show public ZAF metadata without a password\n"
           << "  --redact             Hide identifying details in the info report\n"
#ifdef DEZED_FUSE
           << "  --mount [DIR]        Mount read-only under ~/ZoneCentral Mounts or at DIR\n"
#endif
           << "  --no-cache           Skip reading and writing the password cache for this extraction\n"
           << "  --ttl DURATION       Idle timeout for new cache entries (10s to 24h, default 15m)\n"
#ifdef DEZED_DAEMON
           << "  --lock               Clear the password cache and unmount daemon drives\n"
           << "  --remount            Retry locked daemon drives\n"
#else
           << "  --lock               Clear the password cache\n"
#endif
           << "  --version            Show version, copyright, and license\n"
           << "  --help               Show this help\n\n"
           << "Zone export without --zaf searches the source directory for ZAF files.\n"
           << "Passwords used for successful extractions are cached by default.\n";
    return help ? EXIT_SUCCESS : EXIT_FAILURE;
}

int checkSource(const std::filesystem::path& source, bool& zone) {
    std::error_code error;
    const auto sourceStatus = std::filesystem::status(source, error);
    if (error) {
        std::cerr << "dezed: could not access the source path\n";
    } else if (std::filesystem::is_regular_file(sourceStatus)) {
        return EXIT_SUCCESS;
    } else if (std::filesystem::is_directory(sourceStatus)) {
        const auto controlStatus = std::filesystem::symlink_status(source / ".zcctl", error);
        if (controlStatus.type() == std::filesystem::file_type::not_found) {
            std::cerr << "dezed: no .zcctl in the source directory. Specify the ZoneCentral zone root.\n";
        } else if (error) {
            std::cerr << "dezed: could not inspect the source directory's .zcctl file\n";
        } else if (!std::filesystem::is_regular_file(controlStatus)) {
            std::cerr << "dezed: the source directory's .zcctl must be a regular file\n";
        } else {
            zone = true;
            return EXIT_SUCCESS;
        }
    } else {
        std::cerr << "dezed: the source must be an archive file or a zone directory\n";
    }
    return EXIT_FAILURE;
}

#ifdef _WIN32
std::string utf8Path(const wchar_t* path) {
    const int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, path, -1, nullptr, 0, nullptr, nullptr);
    if (size <= 1) {
        return {};
    }
    std::string utf8(static_cast<std::size_t>(size), '\0');
    if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, path, -1, utf8.data(), size, nullptr, nullptr)) {
        return {};
    }
    utf8.pop_back();
    return utf8;
}
#endif

template <typename Operation>
int runDiscoveredZone(const std::filesystem::path& sourcePath, const char* source,
                      ArgumentCharacter* passwordArgument, const SessionOptions& options, Operation perform) {
    const auto discovery = dezed::discoverZoneCandidates(sourcePath, source);
    if (discovery.status != dezed::ZoneProbeStatus::ok) {
        if (discovery.status == dezed::ZoneProbeStatus::ioError && discovery.coreStatus == ZC_INPUT_ERROR) {
            std::cerr << "dezed: could not list ZAF files in the source directory\n";
            return EXIT_FAILURE;
        }
        if (discovery.status != dezed::ZoneProbeStatus::noMatchingIdentity && discovery.coreStatus != ZC_OK) {
            return archiveResult(discovery.coreStatus, nullptr, true);
        }
        std::cerr << "dezed: no ZAF file in the source directory matches the zone. Use --zaf FILE to specify one.\n";
        return EXIT_FAILURE;
    }

    dezed::SystemSessionCache cache;
    const bool allowCache = !options.disabled;
    const dezed::ZoneUnlockOptions unlockOptions{
        .allowCacheRead = allowCache && passwordArgument == nullptr,
        .allowCacheWrite = allowCache,
        .promptOnStaleCache = terminalInput(),
        .ttlSeconds = options.idleSeconds,
    };
    const auto prompt = [&](bool, PasswordBuffer<char>& password) {
        return getInputPassword(passwordArgument, password, true) ? dezed::UnlockPromptStatus::ok
                                                                  : dezed::UnlockPromptStatus::error;
    };
    const auto result = dezed::unlockZoneWithCandidates(source, discovery.candidates, cache, unlockOptions, prompt, perform);
    if (result.cacheReadError) {
        std::cerr << "dezed: could not read the session cache\n";
    }
    if (result.cacheWriteError) {
        std::cerr << "dezed: could not cache the password for this session\n";
    }
    if (!result.ok && result.coreStatus == ZC_INVALID_ARGUMENT) {
        return EXIT_FAILURE;
    }
    return archiveResult(result.ok ? ZC_OK : result.coreStatus, nullptr, true);
}

#ifdef DEZED_FUSE
int mountZone(const char* source, const char* zaf, const char* requestedMountPoint) {
    std::filesystem::path mountPoint;
    if (requestedMountPoint != nullptr && !validateFuseMountPoint(source, requestedMountPoint, mountPoint)) {
        return EXIT_FAILURE;
    }

    zc_zone_handle zone = 0;
    if (zaf == nullptr) {
        const int result = runDiscoveredZone(source, source, nullptr, SessionOptions{.disabled = true},
                                             [&](zc_zaf_request request) { return zc_zone_open(request, &zone); });
        if (result != EXIT_SUCCESS) {
            return result;
        }
    } else {
        std::array<std::uint8_t, ZC_ZAF_SCOPE_SIZE> identity{};
        zc_zaf_request request{source, zaf, nullptr, 0, nullptr, nullptr};
        const int status = zc_zaf_prepare(request, identity.data());
        if (status != ZC_OK) {
            return archiveResult(status, nullptr, true);
        }
        PasswordBuffer<char> password;
        if (!getInputPassword(nullptr, password, true)) {
            return EXIT_FAILURE;
        }
        request.scope = identity.data();
        request.password = password.data.data();
        request.password_length = password.size;
        const int openStatus = zc_zone_open(request, &zone);
        if (openStatus != ZC_OK) {
            return archiveResult(openStatus, nullptr, true);
        }
    }
    int result = EXIT_FAILURE;
    if (requestedMountPoint != nullptr || createDefaultFuseMountPoint(source, mountPoint)) {
        result = runFuseMount(zone, source, mountPoint);
    }
    if (zc_zone_close(zone) != ZC_OK) {
        std::cerr << "dezed: could not close the zone\n";
        return EXIT_FAILURE;
    }
    return result;
}
#endif

int run(int argc, ArgumentCharacter** argv) {
    const auto matches = [](Argument arg, std::string_view option) {
        return std::ranges::equal(arg, option);
    };
    if (argc == 2 && matches(argv[1], "--run-agent")) {
        return session::runAgent();
    }
    if (argc == 2 && matches(argv[1], "--version")) {
        std::cout << "dezed " DEZED_VERSION "\n"
                  << "Copyright (C) 2026 Stefano Pradella\n"
                  << "License GPL-3.0-or-later\n";
        return std::cout ? EXIT_SUCCESS : EXIT_FAILURE;
    }
    if (argc == 2 && matches(argv[1], "--lock")) {
        return lockSession();
    }
#ifdef DEZED_DAEMON
    if (argc == 2 && matches(argv[1], "--remount")) {
#ifdef _WIN32
        if (!dezed::daemon::remountWindowsDaemonMounts()) {
#else
        if (!dezed::daemon::remountLinuxDaemonMounts()) {
#endif
            std::cerr << "dezed: could not contact a running daemon to remount drives\n";
            return EXIT_FAILURE;
        }
        return EXIT_SUCCESS;
    }
#endif
#ifdef DEZED_DAEMON
    if (argc == 2 && matches(argv[1], "--run-daemon")) {
#ifdef _WIN32
        return dezed::daemon::runWindowsDaemon();
#else
        return dezed::daemon::runLinuxDaemon();
#endif
    }
    if (argc == 2 && matches(argv[1], "--run-mount-worker")) {
#ifdef _WIN32
        return dezed::daemon::runWindowsMountWorker();
#else
        return dezed::daemon::runLinuxMountWorker();
#endif
    }
#endif

    ArgumentCharacter* sourcePath = nullptr;
    ArgumentCharacter* outputDirectory = nullptr;
    ArgumentCharacter* mountPoint = nullptr;
    ArgumentCharacter* passwordArgument = nullptr;
    ArgumentCharacter* zafPath = nullptr;
    ArgumentCharacter* zafInfoPath = nullptr;
    ArgumentCharacter* ttlArgument = nullptr;
    bool parseOptions = true;
    bool mountRequested = false;
    bool showInfo = false;
    bool redact = false;
    bool overwrite = false;
    bool noCache = false;
    for (int i = 1; i < argc; ++i) {
        const Argument arg = argv[i];
        if (parseOptions && arg.starts_with('-')) {
            if (matches(arg, "--")) {
                parseOptions = false;
                continue;
            }
            if (matches(arg, "--help")) {
                return usage(true);
            }
            if (matches(arg, "--info")) {
                if (showInfo) {
                    return usage(false);
                }
                showInfo = true;
                continue;
            }
            if (matches(arg, "--redact")) {
                if (redact) {
                    return usage(false);
                }
                redact = true;
                continue;
            }
            if (matches(arg, "--force")) {
                if (overwrite) {
                    return usage(false);
                }
                overwrite = true;
                continue;
            }
            if (matches(arg, "--no-cache")) {
                if (noCache) {
                    return usage(false);
                }
                noCache = true;
                continue;
            }
            const auto separator = arg.find('=');
            const Argument option = arg.substr(0, separator);
            const bool isPassword = matches(option, "--password");
            ArgumentCharacter** target;
            if (isPassword) {
                target = &passwordArgument;
            } else if (matches(option, "--source")) {
                target = &sourcePath;
            } else if (matches(option, "--output")) {
                target = &outputDirectory;
            } else if (matches(option, "--mount")) {
                if (mountRequested) {
                    return usage(false);
                }
                mountRequested = true;
                if (separator == Argument::npos && (i + 1 == argc || argv[i + 1][0] == '-')) {
                    continue;
                }
                target = &mountPoint;
            } else if (matches(option, "--zaf")) {
                target = &zafPath;
            } else if (matches(option, "--zaf-info")) {
                target = &zafInfoPath;
            } else if (matches(option, "--ttl")) {
                target = &ttlArgument;
            } else {
                return usage(false);
            }
            auto*& value = *target;
            if (value != nullptr) {
                return usage(false);
            }
            if (separator == Argument::npos) {
                if (++i == argc || (!isPassword && argv[i][0] == '-')) {
                    return usage(false);
                }
                value = argv[i];
            } else {
                value = argv[i] + separator + 1;
            }
            if (!isPassword && *value == '\0') {
                return usage(false);
            }
        } else {
            if (sourcePath != nullptr || arg.empty()) {
                return usage(false);
            }
            sourcePath = argv[i];
        }
    }
    if (mountRequested) {
#ifdef DEZED_FUSE
        if (sourcePath == nullptr || outputDirectory != nullptr ||
            passwordArgument != nullptr || zafInfoPath != nullptr || ttlArgument != nullptr ||
            showInfo || redact || overwrite || noCache) {
            return usage(false);
        }
        bool zone = false;
        if (checkSource(sourcePath, zone) != EXIT_SUCCESS) {
            return EXIT_FAILURE;
        }
        if (!zone) {
            std::cerr << "dezed: --mount requires a ZoneCentral source directory\n";
            return EXIT_FAILURE;
        }
        return mountZone(sourcePath, zafPath, mountPoint);
#else
        std::cerr << "dezed: --mount requires a Linux build with DEZED_FUSE=ON\n";
        return EXIT_FAILURE;
#endif
    }
    const bool showZAF = zafInfoPath != nullptr || (showInfo && zafPath != nullptr && sourcePath == nullptr);
    if ((showInfo || showZAF) && (outputDirectory != nullptr || overwrite || passwordArgument != nullptr ||
                                noCache || ttlArgument != nullptr)) {
        return usage(false);
    }
    if (showZAF) {
        if (sourcePath != nullptr || (zafInfoPath != nullptr && zafPath != nullptr)) {
            return usage(false);
        }
        if (zafInfoPath != nullptr) {
            zafPath = zafInfoPath;
        }
    } else if (sourcePath == nullptr || (redact && !showInfo)) {
        return usage(false);
    }

#ifdef _WIN32
    const std::string sourceUtf8 = sourcePath == nullptr ? "" : utf8Path(sourcePath);
    const std::string destinationUtf8 = outputDirectory == nullptr ? "." : utf8Path(outputDirectory);
    const std::string zafUtf8 = zafPath == nullptr ? "" : utf8Path(zafPath);
    if ((sourcePath != nullptr && sourceUtf8.empty()) || destinationUtf8.empty() ||
        (zafPath != nullptr && zafUtf8.empty())) {
        std::cerr << "dezed: invalid source, output, or ZAF path\n";
        return EXIT_FAILURE;
    }
    const char* source = sourcePath == nullptr ? nullptr : sourceUtf8.c_str();
    const char* zaf = zafPath == nullptr ? nullptr : zafUtf8.c_str();
    const char* destination = destinationUtf8.c_str();
#else
    const char* source = sourcePath;
    const char* zaf = zafPath;
    const char* destination = outputDirectory == nullptr ? "." : outputDirectory;
#endif
    if (showZAF) {
        char* report = nullptr;
        const zc_zaf_request request{nullptr, zaf, nullptr, 0, nullptr, nullptr};
        const int status = zc_zaf_info(request, redact, &report);
        return archiveResult(status, report);
    }
    bool zone = false;
    const int sourceStatus = checkSource(sourcePath, zone);
    if (sourceStatus != EXIT_SUCCESS) {
        return sourceStatus;
    }
    if (showInfo) {
        return inspectSource(source, zaf, redact, zone);
    }
    if (zone && outputDirectory == nullptr) {
        std::cerr << "dezed: exporting a ZoneCentral zone requires --output DIR\n";
        return EXIT_FAILURE;
    }
    const auto ttl = ttlArgument == nullptr ? session::DEFAULT_IDLE_SECONDS : parseTtl(ttlArgument);
    if (ttl == 0) {
        std::cerr << "dezed: --ttl must be between 10s and 24h\n";
        return EXIT_FAILURE;
    }
    const char* disableVariable = std::getenv("DEZED_NO_SESSION");
    const SessionOptions options{
        .disabled = noCache || (disableVariable != nullptr && std::string_view(disableVariable) == "1"),
        .idleSeconds = ttl,
    };
    if (zone && zaf == nullptr) {
        return runDiscoveredZone(sourcePath, source, passwordArgument, options, [&](zc_zaf_request request) {
            request.output_directory = destination;
            return zc_extract_with_zaf_options(request, overwrite);
        });
    }
    return runSource(source, destination, zaf, passwordArgument, overwrite, options, zone);
}

} // namespace

#ifdef _WIN32
int wmain(int argc, wchar_t** argv) {
    return run(argc, argv);
}
#else
int main(int argc, char** argv) {
    return run(argc, argv);
}
#endif

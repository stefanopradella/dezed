#include "password_buffer.hpp"
#include "session.hpp"
#include "session_protocol.hpp"
#include "zc_core.h"

#ifdef DEZED_FUSE
#include "fuse_mount.hpp"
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
    bool cacheArgument = false;
    std::uint32_t idleSeconds = session::DEFAULT_IDLE_SECONDS;
};

enum class SessionCommand { none, unlock, lock, status };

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

int inspectZone(const char* source, const char* zaf, bool redact) {
    const zc_zaf_request keyFile{source, zaf, nullptr, 0, nullptr, nullptr};
    char* report = nullptr;
    const int status = zaf == nullptr ? zc_info({source, nullptr, 0, redact}, &report)
                                      : zc_info_with_zaf(keyFile, redact, &report);
    return archiveResult(status, report, true);
}

int runSource(const char* archivePath, const char* outputDirectory, const char* zafPath,
              ArgumentCharacter* passwordArgument, bool showInfo, bool redact, bool overwrite,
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
    char* text = nullptr;
    {
        PasswordBuffer<char> password;
        const auto usePassword = [&] {
            if (zafPath != nullptr) {
                keyFile.password = password.data.data();
                keyFile.password_length = password.size;
                return showInfo ? zc_info_with_zaf(keyFile, redact, &text)
                                : zc_extract_with_zaf_options(keyFile, overwrite);
            }
            if (showInfo) {
                return zc_info({archivePath, password.data.data(), password.size, redact}, &text);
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
            if (status == ZC_OK && !options.disabled && (passwordArgument == nullptr || options.cacheArgument) &&
                session::put(password, options.idleSeconds, scope) != session::Result::ok) {
                std::cerr << "dezed: could not cache the password for this session\n";
            }
        }
    }
    return archiveResult(status, text, zone);
}

int runSessionCommand(SessionCommand command, const char* zafPath, ArgumentCharacter* passwordArgument,
                      const SessionOptions& options) {
    if (command == SessionCommand::unlock) {
        if (options.disabled) {
            std::cerr << "dezed: session caching is disabled\n";
            return EXIT_FAILURE;
        }
        std::array<std::uint8_t, ZC_ZAF_SCOPE_SIZE> identity{};
        std::span<const std::uint8_t> scope;
        zc_zaf_request keyFile{nullptr, zafPath, nullptr, 0, nullptr, nullptr};
        if (zafPath != nullptr) {
            const int status = zc_zaf_prepare(keyFile, identity.data());
            if (status != ZC_OK) {
                return archiveResult(status);
            }
            keyFile.scope = identity.data();
            scope = identity;
        }
        PasswordBuffer<char> password;
        if (!getInputPassword(passwordArgument, password, zafPath != nullptr)) {
            return EXIT_FAILURE;
        }
        if (zafPath != nullptr) {
            keyFile.password = password.data.data();
            keyFile.password_length = password.size;
            const int status = zc_zaf_verify(keyFile);
            if (status != ZC_OK) {
                return archiveResult(status);
            }
        }
        if (session::put(password, options.idleSeconds, scope) != session::Result::ok) {
            std::cerr << "dezed: could not start or update the session agent\n";
            return EXIT_FAILURE;
        }
        return EXIT_SUCCESS;
    }
    if (command == SessionCommand::lock) {
        if (session::lock() == session::Result::error) {
            std::cerr << "dezed: could not lock the session agent\n";
            return EXIT_FAILURE;
        }
        return EXIT_SUCCESS;
    }

    session::Status info;
    const auto status = session::status(info);
    if (status == session::Result::error) {
        std::cerr << "dezed: could not query the session agent\n";
        return EXIT_FAILURE;
    }
    if (status == session::Result::missing) {
        std::cout << "Session: inactive\nEntries: 0\nRemaining TTL: 0s\n";
    } else {
        std::cout << "Session: active\nEntries: " << info.entries << "\nRemaining TTL: " << info.minimumSeconds << 's';
        if (info.maximumSeconds != info.minimumSeconds) {
            std::cout << " to " << info.maximumSeconds << 's';
        }
        std::cout << '\n';
    }
    return EXIT_SUCCESS;
}

std::uint32_t parseTtl(Argument value) {
    if (value.empty()) {
        return 0;
    }
    std::uint32_t multiplier = 1;
    switch (value.back()) {
    case 'h': multiplier = 3600; value.remove_suffix(1); break;
    case 'm': multiplier = 60; value.remove_suffix(1); break;
    case 's': value.remove_suffix(1); break;
    default: break;
    }
    std::uint32_t number = 0;
    for (const auto digit : value) {
        if (digit < '0' || digit > '9' || number > session::MAX_TTL_SECONDS) {
            return 0;
        }
        number = 10 * number + static_cast<std::uint32_t>(digit - '0');
    }
    if (number > session::MAX_TTL_SECONDS / multiplier) {
        return 0;
    }
    const auto seconds = number * multiplier;
    return seconds >= session::MIN_IDLE_SECONDS ? seconds : 0;
}

int usage(bool help) {
    auto& output = help ? std::cout : std::cerr;
    output << "Usage: dezed [OPTIONS] --source PATH\n"
           << "       dezed [OPTIONS] ARCHIVE.zed\n"
           << "       dezed --zaf-info FILE [-r]\n"
           << "       dezed --unlock [--zaf FILE] [--ttl DURATION] [-p PASSWORD]\n"
           << "       dezed --lock\n"
           << "       dezed --session-status\n"
#ifdef DEZED_FUSE
           << "       dezed --source ZONE [--zaf FILE] --mount [DIR]\n"
#endif
           << '\n'
           << "  -i, --info               Show archive properties or inspect zone metadata\n"
           << "  -k, --keyfile FILE       Use a ZAF identity for an archive or zone (alias --zaf)\n"
           << "      --zaf-info FILE      Show ZAF properties without a password\n"
           << "      --source PATH        Select an archive or ZoneCentral zone root\n"
           << "  -p, --password PASSWORD  Supply a password for automation, optionally as '[PASSWORD]'\n"
           << "  -o, --output DIR         Extract into DIR (default is the current directory)\n"
#ifdef DEZED_FUSE
           << "      --mount [DIR]        Mount read-only under ~/ZoneCentral Mounts or at DIR\n"
#endif
           << "      --force              Overwrite existing files at extracted paths\n"
           << "  -r, --redact             Hide identifying details in the info report\n"
           << "  -h, --help               Show this help\n\n"
           << "  -s, --session            Cache a command-line password after success\n"
           << "      --no-session         Bypass the session cache for this command\n"
           << "      --ttl DURATION       Idle timeout for new entries (10s to 24h, default 15m)\n"
           << "      --unlock             Cache a password from a hidden prompt or -p\n"
           << "      --lock               Clear and stop the session agent\n"
           << "      --session-status     Show whether the agent is active and its remaining TTL\n\n"
           << "Zone export without --zaf searches the source directory for ZAF files.\n"
           << "Interactive passwords are cached after success. Use --no-session for a one-off prompt.\n"
           << "Passwords typed at the prompt stay out of command-line arguments.\n";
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

struct ZoneZaf {
    std::string path;
    std::array<std::uint8_t, ZC_ZAF_SCOPE_SIZE> scope{};
};

bool retryZoneZaf(int status) {
    return status == ZC_NO_MATCHING_ACCESS || status == ZC_INVALID_KEYFILE ||
           status == ZC_WRONG_PASSWORD || status == ZC_ZONE_AUTHENTICATION_ERROR;
}

template <typename Operation>
int runDiscoveredZone(const std::filesystem::path& sourcePath, const char* source,
                      ArgumentCharacter* passwordArgument, const SessionOptions& options, Operation perform) {
    std::vector<ZoneZaf> keys;
    int preparationError = ZC_OK;
    std::error_code error;
    for (std::filesystem::directory_iterator entry{sourcePath, error}, end; !error && entry != end;
         entry.increment(error)) {
        const auto& path = entry->path();
        const auto extension = path.extension().native();
        if (extension.size() != 4 || extension[0] != '.' ||
            (extension[1] != 'z' && extension[1] != 'Z') ||
            (extension[2] != 'a' && extension[2] != 'A') ||
            (extension[3] != 'f' && extension[3] != 'F')) {
            continue;
        }
        std::error_code statusError;
        if (!std::filesystem::is_regular_file(entry->symlink_status(statusError))) {
            continue;
        }
#ifdef _WIN32
        auto keyPath = utf8Path(path.c_str());
        if (keyPath.empty()) {
            continue;
        }
#else
        auto keyPath = path.native();
#endif
        ZoneZaf key{std::move(keyPath)};
        const zc_zaf_request request{source, key.path.c_str(), nullptr, 0, nullptr, nullptr};
        const int status = zc_zaf_prepare(request, key.scope.data());
        if (status == ZC_OK) {
            keys.push_back(std::move(key));
        } else if (preparationError == ZC_OK && status != ZC_INVALID_KEYFILE && status != ZC_NO_MATCHING_ACCESS) {
            preparationError = status;
        }
    }
    if (error) {
        std::cerr << "dezed: could not list ZAF files in the source directory\n";
        return EXIT_FAILURE;
    }

    if (keys.empty()) {
        if (preparationError != ZC_OK) {
            return archiveResult(preparationError, nullptr, true);
        }
        std::cerr << "dezed: no ZAF file in the source directory matches the zone. Use --zaf FILE to specify one.\n";
        return EXIT_FAILURE;
    }

    std::ranges::sort(keys, {}, &ZoneZaf::path);
    PasswordBuffer<char> password;
    const auto tryKeys = [&](bool cached) -> int {
        int failure = ZC_NO_MATCHING_ACCESS;
        for (const auto& key : keys) {
            if (cached) {
                password.clear();
                const auto result = session::get(password, key.scope);
                if (result == session::Result::error) {
                    std::cerr << "dezed: could not read the session cache\n";
                    break;
                }
                if (result != session::Result::ok) {
                    continue;
                }
            }
            const zc_zaf_request request{source, key.path.c_str(), password.data.data(), password.size,
                                         key.scope.data(), nullptr};
            const int status = perform(request);
            if (status == ZC_OK && !cached && !options.disabled &&
                (passwordArgument == nullptr || options.cacheArgument) &&
                session::put(password, options.idleSeconds, key.scope) != session::Result::ok) {
                std::cerr << "dezed: could not cache the password for this session\n";
            }
            if (!retryZoneZaf(status)) {
                return status;
            }
            if (status == ZC_ZONE_AUTHENTICATION_ERROR ||
                (status == ZC_WRONG_PASSWORD && failure != ZC_ZONE_AUTHENTICATION_ERROR) ||
                (status == ZC_INVALID_KEYFILE && failure == ZC_NO_MATCHING_ACCESS)) {
                failure = status;
            }
        }
        return failure;
    };
    if (!options.disabled && passwordArgument == nullptr) {
        const int status = tryKeys(true);
        if (!retryZoneZaf(status) || (status != ZC_NO_MATCHING_ACCESS && !terminalInput())) {
            return archiveResult(status, nullptr, true);
        }
    }
    password.clear();
    if (!getInputPassword(passwordArgument, password, true)) {
        return EXIT_FAILURE;
    }
    return archiveResult(tryKeys(false), nullptr, true);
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
    bool noSession = false;
    bool cacheArgument = false;
    SessionCommand command = SessionCommand::none;
    for (int i = 1; i < argc; ++i) {
        const Argument arg = argv[i];
        if (parseOptions && arg.starts_with('-')) {
            if (matches(arg, "--")) {
                parseOptions = false;
                continue;
            }
            if (matches(arg, "--help") || matches(arg, "-h")) {
                return usage(true);
            }
            if (matches(arg, "--info") || matches(arg, "-i")) {
                if (showInfo) {
                    return usage(false);
                }
                showInfo = true;
                continue;
            }
            if (matches(arg, "--redact") || matches(arg, "-r")) {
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
            if (matches(arg, "--no-session") || matches(arg, "--session") || matches(arg, "-s")) {
                bool& switchValue = matches(arg, "--no-session") ? noSession : cacheArgument;
                if (switchValue) {
                    return usage(false);
                }
                switchValue = true;
                continue;
            }
            if (matches(arg, "--unlock") || matches(arg, "--lock") || matches(arg, "--session-status")) {
                if (command != SessionCommand::none) {
                    return usage(false);
                }
                if (matches(arg, "--unlock")) {
                    command = SessionCommand::unlock;
                } else if (matches(arg, "--lock")) {
                    command = SessionCommand::lock;
                } else {
                    command = SessionCommand::status;
                }
                continue;
            }
            const auto separator = arg.find('=');
            const Argument option = arg.substr(0, separator);
            const bool isPassword = matches(option, "--password") || matches(option, "-p");
            ArgumentCharacter** target;
            if (isPassword) {
                target = &passwordArgument;
            } else if (matches(option, "--source")) {
                target = &sourcePath;
            } else if (matches(option, "--output") || matches(option, "-o")) {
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
            } else if (matches(option, "--zaf") || matches(option, "--keyfile") || matches(option, "-k")) {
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
            showInfo || redact || overwrite || cacheArgument || command != SessionCommand::none) {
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
    const char* disableVariable = std::getenv("DEZED_NO_SESSION");
    const bool disabled = noSession || (disableVariable != nullptr && std::string_view(disableVariable) == "1");
    if (disabled && cacheArgument) {
        return usage(false);
    }
    const auto ttl = ttlArgument == nullptr ? session::DEFAULT_IDLE_SECONDS : parseTtl(ttlArgument);
    if (ttl == 0) {
        std::cerr << "dezed: --ttl must be between 10s and 24h\n";
        return usage(false);
    }
    const SessionOptions options{disabled, cacheArgument, ttl};
    const bool showZAF = zafInfoPath != nullptr || (showInfo && zafPath != nullptr && sourcePath == nullptr);
    if (showZAF) {
        if (command != SessionCommand::none || sourcePath != nullptr || outputDirectory != nullptr || overwrite ||
            passwordArgument != nullptr || cacheArgument || ttlArgument != nullptr ||
            (zafInfoPath != nullptr && zafPath != nullptr)) {
            return usage(false);
        }
        if (zafInfoPath != nullptr) {
            zafPath = zafInfoPath;
        }
    }
    if (command != SessionCommand::none) {
        if (sourcePath != nullptr || outputDirectory != nullptr || overwrite || showInfo || redact ||
            cacheArgument || noSession ||
            (command != SessionCommand::unlock && (ttlArgument != nullptr || passwordArgument != nullptr || zafPath != nullptr))) {
            return usage(false);
        }
    } else if (!showZAF &&
               (sourcePath == nullptr || (showInfo && (outputDirectory != nullptr || overwrite)) ||
                (redact && !showInfo))) {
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
    if (command != SessionCommand::none) {
        return runSessionCommand(command, zaf, passwordArgument, options);
    }
    bool zone = false;
    const int sourceStatus = checkSource(sourcePath, zone);
    if (sourceStatus != EXIT_SUCCESS) {
        return sourceStatus;
    }
    if (zone && showInfo) {
        if (passwordArgument != nullptr) {
            return usage(false);
        }
        return inspectZone(source, zaf, redact);
    }
    if (zone && zaf == nullptr) {
        return runDiscoveredZone(sourcePath, source, passwordArgument, options, [&](zc_zaf_request request) {
            request.output_directory = destination;
            return zc_extract_with_zaf_options(request, overwrite);
        });
    }
    return runSource(source, destination, zaf, passwordArgument, showInfo, redact, overwrite, options, zone);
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

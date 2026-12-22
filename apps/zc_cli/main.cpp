#include "password_buffer.hpp"
#include "session.hpp"
#include "session_protocol.hpp"
#include "zc_core.h"

#include <algorithm>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <string>
#include <string_view>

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

int archiveResult(int status, char* text = nullptr) {
    const std::unique_ptr<char, decltype(&std::free)> report{text, &std::free};
    switch (status) {
    case ZC_OK:
        if (report) {
            std::cout << report.get() << std::flush;
            if (!std::cout) {
                std::cerr << "dezed: could not write archive information\n";
                return EXIT_FAILURE;
            }
        }
        return EXIT_SUCCESS;
    case ZC_INVALID_ARGUMENT:
        std::cerr << "dezed: invalid archive path or password input\n";
        break;
    case ZC_INPUT_ERROR:
        std::cerr << "dezed: could not open the archive\n";
        break;
    case ZC_WRONG_PASSWORD:
        std::cerr << "dezed: incorrect password\n";
        break;
    case ZC_INVALID_ARCHIVE:
        std::cerr << "dezed: invalid or damaged archive\n";
        break;
    case ZC_UNSUPPORTED:
        std::cerr << "dezed: unsupported archive format or access method\n";
        break;
    case ZC_INVALID_KEYFILE:
        std::cerr << "dezed: could not read or unlock the ZAF key file\n";
        break;
    case ZC_NO_MATCHING_ACCESS:
        std::cerr << "dezed: the ZAF key does not match an archive access entry\n";
        break;
    case ZC_OUTPUT_EXISTS:
        std::cerr << "dezed: a conflicting output path already exists\n";
        break;
    case ZC_OUTPUT_ERROR:
        std::cerr << "dezed: could not write to the output directory\n";
        break;
    default:
        std::cerr << "dezed: could not read the archive payload or write the output file\n";
        break;
    }
    return EXIT_FAILURE;
}

int runArchive(const char* archivePath, const char* outputDirectory, const char* zafPath,
               ArgumentCharacter* passwordArgument, bool showInfo, bool redact, const SessionOptions& options) {
    static_assert(ZC_ZAF_SCOPE_SIZE == session::ZAF_SCOPE_BYTES);
    std::array<std::uint8_t, ZC_ZAF_SCOPE_SIZE> identity{};
    std::span<const std::uint8_t> scope;
    zc_zaf_request keyFile{archivePath, zafPath, nullptr, 0, nullptr, outputDirectory};
    if (zafPath != nullptr) {
        const int status = zc_zaf_prepare(keyFile, identity.data());
        if (status != ZC_OK) {
            return archiveResult(status);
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
                return showInfo ? zc_info_with_zaf(keyFile, redact, &text) : zc_extract_with_zaf(keyFile);
            }
            if (showInfo) {
                return zc_info({archivePath, password.data.data(), password.size, redact}, &text);
            }
            return zc_extract({archivePath, password.data.data(), password.size, outputDirectory});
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
                std::cerr << "dezed: cached password did not unlock this archive; prompting...\n";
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
    return archiveResult(status, text);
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
    output << "Usage: dezed [OPTIONS] ARCHIVE.zed\n"
           << "       dezed --zaf-info FILE [-r]\n"
           << "       dezed --unlock [--zaf FILE] [--ttl DURATION] [-p PASSWORD]\n"
           << "       dezed --lock\n"
           << "       dezed --session-status\n\n"
           << "  -i, --info               Show archive properties\n"
           << "  -k, --keyfile FILE       Unlock an archive with FILE (alias --zaf)\n"
           << "      --zaf-info FILE      Show ZAF properties without a password\n"
           << "  -p, --password PASSWORD  Supply a password for automation, optionally as '[PASSWORD]'\n"
           << "  -o, --output DIR         Extract into DIR (default is the current directory)\n"
           << "  -r, --redact             Hide identifying details in the info report\n"
           << "  -h, --help               Show this help\n\n"
           << "  -s, --session            Cache a command-line password after success\n"
           << "      --no-session         Bypass the session cache for this command\n"
           << "      --ttl DURATION       Idle timeout for new entries (10s to 24h, default 15m)\n"
           << "      --unlock             Cache a password from a hidden prompt or -p\n"
           << "      --lock               Clear and stop the session agent\n"
           << "      --session-status     Show whether the agent is active and its remaining TTL\n\n"
           << "Interactive passwords are cached after success. Use --no-session for a one-off prompt.\n"
           << "Passwords typed at the prompt stay out of command-line arguments.\n";
    return help ? EXIT_SUCCESS : EXIT_FAILURE;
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

int run(int argc, ArgumentCharacter** argv) {
    const auto matches = [](Argument arg, std::string_view option) {
        return std::ranges::equal(arg, option);
    };
    if (argc == 2 && matches(argv[1], "--run-agent")) {
        return session::runAgent();
    }

    const ArgumentCharacter* archivePath = nullptr;
    ArgumentCharacter* outputDirectory = nullptr;
    ArgumentCharacter* passwordArgument = nullptr;
    ArgumentCharacter* zafPath = nullptr;
    ArgumentCharacter* zafInfoPath = nullptr;
    ArgumentCharacter* ttlArgument = nullptr;
    bool parseOptions = true;
    bool showInfo = false;
    bool redact = false;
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
            } else if (matches(option, "--output") || matches(option, "-o")) {
                target = &outputDirectory;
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
            if (archivePath != nullptr || arg.empty()) {
                return usage(false);
            }
            archivePath = argv[i];
        }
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
    const bool showZAF = zafInfoPath != nullptr || (showInfo && zafPath != nullptr && archivePath == nullptr);
    if (showZAF) {
        if (command != SessionCommand::none || archivePath != nullptr || outputDirectory != nullptr ||
            passwordArgument != nullptr || cacheArgument || ttlArgument != nullptr ||
            (zafInfoPath != nullptr && zafPath != nullptr)) {
            return usage(false);
        }
        if (zafInfoPath != nullptr) {
            zafPath = zafInfoPath;
        }
    }
    if (command != SessionCommand::none) {
        if (archivePath != nullptr || outputDirectory != nullptr || showInfo || redact || cacheArgument || noSession ||
            (command != SessionCommand::unlock && (ttlArgument != nullptr || passwordArgument != nullptr || zafPath != nullptr))) {
            return usage(false);
        }
    } else if (!showZAF && (archivePath == nullptr || (showInfo && outputDirectory != nullptr) || (redact && !showInfo))) {
        return usage(false);
    }

#ifdef _WIN32
    const std::string archiveUtf8 = archivePath == nullptr ? "" : utf8Path(archivePath);
    const std::string destinationUtf8 = outputDirectory == nullptr ? "." : utf8Path(outputDirectory);
    const std::string zafUtf8 = zafPath == nullptr ? "" : utf8Path(zafPath);
    if ((archivePath != nullptr && archiveUtf8.empty()) || destinationUtf8.empty() ||
        (zafPath != nullptr && zafUtf8.empty())) {
        std::cerr << "dezed: invalid archive, output, or ZAF path\n";
        return EXIT_FAILURE;
    }
    const char* archive = archivePath == nullptr ? nullptr : archiveUtf8.c_str();
    const char* zaf = zafPath == nullptr ? nullptr : zafUtf8.c_str();
    const char* destination = destinationUtf8.c_str();
#else
    const char* archive = archivePath;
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
    return runArchive(archive, destination, zaf, passwordArgument, showInfo, redact, options);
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

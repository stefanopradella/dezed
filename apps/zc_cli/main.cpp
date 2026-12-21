#include "zc_core.h"

#include <array>
#include <cstdlib>
#include <iostream>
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

constexpr std::size_t MAX_PASSWORD_BYTES = 1024;

template <typename Character>
struct PasswordBuffer {
    std::array<Character, MAX_PASSWORD_BYTES + 1> data{};
    std::size_t size = 0;

    ~PasswordBuffer() {
        volatile Character* bytes = data.data();
        for (std::size_t i = 0; i < data.size(); ++i) {
            bytes[i] = 0;
        }
    }
};

#ifdef _WIN32
bool readPassword(PasswordBuffer<char>& password) {
    const HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
    DWORD originalMode = 0;
    if (!GetConsoleMode(input, &originalMode) ||
        !SetConsoleMode(input, originalMode & ~(ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT))) {
        return false;
    }

    PasswordBuffer<wchar_t> wide;
    bool complete = false;
    std::cerr << "Password: " << std::flush;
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
    if (wide.size == 0) {
        return true;
    }
    const int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide.data.data(),
                                        static_cast<int>(wide.size), password.data.data(),
                                        MAX_PASSWORD_BYTES, nullptr, nullptr);
    if (size <= 0) {
        return false;
    }
    password.size = static_cast<std::size_t>(size);
    return true;
}
#else
bool readPassword(PasswordBuffer<char>& password) {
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

    std::cerr << "Password: " << std::flush;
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

int extractArchive(const char* archivePath) {
    int status;
    {
        PasswordBuffer<char> password;
        if (!readPassword(password)) {
            std::cerr << "dezed: could not read a password from the terminal\n";
            return EXIT_FAILURE;
        }
        status = zc_extract({archivePath, password.data.data(), password.size, "."});
    }
    switch (status) {
    case ZC_OK:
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
        std::cerr << "dezed: unsupported archive (v0 requires one file at the archive root)\n";
        break;
    case ZC_OUTPUT_EXISTS:
        std::cerr << "dezed: output file already exists\n";
        break;
    case ZC_OUTPUT_ERROR:
        std::cerr << "dezed: could not create the output file in the current directory\n";
        break;
    default:
        std::cerr << "dezed: could not read the archive payload or write the output file\n";
        break;
    }
    return EXIT_FAILURE;
}

template <typename Character>
bool handleUsage(int argc, Character** argv, std::basic_string_view<Character> help,
                 std::basic_string_view<Character> shortHelp, int& result) {
    if (argc == 2 && argv[1] != help && argv[1] != shortHelp) {
        return false;
    }
    auto& output = argc == 2 ? std::cout : std::cerr;
    output << "Usage: dezed ARCHIVE.zed\n";
    result = argc == 2 ? EXIT_SUCCESS : EXIT_FAILURE;
    return true;
}

} // namespace

#ifdef _WIN32
int wmain(int argc, wchar_t** argv) {
    int result = 0;
    if (handleUsage<wchar_t>(argc, argv, L"--help", L"-h", result)) {
        return result;
    }
    const int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, argv[1], -1, nullptr, 0, nullptr, nullptr);
    if (size <= 1) {
        std::cerr << "dezed: invalid archive path\n";
        return EXIT_FAILURE;
    }
    std::string path(static_cast<std::size_t>(size), '\0');
    if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, argv[1], -1, path.data(), size, nullptr, nullptr)) {
        std::cerr << "dezed: invalid archive path\n";
        return EXIT_FAILURE;
    }
    return extractArchive(path.c_str());
}
#else
int main(int argc, char** argv) {
    int result = 0;
    if (handleUsage<char>(argc, argv, "--help", "-h", result)) {
        return result;
    }
    return extractArchive(argv[1]);
}
#endif

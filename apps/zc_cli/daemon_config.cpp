#include "daemon_config.hpp"
#include "ttl.hpp"

#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <string>
#include <string_view>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <unistd.h>
#endif

namespace dezed {
namespace {

constexpr std::uintmax_t MAX_CONFIG_BYTES = 64 * 1024;

DaemonConfigResult invalidConfig(std::string_view message) {
    return DaemonConfigResult{
        .valid = false,
        .filePresent = true,
        .bypassCache = true,
        .ttlSeconds = session::DEFAULT_IDLE_SECONDS,
        .redactedError = std::string(message),
    };
}

class JsonCursor {
public:
    explicit JsonCursor(std::string_view text) : text_(text) {}

    void skipWhitespace() {
        while (pos_ < text_.size()) {
            const char ch = text_[pos_];
            if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') {
                ++pos_;
            } else {
                break;
            }
        }
    }

    bool atEnd() const { return pos_ >= text_.size(); }

    bool consume(char expected) {
        skipWhitespace();
        if (pos_ < text_.size() && text_[pos_] == expected) {
            ++pos_;
            return true;
        }
        return false;
    }

    bool peek(char& ch) {
        skipWhitespace();
        if (pos_ >= text_.size()) {
            return false;
        }
        ch = text_[pos_];
        return true;
    }

    bool parseString(std::string& out) {
        skipWhitespace();
        if (pos_ >= text_.size() || text_[pos_] != '"') {
            return false;
        }
        ++pos_;
        out.clear();
        while (pos_ < text_.size()) {
            const unsigned char ch = static_cast<unsigned char>(text_[pos_++]);
            if (ch == '"') {
                return true;
            }
            if (ch < 0x20) {
                return false;
            }
            if (ch == '\\') {
                if (pos_ >= text_.size()) {
                    return false;
                }
                const char esc = text_[pos_++];
                switch (esc) {
                case '"': out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/': out.push_back('/'); break;
                case 'b': out.push_back('\b'); break;
                case 'f': out.push_back('\f'); break;
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                default:
                    // Config keys/values do not require arbitrary unicode escapes.
                    return false;
                }
            } else {
                out.push_back(static_cast<char>(ch));
            }
        }
        return false;
    }

    bool parseUnsignedInteger(std::uint32_t& out) {
        skipWhitespace();
        if (pos_ >= text_.size()) {
            return false;
        }
        const std::size_t start = pos_;
        std::uint64_t value = 0;
        while (pos_ < text_.size() && text_[pos_] >= '0' && text_[pos_] <= '9') {
            value = value * 10 + static_cast<std::uint64_t>(text_[pos_] - '0');
            if (value > session::MAX_TTL_SECONDS) {
                return false;
            }
            ++pos_;
        }
        const std::size_t digits = pos_ - start;
        if (digits == 0) {
            return false;
        }
        if (digits > 1 && text_[start] == '0') {
            return false; // Leading zero disallowed by RFC 8259.
        }
        // Reject floats/exponents.
        if (pos_ < text_.size() && (text_[pos_] == '.' || text_[pos_] == 'e' || text_[pos_] == 'E')) {
            return false;
        }
        out = static_cast<std::uint32_t>(value);
        return true;
    }

private:
    std::string_view text_;
    std::size_t pos_ = 0;
};

} // namespace

std::filesystem::path defaultDaemonConfigPath() {
#ifdef _WIN32
    const char* profile = std::getenv("USERPROFILE");
    if (profile == nullptr || *profile == '\0') {
        return {};
    }
    return std::filesystem::path(profile) / ".config" / "dezed" / "config.json";
#else
    const char* home = std::getenv("HOME");
    if (home == nullptr || *home == '\0') {
        return {};
    }
    return std::filesystem::path(home) / ".config" / "dezed" / "config.json";
#endif
}

bool ensureDefaultDaemonConfig(const std::filesystem::path& path) {
    if (path.empty()) {
        return false;
    }
    std::error_code ec;
    const auto status = std::filesystem::symlink_status(path, ec);
    if (!ec && status.type() != std::filesystem::file_type::not_found) {
        return true;
    }
    if (ec && ec != std::errc::no_such_file_or_directory) {
        return false;
    }
    if (path.has_parent_path()) {
        std::filesystem::create_directories(path.parent_path(), ec);
        if (ec) {
            return false;
        }
    }
    static constexpr std::string_view kDefaultConfig = "{\n  \"ttl\": \"15m\"\n}\n";
#ifdef _WIN32
    HANDLE handle = CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                                CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        return GetLastError() == ERROR_FILE_EXISTS;
    }
    DWORD written = 0;
    const BOOL ok = WriteFile(handle, kDefaultConfig.data(),
                              static_cast<DWORD>(kDefaultConfig.size()), &written, nullptr);
    CloseHandle(handle);
    return ok != FALSE && written == kDefaultConfig.size();
#else
    const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        return errno == EEXIST;
    }
    std::string_view remaining = kDefaultConfig;
    bool ok = true;
    while (!remaining.empty()) {
        const ssize_t n = ::write(fd, remaining.data(), remaining.size());
        if (n > 0) {
            remaining.remove_prefix(static_cast<std::size_t>(n));
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            ok = false;
            break;
        }
    }
    if (::close(fd) != 0) {
        ok = false;
    }
    return ok;
#endif
}

DaemonConfigResult loadDaemonConfig(const std::filesystem::path& path) {
    if (path.empty()) {
        return DaemonConfigResult{};
    }
    std::error_code ec;
    const auto status = std::filesystem::symlink_status(path, ec);
    if (ec) {
        if (ec == std::errc::no_such_file_or_directory || status.type() == std::filesystem::file_type::not_found) {
            return DaemonConfigResult{};
        }
        return invalidConfig("could not inspect daemon config file; caching disabled for this attempt");
    }
    if (status.type() == std::filesystem::file_type::not_found) {
        return DaemonConfigResult{};
    }
    if (!std::filesystem::is_regular_file(status)) {
        return invalidConfig("daemon config path must be a regular file; caching disabled for this attempt");
    }
    const auto fileSize = std::filesystem::file_size(path, ec);
    if (ec || fileSize > MAX_CONFIG_BYTES) {
        return invalidConfig("daemon config file is unreadable or too large; caching disabled for this attempt");
    }

    std::ifstream stream(path, std::ios::binary);
    if (!stream) {
        return invalidConfig("could not open daemon config file; caching disabled for this attempt");
    }
    std::string content(static_cast<std::size_t>(fileSize), '\0');
    if (fileSize > 0 && !stream.read(content.data(), static_cast<std::streamsize>(fileSize))) {
        return invalidConfig("could not read daemon config file; caching disabled for this attempt");
    }

    JsonCursor cursor(content);
    if (!cursor.consume('{')) {
        return invalidConfig("invalid daemon config JSON; expected an object; caching disabled for this attempt");
    }
    char next = '\0';
    if (cursor.peek(next) && next == '}') {
        cursor.consume('}');
        cursor.skipWhitespace();
        if (!cursor.atEnd()) {
            return invalidConfig("invalid trailing data in daemon config; caching disabled for this attempt");
        }
        return DaemonConfigResult{
            .valid = true,
            .filePresent = true,
            .bypassCache = false,
            .ttlSeconds = session::DEFAULT_IDLE_SECONDS,
            .redactedError = {},
        };
    }

    bool seenTtl = false;
    std::uint32_t ttlSeconds = session::DEFAULT_IDLE_SECONDS;
    for (;;) {
        std::string key;
        if (!cursor.parseString(key)) {
            return invalidConfig("invalid daemon config JSON key; caching disabled for this attempt");
        }
        if (key != "ttl") {
            return invalidConfig("unsupported key in daemon config; only \"ttl\" is allowed; caching disabled for this attempt");
        }
        if (seenTtl) {
            return invalidConfig("duplicate \"ttl\" key in daemon config; caching disabled for this attempt");
        }
        seenTtl = true;
        if (!cursor.consume(':')) {
            return invalidConfig("invalid daemon config JSON; expected ':'; caching disabled for this attempt");
        }
        if (!cursor.peek(next)) {
            return invalidConfig("invalid daemon config JSON; missing \"ttl\" value; caching disabled for this attempt");
        }
        if (next == '"') {
            std::string ttlText;
            if (!cursor.parseString(ttlText)) {
                return invalidConfig("invalid daemon config \"ttl\" string; caching disabled for this attempt");
            }
            ttlSeconds = parseTtlSeconds(ttlText);
        } else {
            std::uint32_t numericSeconds = 0;
            if (!cursor.parseUnsignedInteger(numericSeconds)) {
                return invalidConfig("invalid daemon config \"ttl\" value; must be between 10s and 24h; caching disabled for this attempt");
            }
            ttlSeconds = (numericSeconds >= session::MIN_IDLE_SECONDS && numericSeconds <= session::MAX_TTL_SECONDS)
                             ? numericSeconds
                             : 0;
        }
        if (ttlSeconds == 0) {
            return invalidConfig("daemon config \"ttl\" must be between 10s and 24h; caching disabled for this attempt");
        }
        if (cursor.consume(',')) {
            continue;
        }
        if (cursor.consume('}')) {
            break;
        }
        return invalidConfig("invalid daemon config JSON syntax; caching disabled for this attempt");
    }

    cursor.skipWhitespace();
    if (!cursor.atEnd()) {
        return invalidConfig("invalid trailing data in daemon config; caching disabled for this attempt");
    }

    return DaemonConfigResult{
        .valid = true,
        .filePresent = true,
        .bypassCache = false,
        .ttlSeconds = ttlSeconds,
        .redactedError = {},
    };
}

} // namespace dezed

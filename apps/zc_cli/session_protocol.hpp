#pragma once

#include "password_buffer.hpp"

#include <chrono>
#include <cstdint>
#include <span>

namespace session {

using Clock = std::chrono::steady_clock;
inline constexpr auto IO_TIMEOUT = std::chrono::seconds(2);
inline constexpr std::size_t HEADER_BYTES = 12;
inline constexpr std::size_t MAX_PAYLOAD_BYTES = 4096;
inline constexpr std::size_t MAX_SCOPE_BYTES = 64;
inline constexpr std::size_t ZAF_SCOPE_BYTES = 32;
inline constexpr std::uint8_t VERSION = 1;
inline constexpr std::uint8_t ARCHIVE_PASSWORD = 1;
inline constexpr std::uint8_t ZAF_PASSWORD = 2;

enum class Opcode : std::uint8_t {
    ping = 0x01, put = 0x02, get = 0x03, evict = 0x04, lock = 0x05, status = 0x06,
    ok = 0x81, secret = 0x82, notFound = 0x83, statusInfo = 0x84, error = 0x8f,
};

inline std::uint16_t read16(const std::uint8_t* bytes) {
    return static_cast<std::uint16_t>(bytes[0] | (static_cast<unsigned>(bytes[1]) << 8));
}

inline std::uint32_t read32(const std::uint8_t* bytes) {
    return read16(bytes) | (static_cast<std::uint32_t>(read16(bytes + 2)) << 16);
}

inline void write16(std::uint8_t* bytes, std::uint16_t value) {
    bytes[0] = static_cast<std::uint8_t>(value);
    bytes[1] = static_cast<std::uint8_t>(value >> 8);
}

inline void write32(std::uint8_t* bytes, std::uint32_t value) {
    write16(bytes, static_cast<std::uint16_t>(value));
    write16(bytes + 2, static_cast<std::uint16_t>(value >> 16));
}

struct Frame {
    std::array<std::uint8_t, HEADER_BYTES + MAX_PAYLOAD_BYTES> bytes{};

    Frame() = default;
    Frame(const Frame&) = delete;
    Frame& operator=(const Frame&) = delete;
    ~Frame() { clear(); }

    void clear() { clearPassword(bytes.data(), bytes.size()); }
    void set(Opcode opcode, std::uint32_t size = 0);
    bool valid() const;
    Opcode opcode() const { return static_cast<Opcode>(bytes[5]); }
    std::uint32_t size() const { return read32(bytes.data() + 8); }
    std::uint8_t* payload() { return bytes.data() + HEADER_BYTES; }
    const std::uint8_t* payload() const { return bytes.data() + HEADER_BYTES; }
};

} // namespace session

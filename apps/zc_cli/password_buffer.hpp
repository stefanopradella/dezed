#pragma once

#include <array>
#include <cstddef>

inline constexpr std::size_t MAX_PASSWORD_BYTES = 1024;

template <typename Character>
void clearPassword(Character* data, std::size_t size) {
    volatile Character* bytes = data;
    for (std::size_t i = 0; i < size; ++i) {
        bytes[i] = 0;
    }
}

template <typename Character>
struct PasswordBuffer {
    std::array<Character, MAX_PASSWORD_BYTES + 1> data{};
    std::size_t size = 0;

    PasswordBuffer() = default;
    PasswordBuffer(const PasswordBuffer&) = delete;
    PasswordBuffer& operator=(const PasswordBuffer&) = delete;
    ~PasswordBuffer() { clear(); }

    void clear() {
        clearPassword(data.data(), data.size());
        size = 0;
    }
};

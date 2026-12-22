#pragma once

#include "password_buffer.hpp"

#include <cstdint>
#include <span>

namespace session {

inline constexpr std::uint32_t MIN_IDLE_SECONDS = 10;
inline constexpr std::uint32_t DEFAULT_IDLE_SECONDS = 15 * 60;
inline constexpr std::uint32_t MAX_TTL_SECONDS = 24 * 60 * 60;

enum class Result { ok, missing, error };

struct Status {
    std::uint16_t entries = 0;
    std::uint32_t minimumSeconds = 0;
    std::uint32_t maximumSeconds = 0;
};

Result get(PasswordBuffer<char>& password, std::span<const std::uint8_t> zafScope = {});
Result put(const PasswordBuffer<char>& password, std::uint32_t idleSeconds,
           std::span<const std::uint8_t> zafScope = {});
Result lock();
Result status(Status& info);
int runAgent();

} // namespace session

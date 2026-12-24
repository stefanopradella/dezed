#pragma once

#include <cstdint>
#include <string_view>

namespace dezed {

// Parse a TTL duration with optional 's', 'm', or 'h' suffix (bare integer = seconds).
// Returns 0 when invalid or outside [session::MIN_IDLE_SECONDS, session::MAX_TTL_SECONDS].
std::uint32_t parseTtlSeconds(std::string_view value);
std::uint32_t parseTtlSecondsWide(std::wstring_view value);

} // namespace dezed

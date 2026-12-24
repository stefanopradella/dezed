#include "ttl.hpp"
#include "session.hpp"

namespace dezed {
namespace {

template <typename CharT>
std::uint32_t parseTtlImpl(std::basic_string_view<CharT> value) {
    if (value.empty()) {
        return 0;
    }
    std::uint32_t multiplier = 1;
    switch (value.back()) {
    case static_cast<CharT>('h'):
        multiplier = 3600;
        value.remove_suffix(1);
        break;
    case static_cast<CharT>('m'):
        multiplier = 60;
        value.remove_suffix(1);
        break;
    case static_cast<CharT>('s'):
        value.remove_suffix(1);
        break;
    default:
        break;
    }
    if (value.empty()) {
        return 0;
    }
    std::uint32_t number = 0;
    for (const auto digit : value) {
        if (digit < static_cast<CharT>('0') || digit > static_cast<CharT>('9') ||
            number > session::MAX_TTL_SECONDS) {
            return 0;
        }
        number = 10 * number + static_cast<std::uint32_t>(digit - static_cast<CharT>('0'));
    }
    if (number > session::MAX_TTL_SECONDS / multiplier) {
        return 0;
    }
    const auto seconds = number * multiplier;
    return seconds >= session::MIN_IDLE_SECONDS ? seconds : 0;
}

} // namespace

std::uint32_t parseTtlSeconds(std::string_view value) {
    return parseTtlImpl(value);
}

std::uint32_t parseTtlSecondsWide(std::wstring_view value) {
    return parseTtlImpl(value);
}

} // namespace dezed

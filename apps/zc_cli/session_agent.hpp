#pragma once

#include "session.hpp"
#include "session_protocol.hpp"

namespace session {

class Agent {
public:
    Frame frame;

    std::chrono::milliseconds nextWait();
    bool reply(std::uint32_t pid);
    void clear();

private:
    struct Entry {
        std::array<std::uint8_t, MAX_SCOPE_BYTES> scope{};
        std::size_t scopeSize = 0;
        std::uint8_t kind = 0;
        PasswordBuffer<char> password;
        std::chrono::seconds idle{};
        Clock::time_point used{};
        Clock::time_point absolute{};
        bool present = false;

        Clock::time_point deadline() const;
        void clear();
    };

    std::array<Entry, 8> entries_;
    Clock::time_point emptySince_ = Clock::now();
    std::size_t count_ = 0;

    Entry* find(std::uint8_t kind, std::span<const std::uint8_t> scope);
    void remove(Entry& entry, Clock::time_point now);
    void expire(Clock::time_point now);
};

} // namespace session

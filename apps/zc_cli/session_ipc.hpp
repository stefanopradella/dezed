#pragma once

#include "session.hpp"
#include "session_protocol.hpp"

namespace session {

using Connection = std::intptr_t;

// The transport authenticates the peer before returning any response to the CLI.
Result exchange(Frame& frame, bool startAgent);
bool readBytes(Connection connection, std::span<std::uint8_t> bytes, Clock::time_point deadline);
bool writeBytes(Connection connection, std::span<const std::uint8_t> bytes, Clock::time_point deadline);
bool receiveFrame(Connection connection, Frame& frame, Clock::time_point deadline);
bool sendFrame(Connection connection, const Frame& frame, Clock::time_point deadline);

} // namespace session

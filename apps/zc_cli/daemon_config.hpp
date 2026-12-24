#pragma once

#include "session.hpp"

#include <cstdint>
#include <filesystem>
#include <string>

namespace dezed {

struct DaemonConfigResult {
    bool valid = true;
    bool filePresent = false;
    bool bypassCache = false;
    std::uint32_t ttlSeconds = session::DEFAULT_IDLE_SECONDS;
    std::string redactedError;
};

std::filesystem::path defaultDaemonConfigPath();
bool ensureDefaultDaemonConfig(const std::filesystem::path& path);
DaemonConfigResult loadDaemonConfig(const std::filesystem::path& path);

} // namespace dezed

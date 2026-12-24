#pragma once

#include "password_buffer.hpp"
#include "session.hpp"
#include "zc_core.h"

#include <array>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <span>
#include <string>
#include <vector>

namespace dezed {

class SessionCache {
public:
    virtual ~SessionCache() = default;
    virtual session::Result get(PasswordBuffer<char>& password, std::span<const std::uint8_t> zafScope) = 0;
    virtual session::Result put(const PasswordBuffer<char>& password, std::uint32_t idleSeconds,
                                std::span<const std::uint8_t> zafScope) = 0;
};

class SystemSessionCache final : public SessionCache {
public:
    session::Result get(PasswordBuffer<char>& password, std::span<const std::uint8_t> zafScope) override;
    session::Result put(const PasswordBuffer<char>& password, std::uint32_t idleSeconds,
                        std::span<const std::uint8_t> zafScope) override;
};

struct ZoneCandidate {
    std::string path;
    std::array<std::uint8_t, ZC_ZAF_SCOPE_SIZE> scope{};
};

enum class ZoneProbeStatus {
    ok,
    notAZone,
    unsupported,
    invalidControl,
    noMatchingIdentity,
    ioError,
};

struct ZoneDiscoveryResult {
    ZoneProbeStatus status = ZoneProbeStatus::notAZone;
    int coreStatus = ZC_OK;
    std::vector<ZoneCandidate> candidates;
};

using ZafPreparer = std::function<int(const zc_zaf_request&, std::uint8_t*)>;

ZoneProbeStatus probeZoneRoot(const std::filesystem::path& sourceRoot);
ZoneDiscoveryResult discoverZoneCandidates(const std::filesystem::path& sourceRoot,
                                           const std::string& sourceUtf8,
                                           const ZafPreparer& prepareFn = {});

enum class UnlockPromptStatus {
    ok,
    cancelled,
    error,
};

struct ZoneUnlockOptions {
    bool allowCacheRead = true;
    bool allowCacheWrite = true;
    bool promptOnStaleCache = true;
    bool retryOnWrongPassword = false;
    std::uint32_t ttlSeconds = session::DEFAULT_IDLE_SECONDS;
};

struct ZoneUnlockResult {
    bool ok = false;
    bool cancelled = false;
    bool usedCache = false;
    bool cacheReadError = false;
    bool cacheWriteError = false;
    int coreStatus = ZC_NO_MATCHING_ACCESS;
    std::string matchedKeyPath;
};

using UnlockPromptFn = std::function<UnlockPromptStatus(bool retryAfterStale, PasswordBuffer<char>& password)>;
using ZoneOpenFn = std::function<int(const zc_zaf_request&)>;

ZoneUnlockResult unlockZoneWithCandidates(const std::string& sourceUtf8,
                                          const std::vector<ZoneCandidate>& candidates,
                                          SessionCache& cache,
                                          const ZoneUnlockOptions& options,
                                          const UnlockPromptFn& promptFn,
                                          const ZoneOpenFn& openFn);

bool shouldRetryZoneZaf(int status);

} // namespace dezed

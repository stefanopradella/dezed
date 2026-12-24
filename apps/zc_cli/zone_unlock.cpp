#include "zone_unlock.hpp"

#include <algorithm>
#include <system_error>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#endif

namespace dezed {
namespace {

std::string pathToUtf8(const std::filesystem::path& path) {
#ifdef _WIN32
    const wchar_t* wide = path.c_str();
    const int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide, -1, nullptr, 0, nullptr, nullptr);
    if (size <= 1) {
        return {};
    }
    std::string utf8(static_cast<std::size_t>(size), '\0');
    if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide, -1, utf8.data(), size, nullptr, nullptr)) {
        return {};
    }
    utf8.pop_back();
    return utf8;
#else
    return path.native();
#endif
}

bool isZafExtension(const std::filesystem::path& path) {
    const auto ext = path.extension().native();
    return ext.size() == 4 && ext[0] == '.' &&
           (ext[1] == 'z' || ext[1] == 'Z') &&
           (ext[2] == 'a' || ext[2] == 'A') &&
           (ext[3] == 'f' || ext[3] == 'F');
}

} // namespace

session::Result SystemSessionCache::get(PasswordBuffer<char>& password, std::span<const std::uint8_t> zafScope) {
    return session::get(password, zafScope);
}

session::Result SystemSessionCache::put(const PasswordBuffer<char>& password, std::uint32_t idleSeconds,
                                        std::span<const std::uint8_t> zafScope) {
    return session::put(password, idleSeconds, zafScope);
}

bool shouldRetryZoneZaf(int status) {
    return status == ZC_NO_MATCHING_ACCESS || status == ZC_INVALID_KEYFILE ||
           status == ZC_WRONG_PASSWORD || status == ZC_ZONE_AUTHENTICATION_ERROR;
}

ZoneProbeStatus probeZoneRoot(const std::filesystem::path& sourceRoot) {
    std::error_code error;
    const auto sourceStatus = std::filesystem::status(sourceRoot, error);
    if (error || !std::filesystem::is_directory(sourceStatus)) {
        return ZoneProbeStatus::notAZone;
    }
    const auto controlStatus = std::filesystem::symlink_status(sourceRoot / ".zcctl", error);
    if (controlStatus.type() == std::filesystem::file_type::not_found) {
        return ZoneProbeStatus::notAZone;
    }
    if (error) {
        return ZoneProbeStatus::ioError;
    }
    if (!std::filesystem::is_regular_file(controlStatus)) {
        return ZoneProbeStatus::invalidControl;
    }
    return ZoneProbeStatus::ok;
}

ZoneDiscoveryResult discoverZoneCandidates(const std::filesystem::path& sourceRoot,
                                           const std::string& sourceUtf8,
                                           const ZafPreparer& prepareFn) {
    ZoneDiscoveryResult result;
    const auto probe = probeZoneRoot(sourceRoot);
    if (probe != ZoneProbeStatus::ok) {
        result.status = probe;
        if (probe == ZoneProbeStatus::invalidControl) {
            result.coreStatus = ZC_INVALID_ARCHIVE;
        } else if (probe == ZoneProbeStatus::ioError) {
            result.coreStatus = ZC_INPUT_ERROR;
        }
        return result;
    }

    const ZafPreparer prepare = prepareFn ? prepareFn : ZafPreparer([](const zc_zaf_request& req, std::uint8_t* scope) {
        return zc_zaf_prepare(req, scope);
    });

    int preparationError = ZC_OK;
    std::error_code error;
    for (std::filesystem::directory_iterator entry{sourceRoot, error}, end; !error && entry != end;
         entry.increment(error)) {
        const auto& path = entry->path();
        if (!isZafExtension(path)) {
            continue;
        }
        std::error_code statusError;
        if (!std::filesystem::is_regular_file(entry->symlink_status(statusError)) || statusError) {
            continue;
        }
        auto keyPath = pathToUtf8(path);
        if (keyPath.empty()) {
            continue;
        }
        ZoneCandidate candidate{std::move(keyPath), {}};
        const zc_zaf_request request{sourceUtf8.c_str(), candidate.path.c_str(), nullptr, 0, nullptr, nullptr};
        const int status = prepare(request, candidate.scope.data());
        if (status == ZC_OK) {
            result.candidates.push_back(std::move(candidate));
        } else if (preparationError == ZC_OK && status != ZC_INVALID_KEYFILE && status != ZC_NO_MATCHING_ACCESS) {
            preparationError = status;
        }
    }
    if (error) {
        result.status = ZoneProbeStatus::ioError;
        result.coreStatus = ZC_INPUT_ERROR;
        return result;
    }

    if (result.candidates.empty()) {
        if (preparationError == ZC_UNSUPPORTED) {
            result.status = ZoneProbeStatus::unsupported;
        } else if (preparationError == ZC_INVALID_ARCHIVE) {
            result.status = ZoneProbeStatus::invalidControl;
        } else if (preparationError == ZC_INPUT_ERROR) {
            result.status = ZoneProbeStatus::ioError;
        } else {
            result.status = ZoneProbeStatus::noMatchingIdentity;
        }
        result.coreStatus = preparationError;
        return result;
    }

    std::ranges::sort(result.candidates, {}, &ZoneCandidate::path);
    result.status = ZoneProbeStatus::ok;
    result.coreStatus = ZC_OK;
    return result;
}

ZoneUnlockResult unlockZoneWithCandidates(const std::string& sourceUtf8,
                                          const std::vector<ZoneCandidate>& candidates,
                                          SessionCache& cache,
                                          const ZoneUnlockOptions& options,
                                          const UnlockPromptFn& promptFn,
                                          const ZoneOpenFn& openFn) {
    ZoneUnlockResult result;
    if (candidates.empty()) {
        result.coreStatus = ZC_NO_MATCHING_ACCESS;
        return result;
    }

    PasswordBuffer<char> password;
    const auto tryKeys = [&](bool cached) -> int {
        int failure = ZC_NO_MATCHING_ACCESS;
        for (const auto& key : candidates) {
            if (cached) {
                password.clear();
                const auto cacheStatus = cache.get(password, key.scope);
                if (cacheStatus == session::Result::error) {
                    result.cacheReadError = true;
                    break;
                }
                if (cacheStatus != session::Result::ok) {
                    continue;
                }
            }
            const zc_zaf_request request{sourceUtf8.c_str(), key.path.c_str(),
                                         password.data.data(), password.size,
                                         key.scope.data(), nullptr};
            const int status = openFn(request);
            if (status == ZC_OK) {
                result.ok = true;
                result.usedCache = cached;
                result.matchedKeyPath = key.path;
                if (!cached && options.allowCacheWrite &&
                    cache.put(password, options.ttlSeconds, key.scope) != session::Result::ok) {
                    result.cacheWriteError = true;
                }
                return ZC_OK;
            }
            if (!shouldRetryZoneZaf(status)) {
                return status;
            }
            if (status == ZC_ZONE_AUTHENTICATION_ERROR ||
                (status == ZC_WRONG_PASSWORD && failure != ZC_ZONE_AUTHENTICATION_ERROR) ||
                (status == ZC_INVALID_KEYFILE && failure == ZC_NO_MATCHING_ACCESS)) {
                failure = status;
            }
        }
        return failure;
    };

    bool staleCache = false;
    if (options.allowCacheRead) {
        const int status = tryKeys(true);
        if (result.ok) {
            result.coreStatus = ZC_OK;
            return result;
        }
        if (!shouldRetryZoneZaf(status)) {
            result.coreStatus = status;
            return result;
        }
        if (status != ZC_NO_MATCHING_ACCESS) {
            if (!options.promptOnStaleCache) {
                result.coreStatus = status;
                return result;
            }
            staleCache = true;
        }
    }

    bool wrongAttempt = false;
    for (;;) {
        password.clear();
        const auto promptOutcome = promptFn(staleCache || wrongAttempt, password);
        if (promptOutcome != UnlockPromptStatus::ok) {
            result.cancelled = (promptOutcome == UnlockPromptStatus::cancelled);
            result.coreStatus = ZC_INVALID_ARGUMENT;
            return result;
        }

        result.coreStatus = tryKeys(false);
        if (result.ok || !options.retryOnWrongPassword || !shouldRetryZoneZaf(result.coreStatus)) {
            return result;
        }
        wrongAttempt = true;
    }
}

} // namespace dezed

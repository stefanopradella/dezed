#include "worker.hpp"

#include <filesystem>

namespace dezed::daemon {

int runMountWorkerSession(const WorkerStartRequest& request,
                          PasswordPrompter& prompter,
                          MountAdapter& mountAdapter,
                          SessionCache& cache,
                          const WorkerDependencies& deps) {
    const auto emit = [&](WorkerState state, MountMode mode = MountMode::readOnly,
                          std::string target = {}, WorkerFailure failure = WorkerFailure::none,
                          std::string message = {}) {
        if (!deps.emit) {
            return;
        }
        deps.emit(WorkerEvent{
            .volumeId = request.volumeId,
            .generation = request.generation,
            .state = state,
            .actualMode = mode,
            .mountTarget = std::move(target),
            .failure = failure,
            .message = std::move(message),
        });
    };

    const auto isStopped = [&] {
        return deps.stopFlag != nullptr && deps.stopFlag->load();
    };

    const DaemonConfigResult config = deps.loadConfig
                                          ? deps.loadConfig()
                                          : [&] {
                                                const auto cfgPath = defaultDaemonConfigPath();
                                                (void)ensureDefaultDaemonConfig(cfgPath);
                                                return loadDaemonConfig(cfgPath);
                                            }();
    const bool allowCache = config.valid && !config.bypassCache;

    const std::filesystem::path sourceRoot(request.mountRoot);
    const auto discovery = discoverZoneCandidates(sourceRoot, request.mountRoot, deps.prepareZaf);
    if (discovery.status != ZoneProbeStatus::ok) {
        switch (discovery.status) {
        case ZoneProbeStatus::notAZone:
            emit(WorkerState::failed, MountMode::readOnly, {}, WorkerFailure::notAZone);
            return 0;
        case ZoneProbeStatus::unsupported:
            emit(WorkerState::failed, MountMode::readOnly, {}, WorkerFailure::unsupportedZone,
                 "unsupported ZoneCentral volume format");
            return 0;
        case ZoneProbeStatus::invalidControl:
            emit(WorkerState::failed, MountMode::readOnly, {}, WorkerFailure::invalidControl,
                 "invalid or damaged ZoneCentral control file");
            return 0;
        case ZoneProbeStatus::noMatchingIdentity:
            emit(WorkerState::failed, MountMode::readOnly, {}, WorkerFailure::noMatchingIdentity,
                 "no matching ZAF access file found in volume root");
            return 0;
        case ZoneProbeStatus::ioError:
        default:
            emit(WorkerState::failed, MountMode::readOnly, {}, WorkerFailure::ioError,
                 "could not inspect volume root");
            return 0;
        }
    }

    if (isStopped()) {
        emit(WorkerState::cancelled);
        return 0;
    }

    const auto openZone = deps.openZone
                              ? deps.openZone
                              : [](const zc_zaf_request& req, MountMode mode, zc_zone_handle* out) {
                                    const int cMode = mode == MountMode::readWrite ? ZC_ZONE_OPEN_READ_WRITE
                                                                                   : ZC_ZONE_OPEN_READ_ONLY;
                                    return zc_zone_open_mode(req, cMode, out);
                                };
    const auto syncZone = deps.syncZone ? deps.syncZone : [](zc_zone_handle h) { return zc_zone_sync(h); };
    const auto closeZone = deps.closeZone ? deps.closeZone : [](zc_zone_handle h) { return zc_zone_close(h); };

    zc_zone_handle zone = 0;
    zc_zone_handle preopenedZone = 0;
    std::string preopenedKeyPath;
    MountMode activeMode = request.requestedMode;
    const auto openWithFallback = [&](const zc_zaf_request& req, zc_zone_handle* out) -> int {
        int st = openZone(req, activeMode, out);
        if (st == ZC_UNSUPPORTED && activeMode == MountMode::readWrite) {
            activeMode = MountMode::readOnly;
            st = openZone(req, activeMode, out);
        }
        return st;
    };
    const ZoneUnlockOptions unlockOptions{
        .allowCacheRead = allowCache && !request.forcePrompt,
        .allowCacheWrite = allowCache,
        .promptOnStaleCache = true,
        .retryOnWrongPassword = !prompter.supportsInlineValidation(),
        .ttlSeconds = config.ttlSeconds,
    };

    const auto unlock = unlockZoneWithCandidates(
        request.mountRoot, discovery.candidates, cache, unlockOptions,
        [&](bool retryAfterStale, PasswordBuffer<char>& password) -> UnlockPromptStatus {
            if (isStopped()) {
                return UnlockPromptStatus::cancelled;
            }
            const std::string promptLabel = !request.label.empty()
                                                ? request.label
                                                : (!sourceRoot.filename().string().empty()
                                                       ? sourceRoot.filename().string()
                                                       : request.mountRoot);
            PromptRequest promptReq{
                .title = "Unlock ZoneCentral Volume",
                .message = retryAfterStale
                               ? "Incorrect or stale password. Enter your ZoneCentral password:"
                               : "Enter your ZoneCentral password:",
                .volumeLabel = promptLabel,
                .readOnly = !request.sourceWritable || request.requestedMode == MountMode::readOnly,
                .retry = retryAfterStale,
                .validate = {},
            };
            if (prompter.supportsInlineValidation()) {
                promptReq.validate = [&](const PasswordBuffer<char>& candidatePassword) -> PromptValidationResult {
                    if (isStopped()) {
                        return PromptValidationResult::error;
                    }
                    if (preopenedZone != 0) {
                        closeZone(preopenedZone);
                        preopenedZone = 0;
                        preopenedKeyPath.clear();
                    }
                    for (const auto& key : discovery.candidates) {
                        const zc_zaf_request zreq{
                            request.mountRoot.c_str(),
                            key.path.c_str(),
                            candidatePassword.data.data(),
                            candidatePassword.size,
                            key.scope.data(),
                            nullptr,
                        };
                        zc_zone_handle opened = 0;
                        const int st = openWithFallback(zreq, &opened);
                        if (st == ZC_OK) {
                            preopenedZone = opened;
                            preopenedKeyPath = key.path;
                            return PromptValidationResult::ok;
                        }
                        if (!shouldRetryZoneZaf(st)) {
                            return PromptValidationResult::error;
                        }
                    }
                    return PromptValidationResult::wrongPassword;
                };
            }
            const auto status = prompter.prompt(promptReq, password);
            if (status == PromptStatus::ok) {
                return UnlockPromptStatus::ok;
            }
            if (status == PromptStatus::cancelled) {
                return UnlockPromptStatus::cancelled;
            }
            return UnlockPromptStatus::error;
        },
        [&](const zc_zaf_request& req) -> int {
            if (preopenedZone != 0) {
                if (req.zaf_path != nullptr && preopenedKeyPath == req.zaf_path) {
                    zone = preopenedZone;
                    preopenedZone = 0;
                    preopenedKeyPath.clear();
                    return ZC_OK;
                }
                return ZC_WRONG_PASSWORD;
            }
            return openWithFallback(req, &zone);
        });

    if (isStopped() || unlock.cancelled) {
        if (preopenedZone != 0) {
            closeZone(preopenedZone);
        }
        if (zone != 0) {
            closeZone(zone);
        }
        emit(WorkerState::cancelled);
        return 0;
    }

    if (!unlock.ok || zone == 0) {
        if (preopenedZone != 0) {
            closeZone(preopenedZone);
        }
        emit(WorkerState::failed, MountMode::readOnly, {}, WorkerFailure::authenticationFailed,
             "could not unlock the ZoneCentral volume");
        return 0;
    }

    std::string mountError;
    const bool mounted = mountAdapter.mount(
        zone,
        MountSessionOptions{
            .sourceRoot = sourceRoot,
            .volumeLabel = request.label.empty() ? sourceRoot.filename().string() : request.label,
            .requestedMode = activeMode,
            .onReady = [&](const std::filesystem::path& target, MountMode actualMode) {
                emit(WorkerState::ready, actualMode, target.string());
            },
        },
        mountError);

    if (activeMode == MountMode::readWrite) {
        (void)syncZone(zone);
    }
    closeZone(zone);

    if (!mounted) {
        emit(WorkerState::failed, activeMode, {}, WorkerFailure::mountFailed,
             mountError.empty() ? "could not mount the ZoneCentral volume" : mountError);
        return 1;
    }

    emit(WorkerState::stopped, activeMode);
    return 0;
}

} // namespace dezed::daemon

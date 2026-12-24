#pragma once

#include "contracts.hpp"
#include "daemon_config.hpp"
#include "zone_unlock.hpp"

#include <atomic>
#include <functional>

namespace dezed::daemon {

struct WorkerDependencies {
    std::function<DaemonConfigResult()> loadConfig;
    ZafPreparer prepareZaf;
    std::function<int(const zc_zaf_request&, MountMode, zc_zone_handle*)> openZone;
    std::function<int(zc_zone_handle)> syncZone;
    std::function<int(zc_zone_handle)> closeZone;
    std::function<void(const WorkerEvent&)> emit;
    const std::atomic<bool>* stopFlag = nullptr;
};

int runMountWorkerSession(const WorkerStartRequest& request,
                          PasswordPrompter& prompter,
                          MountAdapter& mountAdapter,
                          SessionCache& cache,
                          const WorkerDependencies& deps);

} // namespace dezed::daemon

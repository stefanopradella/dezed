#pragma once

#include "zc_core.h"

#include <atomic>
#include <functional>
#include <string>

namespace dezed::fs {

struct WinFspMountOptions {
    bool writable = false;
    std::string displayLabel;
    std::string sourceRoot;
    std::function<void(const std::string& mountPoint)> onReady;
    const std::atomic<bool>* stopFlag = nullptr;
};

bool isWinFspAvailable();
void cleanupStaleExplorerDriveEntries();
int runWinFspMount(zc_zone_handle zone, const WinFspMountOptions& options, std::string& errorMessage);

} // namespace dezed::fs

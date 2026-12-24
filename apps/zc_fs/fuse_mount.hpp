#pragma once

#include "zc_core.h"

#include <filesystem>
#include <functional>
#include <string>

struct FuseMountOptions {
    bool writable = false;
    std::string displayLabel;
    std::function<void(const std::filesystem::path&)> onReady;
    int stopFd = -1;
};

bool validateFuseMountPoint(const std::filesystem::path& source,
                            const std::filesystem::path& requested,
                            std::filesystem::path& mountPoint);
bool createDefaultFuseMountPoint(const std::filesystem::path& source, std::filesystem::path& mountPoint);
bool allocateDaemonFuseMountPoint(const std::filesystem::path& source,
                                  const std::string& label,
                                  bool readOnlyMedia,
                                  std::filesystem::path& mountPoint,
                                  bool& createdByUs);
void cleanupOwnedFuseMountPoint(const std::filesystem::path& mountPoint, bool createdByUs);
int runFuseMount(zc_zone_handle zone, const std::filesystem::path& source,
                 const std::filesystem::path& mountPoint);
int runFuseMountWithOptions(zc_zone_handle zone, const std::filesystem::path& source,
                            const std::filesystem::path& mountPoint,
                            const FuseMountOptions& options);

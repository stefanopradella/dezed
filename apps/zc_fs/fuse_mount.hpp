#pragma once

#include "zc_core.h"

#include <filesystem>

bool validateFuseMountPoint(const std::filesystem::path& source,
                            const std::filesystem::path& requested,
                            std::filesystem::path& mountPoint);
bool createDefaultFuseMountPoint(const std::filesystem::path& source, std::filesystem::path& mountPoint);
int runFuseMount(zc_zone_handle zone, const std::filesystem::path& source,
                 const std::filesystem::path& mountPoint);

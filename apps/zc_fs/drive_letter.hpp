#pragma once

#include <functional>
#include <string>

namespace dezed::fs {

enum class DriveAllocationStatus {
    ok,
    exhausted,
    error,
};

enum class DriveBindResult {
    ok,
    busy,  // Another process claimed this letter between probe and bind.
    error,
};

struct DriveAllocationResult {
    DriveAllocationStatus status = DriveAllocationStatus::exhausted;
    char letter = '\0';
    std::string mountPoint; // e.g. "X:"
};

// Try drive letters X, Y, Z in order. Never displaces an already occupied drive.
DriveAllocationResult allocateDriveLetter(
    const std::function<bool(char)>& isOccupied,
    const std::function<DriveBindResult(char)>& tryBind);

} // namespace dezed::fs

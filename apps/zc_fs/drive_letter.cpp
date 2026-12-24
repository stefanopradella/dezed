#include "drive_letter.hpp"

#include <array>

namespace dezed::fs {

DriveAllocationResult allocateDriveLetter(
    const std::function<bool(char)>& isOccupied,
    const std::function<DriveBindResult(char)>& tryBind) {
    static constexpr std::array<char, 3> candidates{'X', 'Y', 'Z'};
    for (const char letter : candidates) {
        if (isOccupied && isOccupied(letter)) {
            continue;
        }
        const DriveBindResult res = tryBind ? tryBind(letter) : DriveBindResult::ok;
        if (res == DriveBindResult::ok) {
            return DriveAllocationResult{
                .status = DriveAllocationStatus::ok,
                .letter = letter,
                .mountPoint = std::string(1, letter) + ":",
            };
        }
        if (res == DriveBindResult::busy) {
            continue; // Allocation race; try the next letter.
        }
        return DriveAllocationResult{
            .status = DriveAllocationStatus::error,
            .letter = '\0',
            .mountPoint = {},
        };
    }
    return DriveAllocationResult{
        .status = DriveAllocationStatus::exhausted,
        .letter = '\0',
        .mountPoint = {},
    };
}

} // namespace dezed::fs

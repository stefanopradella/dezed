#pragma once

#include "contracts.hpp"

#include <atomic>
#include <filesystem>
#include <map>
#include <mutex>
#include <string>
#include <thread>

namespace dezed::daemon {

bool isUsbMountPath(const std::filesystem::path& mountRoot, std::string& resolvedDevice);
bool isOwnDezedMountPath(const std::filesystem::path& mountRoot);
bool isMountWritable(const std::filesystem::path& mountRoot);

class GioVolumeMonitor final : public VolumeMonitor {
public:
    GioVolumeMonitor();
    ~GioVolumeMonitor() override;

    std::vector<VolumeDescriptor> enumerateInitial() override;
    bool start(EventCallback onEvent) override;
    void stop() override;

private:
    std::string nextVolumeIdForMount(const std::string& uuid, const std::string& root,
                                     std::uint64_t& generation, bool isArrival);

    std::mutex mutex_;
    std::map<std::string, std::string> rootToId_;
    std::map<std::string, std::uint64_t> idGeneration_;
    EventCallback onEvent_;
    std::atomic<bool> running_{false};
    int wakeupPipe_[2]{-1, -1};
    void* loop_ = nullptr; // GMainLoop*
    std::thread loopThread_;
};

} // namespace dezed::daemon

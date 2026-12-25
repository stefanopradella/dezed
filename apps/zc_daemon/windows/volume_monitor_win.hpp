#pragma once

#include "contracts.hpp"

#include <atomic>
#include <map>
#include <mutex>
#include <string>
#include <thread>

namespace dezed::daemon {

class WindowsVolumeMonitor final : public VolumeMonitor {
public:
    explicit WindowsVolumeMonitor(std::function<void()> onLock = {}, std::function<void()> onRemount = {});
    ~WindowsVolumeMonitor() override;

    std::vector<VolumeDescriptor> enumerateInitial() override;
    bool start(EventCallback onEvent) override;
    void stop() override;

private:
    std::string assignIdentity(const std::string& guid, char driveLetter,
                               std::uint64_t& generation, bool isArrival);

    std::mutex mutex_;
    std::map<char, std::string> letterToId_;
    std::map<std::string, std::uint64_t> idGeneration_;
    EventCallback onEvent_;
    std::function<void()> onLock_;
    std::function<void()> onRemount_;
    std::atomic<bool> running_{false};
    void* hwnd_ = nullptr;
    unsigned long threadId_ = 0;
    std::thread messageThread_;
};

} // namespace dezed::daemon

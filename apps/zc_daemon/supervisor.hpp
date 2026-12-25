#pragma once

#include "contracts.hpp"

#include <cstdint>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace dezed::daemon {

struct SupervisorOptions {
    std::function<bool(const VolumeDescriptor&)> isOwnMount;
    std::function<void(const WorkerEvent&)> onEvent;
    std::function<void(const WorkerEvent&)> onNotice;
    bool enableReadWrite = false;
};

struct AttachmentSnapshot {
    VolumeDescriptor volume;
    WorkerState state = WorkerState::starting;
    MountMode actualMode = MountMode::readOnly;
    std::string mountTarget;
    bool suppressed = false;
};

class Supervisor {
public:
    Supervisor(VolumeMonitor& monitor, WorkerLauncher& launcher, SupervisorOptions options = {});
    ~Supervisor();

    Supervisor(const Supervisor&) = delete;
    Supervisor& operator=(const Supervisor&) = delete;

    bool start();
    void stop();
    void lockMounts();
    void remount();

    void handleVolumeEvent(const VolumeEvent& event);
    void handleWorkerEvent(const WorkerEvent& event);
    std::vector<AttachmentSnapshot> snapshots() const;

private:
    struct Attachment {
        VolumeDescriptor volume;
        std::uint64_t generation = 0;
        bool active = false;
        bool suppressed = false;
        bool hasWorker = false;
        WorkerState state = WorkerState::stopped;
        MountMode actualMode = MountMode::readOnly;
        std::string mountTarget;
        std::unique_ptr<WorkerHandle> worker;
    };

    bool shouldIgnore(const VolumeDescriptor& volume) const;
    std::unique_ptr<WorkerHandle> detachWorkerLocked(Attachment& att);
    void reconcileVolumeLocked(const VolumeDescriptor& volume,
                               std::vector<std::unique_ptr<WorkerHandle>>& toStop,
                               std::vector<WorkerStartRequest>& toLaunch);
    void launchRequests(const std::vector<WorkerStartRequest>& requests);
    static void stopAndJoin(std::vector<std::unique_ptr<WorkerHandle>>& workers);

    VolumeMonitor& monitor_;
    WorkerLauncher& launcher_;
    SupervisorOptions options_;

    // Keep a lock request ordered with volume events that launch or stop workers.
    std::mutex volumeOperations_;
    mutable std::mutex mutex_;
    bool running_ = false;
    std::map<std::string, Attachment> attachments_;
    std::map<std::string, std::string> pathOwner_;
    std::vector<std::unique_ptr<WorkerHandle>> retired_;
};

} // namespace dezed::daemon

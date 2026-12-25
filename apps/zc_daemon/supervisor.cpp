#include "supervisor.hpp"

#include <utility>

namespace dezed::daemon {

Supervisor::Supervisor(VolumeMonitor& monitor, WorkerLauncher& launcher, SupervisorOptions options)
    : monitor_(monitor), launcher_(launcher), options_(std::move(options)) {}

Supervisor::~Supervisor() {
    stop();
}

bool Supervisor::shouldIgnore(const VolumeDescriptor& volume) const {
    if (!volume.isUsb || volume.volumeId.empty() || volume.mountRoot.empty()) {
        return true;
    }
    if (options_.isOwnMount && options_.isOwnMount(volume)) {
        return true;
    }
    return false;
}

std::unique_ptr<WorkerHandle> Supervisor::detachWorkerLocked(Attachment& att) {
    att.hasWorker = false;
    return std::move(att.worker);
}

void Supervisor::stopAndJoin(std::vector<std::unique_ptr<WorkerHandle>>& workers) {
    for (auto& worker : workers) {
        if (worker) {
            worker->requestStop();
        }
    }
    for (auto& worker : workers) {
        if (worker) {
            worker->join();
        }
    }
}

bool Supervisor::start() {
    {
        std::lock_guard lock(mutex_);
        if (running_) {
            return true;
        }
        running_ = true;
    }

    const auto initial = monitor_.enumerateInitial();
    std::vector<std::unique_ptr<WorkerHandle>> toStop;
    std::vector<WorkerStartRequest> toLaunch;
    {
        std::lock_guard lock(mutex_);
        if (!running_) {
            return false;
        }
        for (const auto& volume : initial) {
            reconcileVolumeLocked(volume, toStop, toLaunch);
        }
    }
    stopAndJoin(toStop);
    launchRequests(toLaunch);

    const bool started = monitor_.start([this](const VolumeEvent& event) { handleVolumeEvent(event); });
    if (!started) {
        stop();
        return false;
    }
    return true;
}

void Supervisor::stop() {
    std::vector<std::unique_ptr<WorkerHandle>> toStop;
    {
        std::lock_guard lock(mutex_);
        if (!running_) {
            return;
        }
        running_ = false;
        for (auto& [id, att] : attachments_) {
            att.active = false;
            if (auto worker = detachWorkerLocked(att)) {
                toStop.push_back(std::move(worker));
            }
        }
        for (auto& old : retired_) {
            toStop.push_back(std::move(old));
        }
        retired_.clear();
        attachments_.clear();
        pathOwner_.clear();
    }
    monitor_.stop();
    stopAndJoin(toStop);
}

void Supervisor::lockMounts() {
    std::lock_guard operation(volumeOperations_);
    std::vector<std::unique_ptr<WorkerHandle>> toStop;
    {
        std::lock_guard lock(mutex_);
        for (auto& [id, att] : attachments_) {
            att.suppressed = true;
            att.state = WorkerState::stopped;
            att.mountTarget.clear();
            if (auto worker = detachWorkerLocked(att)) {
                toStop.push_back(std::move(worker));
            }
        }
        for (auto& worker : retired_) {
            toStop.push_back(std::move(worker));
        }
        retired_.clear();
    }
    stopAndJoin(toStop);
}
void Supervisor::remount() {
    std::lock_guard operation(volumeOperations_);
    std::vector<WorkerStartRequest> requests;
    {
        std::lock_guard lock(mutex_);
        if (!running_) return;
        for (auto& [id, att] : attachments_) {
            if (!att.active || !att.suppressed || att.hasWorker) continue;
            att.suppressed = false;
            att.hasWorker = true;
            att.state = WorkerState::starting;
            att.mountTarget.clear();
            requests.push_back(WorkerStartRequest{
                .volumeId = att.volume.volumeId,
                .generation = att.generation,
                .mountRoot = att.volume.mountRoot.generic_string(),
                .label = att.volume.label,
                .sourceWritable = att.volume.isWritable,
                .requestedMode = (options_.enableReadWrite && att.volume.isWritable)
                    ? MountMode::readWrite : MountMode::readOnly,
                .forcePrompt = true,
            });
        }
    }
    launchRequests(requests);
}
void Supervisor::reconcileVolumeLocked(const VolumeDescriptor& volume,
                                       std::vector<std::unique_ptr<WorkerHandle>>& toStop,
                                       std::vector<WorkerStartRequest>& toLaunch) {
    if (shouldIgnore(volume)) {
        return;
    }
    const std::string pathKey = volume.mountRoot.generic_string();

    // If a different volume now owns the same mount path, retire the old owner.
    if (const auto ownerIt = pathOwner_.find(pathKey);
        ownerIt != pathOwner_.end() && ownerIt->second != volume.volumeId) {
        if (const auto oldIt = attachments_.find(ownerIt->second); oldIt != attachments_.end()) {
            oldIt->second.active = false;
            oldIt->second.suppressed = false;
            if (auto worker = detachWorkerLocked(oldIt->second)) {
                toStop.push_back(std::move(worker));
            }
            attachments_.erase(oldIt);
        }
        pathOwner_.erase(ownerIt);
    }

    auto& att = attachments_[volume.volumeId];
    const bool sameAttachment = att.active && att.generation == volume.generation &&
                                att.volume.mountRoot == volume.mountRoot;
    if (sameAttachment) {
        // Deduplicate repeated arrival/change events for the same attachment.
        att.volume.label = volume.label;
        att.volume.isWritable = volume.isWritable;
        return;
    }

    // New generation or path/root change for this volumeId: stop any prior worker and clear suppression.
    if (auto worker = detachWorkerLocked(att)) {
        toStop.push_back(std::move(worker));
    }
    if (!att.volume.mountRoot.empty()) {
        const auto oldPath = att.volume.mountRoot.generic_string();
        if (auto ownerIt = pathOwner_.find(oldPath); ownerIt != pathOwner_.end() && ownerIt->second == volume.volumeId) {
            pathOwner_.erase(ownerIt);
        }
    }

    att.volume = volume;
    att.generation = volume.generation;
    att.active = true;
    att.suppressed = false;
    att.hasWorker = true;
    att.state = WorkerState::starting;
    att.actualMode = MountMode::readOnly;
    att.mountTarget.clear();
    pathOwner_[pathKey] = volume.volumeId;

    toLaunch.push_back(WorkerStartRequest{
        .volumeId = volume.volumeId,
        .generation = volume.generation,
        .mountRoot = pathKey,
        .label = volume.label,
        .sourceWritable = volume.isWritable,
        .requestedMode = (options_.enableReadWrite && volume.isWritable) ? MountMode::readWrite
                                                                         : MountMode::readOnly,
    });
}

void Supervisor::launchRequests(const std::vector<WorkerStartRequest>& requests) {
    for (const auto& request : requests) {
        auto worker = launcher_.launch(request, [this](const WorkerEvent& event) { handleWorkerEvent(event); });
        std::unique_ptr<WorkerHandle> stale;
        {
            std::lock_guard lock(mutex_);
            const auto it = attachments_.find(request.volumeId);
            if (!running_ || it == attachments_.end() || !it->second.active ||
                it->second.generation != request.generation || !it->second.hasWorker) {
                stale = std::move(worker);
            } else if (!worker) {
                it->second.hasWorker = false;
                it->second.state = WorkerState::failed;
                it->second.suppressed = true;
            } else {
                it->second.worker = std::move(worker);
            }
        }
        if (stale) {
            stale->requestStop();
            stale->join();
        }
    }
}

void Supervisor::handleVolumeEvent(const VolumeEvent& event) {
    std::lock_guard operation(volumeOperations_);
    std::vector<std::unique_ptr<WorkerHandle>> toStop;
    std::vector<WorkerStartRequest> toLaunch;
    {
        std::lock_guard lock(mutex_);
        if (!running_) {
            return;
        }
        if (event.kind == VolumeEventKind::removed) {
            const auto it = attachments_.find(event.volume.volumeId);
            if (it == attachments_.end()) {
                return;
            }
            // Ignore stale removal from an older generation.
            if (event.volume.generation != 0 && it->second.generation != event.volume.generation) {
                return;
            }
            const auto oldPath = it->second.volume.mountRoot.generic_string();
            if (auto ownerIt = pathOwner_.find(oldPath);
                ownerIt != pathOwner_.end() && ownerIt->second == event.volume.volumeId) {
                pathOwner_.erase(ownerIt);
            }
            if (auto worker = detachWorkerLocked(it->second)) {
                toStop.push_back(std::move(worker));
            }
            attachments_.erase(it);
        } else {
            reconcileVolumeLocked(event.volume, toStop, toLaunch);
        }
    }
    stopAndJoin(toStop);
    launchRequests(toLaunch);
}

void Supervisor::handleWorkerEvent(const WorkerEvent& event) {
    std::unique_ptr<WorkerHandle> toStop;
    bool publish = false;
    bool notice = false;
    {
        std::lock_guard lock(mutex_);
        const auto it = attachments_.find(event.volumeId);
        if (it == attachments_.end() || !it->second.active || !it->second.hasWorker || it->second.generation != event.generation) {
            return; // Stale completion for removed or superseded attachment.
        }
        auto& att = it->second;
        att.state = event.state;
        publish = true;
        switch (event.state) {
        case WorkerState::starting:
            break;
        case WorkerState::ready:
            att.actualMode = event.actualMode;
            att.mountTarget = event.mountTarget;
            break;
        case WorkerState::cancelled:
            att.suppressed = true;
            att.mountTarget.clear();
            toStop = detachWorkerLocked(att);
            if (toStop) {
                toStop->requestStop();
                retired_.push_back(std::move(toStop));
            }
            break;
        case WorkerState::stopped:
            // Manual unmount while still attached suppresses auto-retry until replug.
            att.suppressed = true;
            att.mountTarget.clear();
            toStop = detachWorkerLocked(att);
            if (toStop) {
                toStop->requestStop();
                retired_.push_back(std::move(toStop));
            }
            break;
        case WorkerState::failed:
            att.suppressed = true;
            att.mountTarget.clear();
            toStop = detachWorkerLocked(att);
            if (toStop) {
                toStop->requestStop();
                retired_.push_back(std::move(toStop));
            }
            if (event.failure != WorkerFailure::notAZone) {
                notice = true;
            }
            break;
        }
    }
    if (publish && options_.onEvent) {
        options_.onEvent(event);
    }
    if (notice && options_.onNotice) {
        options_.onNotice(event);
    }
}

std::vector<AttachmentSnapshot> Supervisor::snapshots() const {
    std::lock_guard lock(mutex_);
    std::vector<AttachmentSnapshot> result;
    result.reserve(attachments_.size());
    for (const auto& [id, att] : attachments_) {
        result.push_back(AttachmentSnapshot{
            .volume = att.volume,
            .state = att.state,
            .actualMode = att.actualMode,
            .mountTarget = att.mountTarget,
            .suppressed = att.suppressed,
        });
    }
    return result;
}

} // namespace dezed::daemon

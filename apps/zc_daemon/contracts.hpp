#pragma once

#include "password_buffer.hpp"

#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace dezed::daemon {

// Contract 1: Platform -> Supervisor
enum class VolumeEventKind {
    arrived,
    changed,
    removed,
};

struct VolumeDescriptor {
    std::string volumeId;
    std::uint64_t generation = 0;
    std::filesystem::path mountRoot;
    std::string label;
    bool isUsb = false;
    bool isWritable = false;
};

struct VolumeEvent {
    VolumeEventKind kind = VolumeEventKind::arrived;
    VolumeDescriptor volume;
};

class VolumeMonitor {
public:
    using EventCallback = std::function<void(const VolumeEvent&)>;

    virtual ~VolumeMonitor() = default;
    virtual std::vector<VolumeDescriptor> enumerateInitial() = 0;
    virtual bool start(EventCallback onEvent) = 0;
    virtual void stop() = 0;
};

// Contract 2: Supervisor <-> Worker (no secrets or Go handles cross this boundary)
enum class MountMode {
    readOnly,
    readWrite,
};

enum class WorkerState {
    starting,
    ready,
    cancelled,
    failed,
    stopped,
};

enum class WorkerFailure {
    none,
    notAZone,
    unsupportedZone,
    invalidControl,
    noMatchingIdentity,
    authenticationFailed,
    configError,
    mountFailed,
    ioError,
    crashed,
};

struct WorkerStartRequest {
    std::string volumeId;
    std::uint64_t generation = 0;
    std::string mountRoot;
    std::string label;
    bool sourceWritable = false;
    MountMode requestedMode = MountMode::readOnly;
    bool forcePrompt = false;
};

struct WorkerEvent {
    std::string volumeId;
    std::uint64_t generation = 0;
    WorkerState state = WorkerState::starting;
    MountMode actualMode = MountMode::readOnly;
    std::string mountTarget;
    WorkerFailure failure = WorkerFailure::none;
    std::string message;
};

class WorkerHandle {
public:
    virtual ~WorkerHandle() = default;
    virtual void requestStop() = 0;
    virtual void join() = 0;
};

class WorkerLauncher {
public:
    using EventCallback = std::function<void(const WorkerEvent&)>;

    virtual ~WorkerLauncher() = default;
    virtual std::unique_ptr<WorkerHandle> launch(const WorkerStartRequest& request,
                                                 EventCallback onEvent) = 0;
};

// Contract 3: Worker -> Adapters
enum class PromptStatus {
    ok,
    cancelled,
    unavailable,
    error,
};

enum class PromptValidationResult {
    ok,
    wrongPassword,
    error,
};

struct PromptRequest {
    std::string title;
    std::string message;
    std::string volumeLabel;
    bool readOnly = false;
    bool retry = false;
    std::function<PromptValidationResult(const PasswordBuffer<char>&)> validate;
};

class PasswordPrompter {
public:
    virtual ~PasswordPrompter() = default;
    virtual bool supportsInlineValidation() const { return false; }
    virtual PromptStatus prompt(const PromptRequest& request, PasswordBuffer<char>& password) = 0;
};

struct MountSessionOptions {
    std::filesystem::path sourceRoot;
    std::string volumeLabel;
    MountMode requestedMode = MountMode::readOnly;
    std::function<void(const std::filesystem::path& target, MountMode actualMode)> onReady;
};

class MountAdapter {
public:
    virtual ~MountAdapter() = default;
    virtual bool mount(std::uint64_t zoneHandle, const MountSessionOptions& options,
                       std::string& errorMessage) = 0;
    virtual void requestStop() = 0;
};

} // namespace dezed::daemon

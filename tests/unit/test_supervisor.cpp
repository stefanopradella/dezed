#include "supervisor.hpp"
#include "worker.hpp"
#include "worker_ipc.hpp"

#include <atomic>
#include <cassert>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <cstdlib>
#include <map>
#include <mutex>
#include <string>
#include <vector>

#define CHECK(cond) do { if (!(cond)) { std::cerr << "CHECK failed at line " << __LINE__ << ": " #cond "\n"; std::abort(); } } while (0)

namespace fs = std::filesystem;
using namespace dezed::daemon;

namespace {

struct TempDir {
    fs::path path;
    TempDir() {
        path = fs::temp_directory_path() / ("dezed-unit-sup-" + std::to_string(reinterpret_cast<std::uintptr_t>(this)));
        std::error_code ec;
        fs::remove_all(path, ec);
        fs::create_directories(path);
    }
    ~TempDir() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
};

class FakeMonitor final : public VolumeMonitor {
public:
    std::vector<VolumeDescriptor> initial;
    EventCallback callback;
    bool stopped = false;

    std::vector<VolumeDescriptor> enumerateInitial() override { return initial; }
    bool start(EventCallback onEvent) override {
        callback = std::move(onEvent);
        return true;
    }
    void stop() override { stopped = true; }
    void emit(const VolumeEvent& event) {
        if (callback) {
            callback(event);
        }
    }
};

struct FakeWorkerState {
    WorkerStartRequest request;
    WorkerLauncher::EventCallback onEvent;
    std::atomic<bool> stopCalled{false};
    std::atomic<bool> joined{false};

    void emit(const WorkerEvent& ev) {
        if (onEvent) {
            onEvent(ev);
        }
    }
};

class FakeWorkerHandle final : public WorkerHandle {
public:
    explicit FakeWorkerHandle(std::shared_ptr<FakeWorkerState> state) : state_(std::move(state)) {}

    void requestStop() override { state_->stopCalled.store(true); }
    void join() override { state_->joined.store(true); }

private:
    std::shared_ptr<FakeWorkerState> state_;
};

class FakeLauncher final : public WorkerLauncher {
public:
    std::mutex mutex;
    std::vector<std::shared_ptr<FakeWorkerState>> launched;

    std::unique_ptr<WorkerHandle> launch(const WorkerStartRequest& request,
                                         EventCallback onEvent) override {
        auto state = std::make_shared<FakeWorkerState>();
        state->request = request;
        state->onEvent = std::move(onEvent);
        {
            std::lock_guard lock(mutex);
            launched.push_back(state);
        }
        return std::make_unique<FakeWorkerHandle>(std::move(state));
    }

    std::size_t count() {
        std::lock_guard lock(mutex);
        return launched.size();
    }
    std::shared_ptr<FakeWorkerState> at(std::size_t i) {
        std::lock_guard lock(mutex);
        return launched[i];
    }
};

void testLockMounts() {
    FakeMonitor monitor;
    FakeLauncher launcher;
    monitor.initial = {
        VolumeDescriptor{"a", 1, "/media/a", "A", true, true},
        VolumeDescriptor{"b", 1, "/media/b", "B", true, false},
    };
    Supervisor supervisor(monitor, launcher);
    CHECK(supervisor.start());
    CHECK(launcher.count() == 2);
    auto a = launcher.at(0);
    auto b = launcher.at(1);
    a->emit(WorkerEvent{"a", 1, WorkerState::ready, MountMode::readOnly, "/mount/a", WorkerFailure::none, ""});
    supervisor.lockMounts();
    CHECK(a->stopCalled && a->joined && b->stopCalled && b->joined);
    for (const auto& snapshot : supervisor.snapshots()) {
        CHECK(snapshot.suppressed && snapshot.mountTarget.empty());
    }
    a->emit(WorkerEvent{"a", 1, WorkerState::ready, MountMode::readOnly, "/mount/a", WorkerFailure::none, ""});
    monitor.emit(VolumeEvent{VolumeEventKind::arrived, {"a", 1, "/media/a", "A", true, true}});
    CHECK(launcher.count() == 2);
    CHECK(supervisor.snapshots()[0].mountTarget.empty());
    supervisor.remount();
    CHECK(launcher.count() == 4);
    CHECK(launcher.at(2)->request.forcePrompt && launcher.at(3)->request.forcePrompt);
    supervisor.remount();
    CHECK(launcher.count() == 4);
    monitor.emit(VolumeEvent{VolumeEventKind::removed, {"a", 1, "/media/a", "A", true, true}});
    monitor.emit(VolumeEvent{VolumeEventKind::arrived, {"a", 2, "/media/a", "A", true, true}});
    CHECK(launcher.count() == 5);
    CHECK(!launcher.at(4)->request.forcePrompt);
    supervisor.stop();
}
void testIpcCodec() {
    WorkerStartRequest req{
        .volumeId = "vol-1\"quoted",
        .generation = 42,
        .mountRoot = "/media/user/My Drive",
        .label = "Backup\\1",
        .sourceWritable = true,
        .requestedMode = MountMode::readWrite,
        .forcePrompt = true,
    };
    const std::string encoded = encodeWorkerStartRequest(req);
    WorkerStartRequest decoded;
    CHECK(decodeWorkerStartRequest(encoded.substr(0, encoded.size() - 1), decoded));
    CHECK(decoded.volumeId == req.volumeId);
    CHECK(decoded.generation == req.generation);
    CHECK(decoded.mountRoot == req.mountRoot);
    CHECK(decoded.label == req.label);
    CHECK(decoded.sourceWritable == req.sourceWritable);
    CHECK(decoded.requestedMode == req.requestedMode);
    CHECK(decoded.forcePrompt);

    WorkerEvent ev{
        .volumeId = "vol-1",
        .generation = 42,
        .state = WorkerState::ready,
        .actualMode = MountMode::readOnly,
        .mountTarget = "/home/u/ZoneCentral Mounts/Backup (Read-Only)",
        .failure = WorkerFailure::none,
        .message = "ok",
    };
    const std::string evLine = encodeWorkerEvent(ev);
    WorkerEvent evDecoded;
    CHECK(decodeWorkerEvent(evLine.substr(0, evLine.size() - 1), evDecoded));
    CHECK(evDecoded.state == WorkerState::ready);
    CHECK(evDecoded.actualMode == MountMode::readOnly);
    CHECK(evDecoded.mountTarget == ev.mountTarget);
    CHECK(!decodeWorkerEvent("{\"bad\":1}", evDecoded));
}

void testSupervisorLifecycle() {
    FakeMonitor monitor;
    FakeLauncher launcher;
    std::vector<WorkerEvent> events;
    std::vector<WorkerEvent> notices;
    std::mutex eventMutex;

    monitor.initial = {
        VolumeDescriptor{"usb-1", 1, "/media/usb1", "USB1", true, true},
        VolumeDescriptor{"internal-1", 1, "/mnt/data", "DATA", false, true},
        VolumeDescriptor{"own-1", 1, "/home/u/ZoneCentral Mounts/usb1", "OWN", true, false},
    };

    Supervisor supervisor(monitor, launcher, SupervisorOptions{
        .isOwnMount = [](const VolumeDescriptor& v) {
            return v.mountRoot.generic_string().find("ZoneCentral Mounts") != std::string::npos;
        },
        .onEvent = [&](const WorkerEvent& e) {
            std::lock_guard lock(eventMutex);
            events.push_back(e);
        },
        .onNotice = [&](const WorkerEvent& e) {
            std::lock_guard lock(eventMutex);
            notices.push_back(e);
        },
        .enableReadWrite = true,
    });

    CHECK(supervisor.start());
    // Only usb-1 should launch; internal-1 and own-1 are ignored.
    CHECK(launcher.count() == 1);
    auto w1 = launcher.at(0);
    CHECK(w1->request.volumeId == "usb-1" && w1->request.requestedMode == MountMode::readWrite);

    // Duplicate arrival/change events for same attachment must be deduplicated.
    monitor.emit(VolumeEvent{VolumeEventKind::arrived, {"usb-1", 1, "/media/usb1", "USB1", true, true}});
    monitor.emit(VolumeEvent{VolumeEventKind::changed, {"usb-1", 1, "/media/usb1", "USB1 Renamed", true, true}});
    CHECK(launcher.count() == 1);

    // Second simultaneous drive.
    monitor.emit(VolumeEvent{VolumeEventKind::arrived, {"usb-2", 1, "/media/usb2", "USB2", true, false}});
    CHECK(launcher.count() == 2);
    auto w2 = launcher.at(1);
    CHECK(w2->request.requestedMode == MountMode::readOnly);

    // Ready event publishes usb-1.
    w1->emit(WorkerEvent{"usb-1", 1, WorkerState::ready, MountMode::readOnly, "/mounts/usb1", WorkerFailure::none, ""});
    {
        std::lock_guard lock(eventMutex);
        CHECK(events.size() == 1 && events[0].state == WorkerState::ready);
    }

    // Remove usb-2 during active prompt, then emit a stale ready event — must be ignored!
    monitor.emit(VolumeEvent{VolumeEventKind::removed, {"usb-2", 1, "/media/usb2", "USB2", true, false}});
    CHECK(w2->stopCalled.load() && w2->joined.load());
    const std::size_t eventsBeforeStale = events.size();
    w2->emit(WorkerEvent{"usb-2", 1, WorkerState::ready, MountMode::readOnly, "/mounts/usb2", WorkerFailure::none, ""});
    CHECK(events.size() == eventsBeforeStale);

    // Path reuse: usb-3 appears at /media/usb1 (formerly owned by usb-1). usb-1 must be stopped.
    monitor.emit(VolumeEvent{VolumeEventKind::arrived, {"usb-3", 1, "/media/usb1", "USB3", true, true}});
    CHECK(w1->stopCalled.load() && w1->joined.load());
    CHECK(launcher.count() == 3);
    auto w3 = launcher.at(2);

    // Cancellation suppresses retry for usb-3 until replug (new generation).
    w3->emit(WorkerEvent{"usb-3", 1, WorkerState::cancelled, MountMode::readOnly, "", WorkerFailure::none, ""});
    monitor.emit(VolumeEvent{VolumeEventKind::changed, {"usb-3", 1, "/media/usb1", "USB3", true, true}});
    CHECK(launcher.count() == 3);

    // Replug (generation 2) clears suppression and launches a fresh worker.
    monitor.emit(VolumeEvent{VolumeEventKind::arrived, {"usb-3", 2, "/media/usb1", "USB3", true, true}});
    CHECK(launcher.count() == 4);
    auto w4 = launcher.at(3);

    // Worker crash triggers notice and suppresses auto-retry.
    w4->emit(WorkerEvent{"usb-3", 2, WorkerState::failed, MountMode::readOnly, "", WorkerFailure::crashed, "crash"});
    CHECK(!notices.empty() && notices.back().failure == WorkerFailure::crashed);
    monitor.emit(VolumeEvent{VolumeEventKind::changed, {"usb-3", 2, "/media/usb1", "USB3", true, true}});
    CHECK(launcher.count() == 4);

    // Clean shutdown/logout stops active workers.
    monitor.emit(VolumeEvent{VolumeEventKind::arrived, {"usb-4", 1, "/media/usb4", "USB4", true, true}});
    CHECK(launcher.count() == 5);
    auto w5 = launcher.at(4);
    supervisor.stop();
    CHECK(monitor.stopped && w5->stopCalled.load() && w5->joined.load());
    CHECK(supervisor.snapshots().empty());
}

void testWorkerSession() {
    TempDir temp;
    {
        std::ofstream(temp.path / ".zcctl") << "stub";
        std::ofstream(temp.path / "key.zaf") << "stub";
    }

    class FakeCache final : public dezed::SessionCache {
    public:
        int reads = 0;
        session::Result get(PasswordBuffer<char>&, std::span<const std::uint8_t>) override {
            ++reads;
            return session::Result::missing;
        }
        session::Result put(const PasswordBuffer<char>&, std::uint32_t, std::span<const std::uint8_t>) override {
            return session::Result::ok;
        }
    };

    class FakePrompter final : public PasswordPrompter {
    public:
        PromptStatus status = PromptStatus::ok;
        PromptStatus prompt(const PromptRequest&, PasswordBuffer<char>& pw) override {
            if (status != PromptStatus::ok) {
                return status;
            }
            pw.data[0] = 'o'; pw.data[1] = 'k'; pw.size = 2;
            return PromptStatus::ok;
        }
    };

    class FakeMount final : public MountAdapter {
    public:
        bool mount(std::uint64_t, const MountSessionOptions& opts, std::string&) override {
            if (opts.onReady) {
                opts.onReady("/tmp/fake-mount", opts.requestedMode);
            }
            return true;
        }
        void requestStop() override {}
    };

    FakeCache cache;
    FakePrompter prompter;
    FakeMount mounter;
    std::vector<WorkerEvent> emitted;
    WorkerStartRequest req{"v1", 1, temp.path.string(), "Label", true, MountMode::readWrite};
    int openCalls = 0;
    int closeCalls = 0;
    int syncCalls = 0;
    int rc = runMountWorkerSession(req, prompter, mounter, cache, WorkerDependencies{
        .loadConfig = [] { return dezed::DaemonConfigResult{}; },
        .prepareZaf = [](const zc_zaf_request&, std::uint8_t* scope) { scope[0] = 7; return ZC_OK; },
        .openZone = [&](const zc_zaf_request&, MountMode mode, zc_zone_handle* out) {
            ++openCalls;
            if (mode == MountMode::readWrite) {
                return ZC_UNSUPPORTED; // Verify fallback to read-only.
            }
            *out = 99;
            return ZC_OK;
        },
        .syncZone = [&](zc_zone_handle) { ++syncCalls; return ZC_OK; },
        .closeZone = [&](zc_zone_handle h) { CHECK(h == 99); ++closeCalls; return ZC_OK; },
        .emit = [&](const WorkerEvent& ev) { emitted.push_back(ev); },
    });
    CHECK(rc == 0 && openCalls == 2 && closeCalls == 1 && syncCalls == 0);
    CHECK(emitted.size() == 2);
    CHECK(emitted[0].state == WorkerState::ready && emitted[0].actualMode == MountMode::readOnly);
    CHECK(emitted[1].state == WorkerState::stopped);

    // Explicit remount must prompt rather than reuse another drive's cached password.
    cache.reads = 0;
    req.forcePrompt = true;
    rc = runMountWorkerSession(req, prompter, mounter, cache, WorkerDependencies{
        .loadConfig = [] { return dezed::DaemonConfigResult{}; },
        .prepareZaf = [](const zc_zaf_request&, std::uint8_t* scope) { scope[0] = 7; return ZC_OK; },
        .openZone = [](const zc_zaf_request&, MountMode, zc_zone_handle* out) {
            *out = 99;
            return ZC_OK;
        },
        .syncZone = [](zc_zone_handle) { return ZC_OK; },
        .closeZone = [](zc_zone_handle) { return ZC_OK; },
    });
    CHECK(rc == 0 && cache.reads == 0);
    req.forcePrompt = false;
    // Non-zone volume emits notAZone without prompting.
    TempDir plain;
    emitted.clear();
    prompter.status = PromptStatus::error;
    rc = runMountWorkerSession(WorkerStartRequest{"v2", 1, plain.path.string(), "Plain", true, MountMode::readOnly},
                               prompter, mounter, cache, WorkerDependencies{
                                   .loadConfig = [] { return dezed::DaemonConfigResult{}; },
                                   .emit = [&](const WorkerEvent& ev) { emitted.push_back(ev); },
                               });
    CHECK(rc == 0 && emitted.size() == 1 && emitted[0].failure == WorkerFailure::notAZone);

    // Inline validation retries wrong password in-place and reuses the preopened handle.
    class InlineRetryPrompter final : public PasswordPrompter {
    public:
        bool supportsInlineValidation() const override { return true; }
        int promptCalls = 0;
        std::vector<PromptValidationResult> outcomes;
        PromptStatus prompt(const PromptRequest& req, PasswordBuffer<char>& pw) override {
            ++promptCalls;
            CHECK(static_cast<bool>(req.validate));
            pw.clear();
            pw.data[0] = 'b'; pw.data[1] = 'a'; pw.data[2] = 'd'; pw.size = 3;
            outcomes.push_back(req.validate(pw));
            pw.clear();
            pw.data[0] = 'o'; pw.data[1] = 'k'; pw.size = 2;
            const auto second = req.validate(pw);
            outcomes.push_back(second);
            return second == PromptValidationResult::ok ? PromptStatus::ok : PromptStatus::error;
        }
    };

    InlineRetryPrompter inlinePrompter;
    int inlineOpenCalls = 0;
    int inlineCloseCalls = 0;
    int inlinePutCalls = 0;
    class TrackingCache final : public dezed::SessionCache {
    public:
        int* puts = nullptr;
        session::Result get(PasswordBuffer<char>&, std::span<const std::uint8_t>) override {
            return session::Result::missing;
        }
        session::Result put(const PasswordBuffer<char>&, std::uint32_t, std::span<const std::uint8_t>) override {
            ++(*puts);
            return session::Result::ok;
        }
    };
    TrackingCache trackingCache;
    trackingCache.puts = &inlinePutCalls;
    emitted.clear();
    rc = runMountWorkerSession(req, inlinePrompter, mounter, trackingCache, WorkerDependencies{
        .loadConfig = [] { return dezed::DaemonConfigResult{}; },
        .prepareZaf = [](const zc_zaf_request&, std::uint8_t* scope) { scope[0] = 9; return ZC_OK; },
        .openZone = [&](const zc_zaf_request& zreq, MountMode, zc_zone_handle* out) {
            ++inlineOpenCalls;
            if (std::string(zreq.password, zreq.password_length) == "ok") {
                *out = 123;
                return ZC_OK;
            }
            return ZC_WRONG_PASSWORD;
        },
        .syncZone = [](zc_zone_handle) { return ZC_OK; },
        .closeZone = [&](zc_zone_handle h) { CHECK(h == 123); ++inlineCloseCalls; return ZC_OK; },
        .emit = [&](const WorkerEvent& ev) { emitted.push_back(ev); },
    });
    CHECK(rc == 0 && inlinePrompter.promptCalls == 1);
    CHECK(inlinePrompter.outcomes.size() == 2);
    CHECK(inlinePrompter.outcomes[0] == PromptValidationResult::wrongPassword);
    CHECK(inlinePrompter.outcomes[1] == PromptValidationResult::ok);
    CHECK(inlineOpenCalls == 2); // 1 wrong + 1 right (handle reused, no duplicate open)
    CHECK(inlineCloseCalls == 1 && inlinePutCalls == 1);
    CHECK(emitted.size() == 2 && emitted[0].state == WorkerState::ready);

    // Non-inline prompter retries with retry == true after wrong password.
    class LoopRetryPrompter final : public PasswordPrompter {
    public:
        int calls = 0;
        std::vector<bool> retries;
        PromptStatus prompt(const PromptRequest& req, PasswordBuffer<char>& pw) override {
            ++calls;
            retries.push_back(req.retry);
            pw.clear();
            if (calls == 1) {
                pw.data[0] = 'x'; pw.size = 1;
            } else {
                pw.data[0] = 'o'; pw.data[1] = 'k'; pw.size = 2;
            }
            return PromptStatus::ok;
        }
    };
    LoopRetryPrompter loopPrompter;
    inlinePutCalls = 0;
    emitted.clear();
    rc = runMountWorkerSession(req, loopPrompter, mounter, trackingCache, WorkerDependencies{
        .loadConfig = [] { return dezed::DaemonConfigResult{}; },
        .prepareZaf = [](const zc_zaf_request&, std::uint8_t* scope) { scope[0] = 11; return ZC_OK; },
        .openZone = [&](const zc_zaf_request& zreq, MountMode, zc_zone_handle* out) {
            if (std::string(zreq.password, zreq.password_length) == "ok") {
                *out = 124;
                return ZC_OK;
            }
            return ZC_WRONG_PASSWORD;
        },
        .syncZone = [](zc_zone_handle) { return ZC_OK; },
        .closeZone = [](zc_zone_handle) { return ZC_OK; },
        .emit = [&](const WorkerEvent& ev) { emitted.push_back(ev); },
    });
    CHECK(rc == 0 && loopPrompter.calls == 2);
    CHECK(!loopPrompter.retries[0] && loopPrompter.retries[1]);
    CHECK(inlinePutCalls == 1);
    CHECK(emitted.size() == 2 && emitted[0].state == WorkerState::ready);
}

} // namespace

int main() {
    testLockMounts();
    testIpcCodec();
    testSupervisorLifecycle();
    testWorkerSession();
    std::cout << "unit_supervisor: PASS\n";
    return 0;
}
